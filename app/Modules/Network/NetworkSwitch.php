<?php

namespace FluentAuth\App\Modules\Network;

use FluentAuth\App\Services\TwoFa\FactorStore;
use FluentAuth\App\Services\TwoFa\SecretKey;
use FluentAuth\App\Services\TwoFa\SecretMigration;
use FluentAuth\App\Services\TwoFa\WebAuthn\RelyingParty;

/**
 * Moves a network from a setup per site to one setup.
 *
 * Only the second factors are carried over. Leave them behind, and somebody who protected
 * their account on one site would sign in without being asked for anything.
 *
 * They are copied into the network's own table, which is emptied first, and the mode is
 * switched on last. So a run that fails changes nothing for anybody and can be repeated.
 */
class NetworkSwitch
{
    const BATCH_SIZE = 500;

    const WAIT_SECONDS = 30;

    /**
     * One at a time. After a double click, one run could empty the table the other one is
     * filling, and people could lose their second factor.
     *
     * @return true|\WP_Error
     */
    public static function run()
    {
        global $wpdb;

        // Lock names are shared by every database on the server.
        $lock = 'fluent_auth_' . wp_hash('network_switch');

        if ($wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s, %d)', $lock, self::WAIT_SECONDS)) === '0') {
            return new \WP_Error(
                'already_running',
                __('The switch is already running. Please wait a moment, then reload this page.', 'fluent-security')
            );
        }

        try {
            return self::switchNetwork();
        } finally {
            $wpdb->query($wpdb->prepare('SELECT RELEASE_LOCK(%s)', $lock));
        }
    }

    /**
     * @return true|\WP_Error
     */
    private static function switchNetwork()
    {
        // The table is in use by now, and a second click must not empty it.
        if (self::isSwitched()) {
            return true;
        }

        $ready = self::check();

        if (is_wp_error($ready)) {
            return $ready;
        }

        if (!self::encryptIfAnySiteDoes() || !self::emptyNetworkTable()) {
            return self::notCopied();
        }

        foreach (self::siteIds() as $siteId) {
            if (!self::copyFrom($siteId)) {
                return self::notCopied();
            }
        }

        update_site_option(NetworkMode::OPTION, 'yes');
        NetworkMode::reset();
        FactorStore::resetTableState();

        return true;
    }

    /**
     * Read past the cache, which is from before the wait for another run.
     *
     * @return bool
     */
    private static function isSwitched()
    {
        global $wpdb;

        return $wpdb->get_var($wpdb->prepare(
            "SELECT meta_value FROM {$wpdb->sitemeta} WHERE meta_key = %s AND site_id = %d",
            NetworkMode::OPTION,
            get_current_network_id()
        )) === 'yes';
    }

    /**
     * Without its key a site's authenticator secrets cannot be read, and so not copied.
     *
     * @return true|\WP_Error
     */
    public static function check()
    {
        foreach (self::siteIds() as $siteId) {
            $problem = self::onSite($siteId, function () {
                return SecretKey::isHealthy() ? '' : (get_bloginfo('name') ?: home_url());
            });

            if ($problem) {
                return new \WP_Error('key_not_healthy', sprintf(
                    /* translators: %s: name of the site */
                    __('The encryption key for authenticator secrets is missing or has changed on "%s". Fix it in the FluentAuth settings of that site, under Two-Factor Authentication, then come back here.', 'fluent-security'),
                    $problem
                ));
            }
        }

        return true;
    }

    /**
     * How many people have an authenticator app on more than one site. An account has one,
     * so the others stop working.
     *
     * @return int
     */
    public static function countPeopleWithSeveralApps()
    {
        $apps = [];

        foreach (self::siteIds() as $siteId) {
            $holders = self::onSite($siteId, function () {
                return FactorStore::getEnrolledUserIds(FactorStore::TYPE_TOTP);
            });

            foreach ($holders as $userId) {
                $apps[$userId] = isset($apps[$userId]) ? $apps[$userId] + 1 : 1;
            }
        }

        return count(array_filter($apps, function ($count) {
            return $count > 1;
        }));
    }

    /**
     * @return bool
     */
    public static function hasSeveralDomains()
    {
        return count(self::domains()) > 1;
    }

    /**
     * @return bool
     */
    public static function hasForeignDomains()
    {
        foreach (self::domains() as $domain) {
            if (!NetworkMode::isOnMainDomain('https://' . $domain)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return string[]
     */
    private static function domains()
    {
        return array_unique(wp_list_pluck(get_sites(['number' => 0, 'network_id' => get_current_network_id()]), 'domain'));
    }

    /**
     * The network follows the main site here, and a secret one site encrypts must not end up
     * in the clear. The key is in wp-config.php, so the main site can use it too.
     *
     * @return bool
     */
    private static function encryptIfAnySiteDoes()
    {
        if (SecretKey::isEnabled()) {
            return true;
        }

        foreach (self::siteIds() as $siteId) {
            if (self::onSite($siteId, [SecretKey::class, 'isEnabled'])) {
                if (!SecretKey::adopt()) {
                    return false;
                }

                SecretMigration::encryptAll();

                return true;
            }
        }

        return true;
    }

    /**
     * @return bool
     */
    private static function emptyNetworkTable()
    {
        return self::onNetworkTable(function () {
            global $wpdb;

            return FactorStore::ensureTable() && $wpdb->query('DELETE FROM ' . FactorStore::table()) !== false;
        });
    }

    /**
     * @param int $siteId
     * @return bool
     */
    private static function copyFrom($siteId)
    {
        $lastId = 0;

        do {
            $rows = self::onSite($siteId, function () use ($lastId) {
                return self::readRows($lastId);
            });

            $copied = self::onNetworkTable(function () use ($rows) {
                foreach ($rows as $row) {
                    if (!self::store($row)) {
                        return false;
                    }
                }

                return true;
            });

            if (!$copied) {
                return false;
            }

            $lastId = $rows ? (int)end($rows)->id : 0;
        } while (count($rows) === self::BATCH_SIZE);

        return true;
    }

    /**
     * @param int $lastId
     * @return array rows ready for another table: secrets readable, times in UTC
     */
    private static function readRows($lastId)
    {
        $rows = FactorStore::getActive($lastId, self::BATCH_SIZE);

        foreach ($rows as $row) {
            $row->created_at = $row->created_at ? get_gmt_from_date($row->created_at) : null;
            $row->last_used_at = $row->last_used_at ? get_gmt_from_date($row->last_used_at) : null;
            $row->meta = FactorStore::readMeta($row);

            // A passkey works on the domain it was made for. The table said which one that was.
            if ($row->type === FactorStore::TYPE_PASSKEY) {
                $row->meta['rp_id'] = RelyingParty::getId();
            }
        }

        return $rows;
    }

    /**
     * @param object $row
     * @return bool false when it should be in the network's table and is not
     */
    private static function store($row)
    {
        // From a key before the current one. Its owner is already asked to set the app up again.
        if (!empty($row->secret_unreadable)) {
            return true;
        }

        if ($row->type === FactorStore::TYPE_TOTP) {
            $current = FactorStore::firstForUser($row->user_id, FactorStore::TYPE_TOTP);

            // The counter is the time step of the last code, so it says which app was used last.
            if ($current && (int)$current->counter >= (int)$row->counter) {
                return true;
            }

            FactorStore::deleteForUser($row->user_id, FactorStore::TYPE_TOTP);
        } elseif (FactorStore::findByIdentifier($row->type, $row->identifier)) {
            return true;
        }

        return !is_wp_error(FactorStore::insert([
            'user_id'      => (int)$row->user_id,
            'type'         => $row->type,
            'identifier'   => $row->identifier,
            'secret'       => (string)$row->secret,
            'counter'      => (int)$row->counter,
            'label'        => (string)$row->label,
            'meta'         => $row->meta,
            'created_at'   => $row->created_at ? get_date_from_gmt($row->created_at) : current_time('mysql'),
            'last_used_at' => $row->last_used_at ? get_date_from_gmt($row->last_used_at) : null
        ]));
    }

    /**
     * @return \WP_Error
     */
    private static function notCopied()
    {
        return new \WP_Error(
            'not_copied',
            __('The two-factor methods could not be copied, so nothing was changed and every site still has its own setup. Please try again.', 'fluent-security')
        );
    }

    /**
     * @return int[]
     */
    private static function siteIds()
    {
        return get_sites(['fields' => 'ids', 'number' => 0, 'network_id' => get_current_network_id()]);
    }

    /**
     * @param int $siteId
     * @param callable $callback
     * @return mixed
     */
    private static function onSite($siteId, $callback)
    {
        return self::withOtherTable(function () use ($siteId, $callback) {
            return NetworkMode::onSite($siteId, $callback);
        });
    }

    /**
     * @param callable $callback
     * @return mixed
     */
    private static function onNetworkTable($callback)
    {
        return self::withOtherTable(function () use ($callback) {
            return NetworkMode::asIfOn($callback);
        });
    }

    /**
     * FactorStore remembers whether "the" table exists, and here there are several.
     *
     * @param callable $callback
     * @return mixed
     */
    private static function withOtherTable($callback)
    {
        FactorStore::resetTableState();

        try {
            return $callback();
        } finally {
            FactorStore::resetTableState();
        }
    }
}
