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
 * They are copied, so each site keeps its own rows. Running it again after a failure picks
 * up what is missing, and the mode is switched on last.
 */
class NetworkSwitch
{
    const BATCH_SIZE = 500;

    /**
     * @return true|\WP_Error
     */
    public static function run()
    {
        $ready = self::check();

        if (is_wp_error($ready)) {
            return $ready;
        }

        foreach (self::siteIds() as $siteId) {
            if (is_main_site($siteId)) {
                continue;
            }

            $copied = self::copyFrom($siteId);

            if (is_wp_error($copied)) {
                return $copied;
            }
        }

        update_site_option(NetworkMode::OPTION, 'yes');
        NetworkMode::reset();

        return true;
    }

    /**
     * An authenticator secret is not stored in the clear on a site that encrypts them, so a
     * lost key has to be put right before any can be added.
     *
     * @return true|\WP_Error
     */
    public static function check()
    {
        if (SecretKey::isHealthy()) {
            return true;
        }

        return new \WP_Error(
            'key_not_healthy',
            __('The encryption key for authenticator secrets is missing or has changed on the main site. Fix it in the FluentAuth settings of the main site, under Two-Factor Authentication, then come back here.', 'fluent-security')
        );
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
     * @param int $siteId
     * @return true|\WP_Error
     */
    private static function copyFrom($siteId)
    {
        $lastId = 0;

        do {
            list($rows, $encrypted) = self::onSite($siteId, function () use ($lastId) {
                return [self::readRows($lastId), SecretKey::isEnabled() && SecretKey::isHealthy()];
            });

            if (!$rows) {
                break;
            }

            if (!FactorStore::ensureTable()) {
                return self::notCopied();
            }

            // The key is in wp-config.php, so a site that encrypts can do it for the main site too.
            if ($encrypted && !SecretKey::isEnabled()) {
                if (!SecretKey::adopt()) {
                    return self::notCopied();
                }

                SecretMigration::encryptAll();
            }

            foreach ($rows as $row) {
                if (!self::store($row)) {
                    return self::notCopied();
                }

                $lastId = (int)$row->id;
            }
        } while (count($rows) === self::BATCH_SIZE);

        return true;
    }

    /**
     * @param int $lastId
     * @return array rows ready for another site: secrets readable, times in UTC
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
     * @return bool false when it should be on the main site and is not
     */
    private static function store($row)
    {
        // Nobody can use this one, here or there.
        if (!empty($row->secret_unreadable)) {
            return true;
        }

        $createdAt = $row->created_at ? get_date_from_gmt($row->created_at) : current_time('mysql');
        $lastUsedAt = $row->last_used_at ? get_date_from_gmt($row->last_used_at) : null;

        if ($row->type === FactorStore::TYPE_TOTP) {
            $current = FactorStore::firstForUser($row->user_id, FactorStore::TYPE_TOTP);

            if ($current) {
                // The counter is the time step of the last code, so it compares across timezones.
                if (!empty($current->secret_unreadable) || (int)$row->counter > (int)$current->counter) {
                    FactorStore::update($current->id, [
                        'secret'       => $row->secret,
                        'counter'      => (int)$row->counter,
                        'label'        => (string)$row->label,
                        'created_at'   => $createdAt,
                        'last_used_at' => $lastUsedAt ?: $createdAt
                    ]);
                }

                return true;
            }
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
            'created_at'   => $createdAt,
            'last_used_at' => $lastUsedAt
        ]));
    }

    /**
     * @return \WP_Error
     */
    private static function notCopied()
    {
        return new \WP_Error(
            'not_copied',
            __('The two-factor methods could not be copied to the main site, so every site still has its own setup. Please try again.', 'fluent-security')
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
        // It remembers whether "the" table exists, and each site has its own here.
        FactorStore::resetTableState();

        try {
            return NetworkMode::onSite($siteId, $callback);
        } finally {
            FactorStore::resetTableState();
        }
    }
}
