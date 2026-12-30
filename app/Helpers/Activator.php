<?php

namespace FluentAuth\App\Helpers;

use FluentAuth\App\Modules\Network\NetworkMode;
use FluentAuth\App\Services\TwoFa\WebAuthn\RelyingParty;

class Activator
{
    public static function activate($network_wide)
    {
        require_once( ABSPATH . 'wp-admin/includes/upgrade.php' );

        global $wpdb;
        if ($network_wide) {
            // Retrieve all site IDs from this network (WordPress >= 4.6 provides easy to use functions for that).
            if (function_exists('get_sites') && function_exists('get_current_network_id')) {
                $site_ids = get_sites(array('fields' => 'ids', 'network_id' => get_current_network_id()));
            } else {
                $site_ids = $wpdb->get_col("SELECT blog_id FROM $wpdb->blogs WHERE site_id = $wpdb->siteid;");
            }

            // A network new to FluentAuth starts with one setup. One that had it keeps what it had.
            if (!self::hasSetup()) {
                update_site_option(NetworkMode::OPTION, 'yes');
            }

            if (get_site_option(NetworkMode::OPTION) === 'yes') {
                $site_ids = [get_main_site_id()];
            }

            // Install the plugin for all these sites.
            foreach ($site_ids as $site_id) {
                switch_to_blog($site_id);
                self::migrate();
                restore_current_blog();
            }
        } else {
            self::migrate();
        }
    }

    /**
     * Whether FluentAuth was ever active on any site of this network.
     *
     * @return bool
     */
    private static function hasSetup()
    {
        foreach (get_sites(['fields' => 'ids', 'number' => 0, 'network_id' => get_current_network_id()]) as $siteId) {
            if (get_blog_option($siteId, '__fluent_security_db_version')) {
                return true;
            }
        }

        return false;
    }

    /**
     * Brings an existing site's settings forward, once.
     *
     * Separate from migrate(), which activation alone reaches - so anything put there
     * lands on new installs and on nobody who updated. This runs on `plugins_loaded`
     * behind its own flag - not `admin_init`, which never runs on wp-login.php; see the
     * comment on the add_action in hooks.php. It deliberately touches nothing but the
     * options row: no tables, no schedules, nothing that would be expensive to run on a
     * site that has just updated and is being browsed.
     *
     * @return void
     */
    public static function maybeMigrateSettings()
    {
        /*
         * First, and outside the flag below, because the sites this has to reach are
         * exactly the ones that already have that flag set. Its own guard is inside it.
         */
        self::maybeKeepRequirementEnforceable();

        if (get_option('__fls_required_roles_migrated')) {
            return;
        }

        self::migrateRequiredRoles();

        // Autoloaded: this is read on every request, and a non-autoloaded flag would be
        // a query on each one for the entire life of the install.
        update_option('__fls_required_roles_migrated', 'yes', true);
    }

    /**
     * Widens `fls_login_hashes.ip_address` to fit an IPv6 address, once.
     *
     * It was varchar(20). WordPress runs MySQL without strict mode, so a longer address was
     * cut short on insert, and the email limits count rows by the full address - an IPv6
     * visitor never matched their own rows and could request emails without limit.
     *
     * Activation does not run on update, so this runs when the FluentAuth admin page loads
     * (AdminMenuHandler::render()), not on every request. A failed ALTER (a lock timeout, no
     * ALTER rights) waits a day before the next try rather than giving up for good.
     *
     * @return void
     */
    public static function maybeWidenIpColumn()
    {
        if (get_option('__fls_hashes_ip_widened') || get_transient('__fls_hashes_ip_widen_retry')) {
            return;
        }

        global $wpdb;

        $table = Helper::tablePrefix() . 'fls_login_hashes';

        if ($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $table)) === $table) {
            $suppress = $wpdb->suppress_errors(true);
            $altered = $wpdb->query("ALTER TABLE `{$table}` MODIFY `ip_address` VARCHAR(45) NULL");
            $wpdb->suppress_errors($suppress);

            if ($altered === false) {
                set_transient('__fls_hashes_ip_widen_retry', 'yes', DAY_IN_SECONDS);
                return;
            }
        }

        update_option('__fls_hashes_ip_widened', 'yes', false);
    }

    /**
     * Keeps a 3.0.0 requirement enforcing after the rules changed under it.
     *
     * 3.0.0 said in as many words that "roles required, every switch off" was a complete
     * and fully enforcing configuration: requiring a factor granted the authenticator app
     * whatever the switch said, and the settings screen let that state be saved. 3.0.1
     * reverses it - a method that is off is off for everybody - so those sites would come
     * up from the update with the requirement quietly doing nothing, and nothing on any
     * screen would say so.
     *
     * Switching the app on for them is what preserves the policy rather than announcing
     * its removal. `totp_2fa_roles` is left exactly as it was, so the app reaches the
     * required roles through the grant and nobody else gains it.
     *
     * Its own flag, because the run above already has one set on every 3.0.0 install -
     * which is the whole population this has to reach.
     *
     * @return void
     */
    private static function maybeKeepRequirementEnforceable()
    {
        if (get_option('__fls_required_methods_migrated')) {
            return;
        }

        /*
         * Only sites arriving from 3.0.x, and the flag below is what tells them apart.
         * On a 2.x site the same stored shape - roles required, the method off - meant
         * the opposite: a policy that silently did nothing, which migrateRequiredRoles()
         * is about to narrow away. Switching the app on for those would turn a setting
         * that had never once been enforced into a live lockout on update day.
         */
        if (!get_option('__fls_required_roles_migrated')) {
            return;
        }

        update_option('__fls_required_methods_migrated', 'yes', true);

        $settings = get_option('__fls_auth_settings');

        if (!is_array($settings) || empty($settings['totp_required_roles'])) {
            return;
        }

        /*
         * Read from the stored array rather than through DeviceRequirement, which answers
         * for the rules as they are now - the question here is what the old rules were
         * enforcing, on a site that has not been re-saved yet.
         */
        $level = isset($settings['two_fa_required_level']) ? $settings['two_fa_required_level'] : 'device';

        /*
         * The https test belongs here as much as it does everywhere else: passkeys stored
         * as on cannot be created over plain http, so a site that moved from https to
         * http - a staging clone, an overridden `home` - has the switch set and nothing
         * behind it. Reading the raw value would leave that site's requirement dissolving
         * with nothing switched on to hold it up. See PasskeyTwoFaMethod::isSwitchedOn().
         */
        $deviceOn = (isset($settings['totp_2fa']) && $settings['totp_2fa'] === 'yes')
            || (isset($settings['passkey_2fa']) && $settings['passkey_2fa'] === 'yes'
                && RelyingParty::isSupported());

        $emailRoles = $level === 'any'
            && isset($settings['email2fa']) && $settings['email2fa'] === 'yes'
            ? (array)Arr::get($settings, 'email2fa_roles', [])
            : [];

        /*
         * Every required role, not any of them. Enforcement is per user - see
         * DeviceRequirement::canBeSatisfiedBy() - so a site requiring administrators and
         * editors while emailed codes reach only administrators is half covered, and it
         * is the editors who would quietly stop being enforced. An overlap test called
         * that site done and left them behind.
         */
        $everyRequiredRoleCovered = !array_diff((array)$settings['totp_required_roles'], $emailRoles);

        if ($deviceOn || $everyRequiredRoleCovered) {
            return;
        }

        $settings['totp_2fa'] = 'yes';

        update_option('__fls_auth_settings', $settings, false);

        Helper::resetStatics();
    }

    /**
     * Keeps a required-roles list meaning exactly what it meant before.
     *
     * The requirement used to be inert unless the same role also appeared in
     * `totp_2fa_roles` with `totp_2fa` switched on - a role named in one list and not the
     * other was a policy that silently did nothing. That is now fixed: requiring a factor
     * grants the methods that satisfy it, so those roles would start being enforced.
     *
     * Which is what the site owner asked for, but not today and without warning: the
     * first they would know is being held at the login screen on a morning they did not
     * plan for it. So the list is narrowed once, to what was actually in force, and the
     * new meaning applies to anything they save from here on.
     *
     * @return void
     */
    private static function migrateRequiredRoles()
    {
        $settings = get_option('__fls_auth_settings');

        if (!is_array($settings) || empty($settings['totp_required_roles'])) {
            return;
        }

        $required = array_values((array)$settings['totp_required_roles']);

        $enforceable = [];

        if (isset($settings['totp_2fa']) && $settings['totp_2fa'] === 'yes') {
            $allowed = isset($settings['totp_2fa_roles']) ? (array)$settings['totp_2fa_roles'] : [];
            $enforceable = array_values(array_intersect($required, $allowed));
        }

        if ($enforceable === $required) {
            return;
        }

        $settings['totp_required_roles'] = $enforceable;

        update_option('__fls_auth_settings', $settings);
    }

    /**
     * Runs on activation only, which is all it has to do.
     *
     * Activation does not fire when a site updates the plugin, so anything here reaches
     * new installs and no one else. That is not a gap to work around - it is why no table
     * this plugin has added since creates itself here. A table that has to appear on a
     * site that already has the plugin makes itself on first use instead, where being
     * missing is the only state it has to handle: see FactorStore::ensureTable().
     *
     * So this is for the two tables that predate that pattern, on a site that has just
     * switched the plugin on for the first time.
     *
     * @return void
     */
    private static function migrate()
    {
        self::migrateLogsTable();
        self::migrateHashesTable();

        if (!wp_next_scheduled('fluent_auth_daily_tasks')) {
            wp_schedule_event(time(), 'daily', 'fluent_auth_daily_tasks');
        }

        if (!wp_next_scheduled('fluent_auth_hourly_tasks')) {
            wp_schedule_event(time(), 'hourly', 'fluent_auth_hourly_tasks');
        }
    }

    private static function migrateLogsTable()
    {
        global $wpdb;
        $charsetCollate = $wpdb->get_charset_collate();
        $table = Helper::tablePrefix() . 'fls_auth_logs';
        if ($wpdb->get_var("SHOW TABLES LIKE '$table'") != $table) {
            $sql = "CREATE TABLE $table (
                `id` BIGINT UNSIGNED NOT NULL PRIMARY KEY AUTO_INCREMENT,
                `username` VARCHAR(192) NOT NULL,
                `user_id` BIGINT UNSIGNED NULL,
                `count` INT UNSIGNED NULL DEFAULT 1,
                `agent` VARCHAR(192) NULL,
                `browser` varchar(50) NULL,
                `device_os` varchar(50) NULL,
                `ip`    varchar(50) NULL,
                `status` varchar(50) NULL,
                `error_code` varchar(50) NULL DEFAULT '',
                `media` varchar(50) NULL DEFAULT 'web',
                `description` TINYTEXT NULL,
                `created_at` TIMESTAMP NULL,
                `updated_at` TIMESTAMP NULL,
                  KEY `created_at` (`created_at`),
                  KEY `ip` (`ip`(50)),
                  KEY `status` (`status`(50)),
                  KEY `media` (`media`(50)),
                  KEY `user_id` (`user_id`),
                  KEY  `username` (`username`(192))
            ) $charsetCollate;";
            dbDelta($sql);
        }
    }

    private static function migrateHashesTable()
    {
        global $wpdb;
        $charsetCollate = $wpdb->get_charset_collate();

        $table_name = Helper::tablePrefix() . 'fls_login_hashes';
        if ($wpdb->get_var("SHOW TABLES LIKE '$table_name'") != $table_name) {
            $sql = "CREATE TABLE $table_name (
				id BIGINT UNSIGNED NOT NULL PRIMARY KEY AUTO_INCREMENT,
				login_hash varchar(192),
				user_id BIGINT(20) DEFAULT 0,
				used_count INT(11) DEFAULT 0,
				use_limit INT(11) DEFAULT 1,
				status varchar(20) DEFAULT 'issued',
				use_type varchar(20) DEFAULT 'magic_login',
				two_fa_code_hash varchar(100) DEFAULT '',
				ip_address varchar(45) NULL,
				redirect_intend varchar(255) NULL,
				success_ip_address varchar(50) NULL,
				country varchar(50) NULL,
				city varchar(50) NULL,
				created_by int(11) null,
				valid_till  timestamp NULL,
				created_at timestamp NULL,
				updated_at timestamp NULL,
                   KEY `created_at` (`created_at`),
                   KEY `login_hash` (`login_hash`(192)),
                   KEY `user_id` (`user_id`),
                   KEY `status` (`status`(20)),
                   KEY `use_type` (`use_type`(20))
			) $charsetCollate;";
            dbDelta($sql);
        } else {
            $table_name = Helper::tablePrefix() . 'fls_login_hashes';
            if(!$wpdb->get_var( "SHOW COLUMNS FROM `{$table_name}` LIKE 'two_fa_code_hash';" )) {
                $wpdb->query("ALTER TABLE {$table_name} CHANGE `two_fa_code` `two_fa_code_hash` VARCHAR(100) NULL DEFAULT '' AFTER `use_type`;");
            }
        }

        update_option('__fluent_security_db_version', '1.0.0', false);
    }

}
