<?php

namespace FluentAuth\App\Modules\Network;

/**
 * One FluentAuth setup for a whole multisite network.
 *
 * Accounts and login cookies are shared by a network, so the login rules are too: the main
 * site holds the settings and the tables, and every other site reads and writes them there.
 *
 * Loaded on multisite only, and it does nothing until the network admin switches it on.
 * Shared code never calls this class directly for data. It goes through Helper, which
 * answers with the current site's own values everywhere else.
 */
class NetworkMode
{
    /** Network option. 'yes' once the network uses one setup. */
    const OPTION = 'fluent_auth_network_mode';

    /** What the main site holds for everybody. */
    const SHARED_OPTIONS = [
        '__fls_auth_settings',
        '__fls_social_auth_settings',
        '__fls_auth_ip_rules',
        '__fls_turnstile_settings',
        '__fls_child_sites',
        'fa_system_email_settings',
        'fls_last_blocked_email_send_time',
        '_fls_last_digest_sent',
        '__fls_auth_optin',
        '__fls_auth_optin_dismissed',
        '__fls_dismissed_checks',
        '__fls_integrity_settings',
        '__fls_integrity_core_results',
        '__fls_integrity_extension_results',
        '__fls_integrity_ignore_lists',
        '__fls_baseline_db_version',
        '__fls_baseline_partial',
        '__fls_recovery_reset_queue',
        '__fls_recovery_log',
        '__fls_auth_factors_db_version',
        '__fls_network_factors_db_version',
        '__fls_auth_secret_key_state',
        '__fls_factor_migration_done',
        '__fls_required_roles_migrated',
        '__fls_required_methods_migrated',
        '__fls_hashes_ip_widened',
        '__fluent_security_db_version'
    ];

    /** What each site keeps for itself: how its own login page looks, and where it sends people. */
    const SITE_OPTIONS = [
        '__fls_auth_forms_settings',
        '__fls_auth_customizer_settings'
    ];

    /** @var bool|null */
    private static $isOn = null;

    /**
     * @return void
     */
    public static function register()
    {
        if (!self::isOn()) {
            if (self::isNetworkActive()) {
                (new NetworkSwitchPage())->register();
            }

            return;
        }

        foreach (self::SHARED_OPTIONS as $option) {
            add_filter('pre_option_' . $option, [__CLASS__, 'readFromMainSite'], 10, 3);
            add_filter('pre_update_option_' . $option, [__CLASS__, 'writeToMainSite'], 10, 3);
        }
    }

    /**
     * @return bool
     */
    public static function isOn()
    {
        if (self::$isOn === null) {
            self::$isOn = is_multisite()
                && get_site_option(self::OPTION) === 'yes'
                && self::isNetworkActive();
        }

        return self::$isOn;
    }

    /**
     * @return bool
     */
    private static function isNetworkActive()
    {
        $plugin = plugin_basename(FLUENT_AUTH_PLUGIN_PATH . 'fluent-security.php');

        return array_key_exists($plugin, (array)get_site_option('active_sitewide_plugins', []));
    }

    /**
     * Whether the site being viewed is the one holding the data. Always, when every site has
     * its own.
     *
     * @return bool
     */
    public static function ownsSharedData()
    {
        return !self::isOn() || is_main_site();
    }

    /**
     * Which screens an admin page is for: the shared ones in Network Admin, or the few each
     * site keeps. '' in Network Admin while every site has its own setup.
     *
     * @return string 'network', 'site', 'all' or ''
     */
    public static function adminScope()
    {
        if (!self::isOn()) {
            return is_network_admin() ? '' : 'all';
        }

        return is_network_admin() ? 'network' : 'site';
    }

    /**
     * Who may use a screen or endpoint that works on the shared data: network admins, and
     * only through the main site, which is where Network Admin runs. Another site's would
     * delete options and keep transients in its own tables, where nothing reads them.
     *
     * @param string $capability what is asked for when every site has its own data
     * @return string
     */
    public static function sharedCapability($capability)
    {
        if (!self::isOn()) {
            return $capability;
        }

        return is_main_site() ? 'manage_network_options' : 'do_not_allow';
    }

    /**
     * @param mixed $pre
     * @param string $option
     * @param mixed $default
     * @return mixed
     */
    public static function readFromMainSite($pre, $option, $default = false)
    {
        if ($pre !== false || is_main_site()) {
            return $pre;
        }

        $value = get_blog_option(get_main_site_id(), $option, null);

        // False would send get_option() on to this site's own leftover value.
        if ($value === null || $value === false) {
            return $default === false ? null : $default;
        }

        return $value;
    }

    /**
     * @param mixed $value
     * @param mixed $oldValue
     * @param string $option
     * @return mixed the old value, so this site's own row is left alone
     */
    public static function writeToMainSite($value, $oldValue, $option)
    {
        if (is_main_site()) {
            return $value;
        }

        update_blog_option(get_main_site_id(), $option, $value);

        return $oldValue;
    }

    /**
     * @return string
     */
    public static function tablePrefix()
    {
        global $wpdb;

        return self::isOn() ? $wpdb->get_blog_prefix(get_main_site_id()) : $wpdb->prefix;
    }

    /**
     * Sites can be in different timezones, and rows written by all of them are compared with
     * each other. So they share the main site's clock as well.
     *
     * @param string $type
     * @return int|string
     */
    public static function currentTime($type)
    {
        return self::onMainSite(function () use ($type) {
            return current_time($type);
        });
    }

    /**
     * @return string
     */
    public static function adminEmail()
    {
        return self::onMainSite(function () {
            return (string)get_bloginfo('admin_email');
        });
    }

    /**
     * The answer is worked out once per request, so ask again after the switch.
     *
     * @return void
     */
    public static function reset()
    {
        self::$isOn = null;

        foreach (self::SHARED_OPTIONS as $option) {
            remove_filter('pre_option_' . $option, [__CLASS__, 'readFromMainSite']);
            remove_filter('pre_update_option_' . $option, [__CLASS__, 'writeToMainSite']);
        }
    }

    /**
     * @param int $siteId
     * @return string
     */
    public static function loginUrl($siteId)
    {
        return self::onSite($siteId, function () {
            return wp_login_url();
        });
    }

    /**
     * Whether a host is the main site's domain or below it. Anything else can belong to
     * somebody who must not receive what the main site receives.
     *
     * @param string $host
     * @return bool
     */
    public static function isOnMainDomain($host)
    {
        $mainHost = preg_replace('/^www\./', '', self::hostOf(self::loginUrl(get_main_site_id())));

        return $mainHost !== '' && substr('.' . strtolower($host), -strlen($mainHost) - 1) === '.' . $mainHost;
    }

    /**
     * @param int $siteId
     * @return bool
     */
    public static function sharesMainDomain($siteId)
    {
        return is_main_site($siteId) || self::isOnMainDomain(self::hostOf(self::loginUrl($siteId)));
    }

    /**
     * @param string $url
     * @return string
     */
    private static function hostOf($url)
    {
        return strtolower((string)wp_parse_url($url, PHP_URL_HOST));
    }

    /**
     * Runs something the way it will run once the mode is on. Call it on the main site.
     *
     * @param callable $callback
     * @return mixed
     */
    public static function asIfOn($callback)
    {
        $isOn = self::$isOn;
        self::$isOn = true;

        try {
            return $callback();
        } finally {
            self::$isOn = $isOn;
        }
    }

    /**
     * @param callable $callback
     * @return mixed
     */
    private static function onMainSite($callback)
    {
        return self::ownsSharedData() ? $callback() : self::onSite(get_main_site_id(), $callback);
    }

    /**
     * @param int $siteId
     * @param callable $callback
     * @return mixed
     */
    public static function onSite($siteId, $callback)
    {
        switch_to_blog($siteId);

        try {
            return $callback();
        } finally {
            restore_current_blog();
        }
    }
}
