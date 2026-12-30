<?php

namespace FluentAuth\Tests\Unit;

use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Hooks\Handlers\LoginSecurityHandler;
use FluentAuth\App\Hooks\Handlers\TwoFaHandler;
use FluentAuth\App\Modules\Network\NetworkMode;
use FluentAuth\App\Services\TwoFa\DeviceRequirement;
use FluentAuth\App\Services\TwoFa\FactorStore;

/**
 * One setup for a whole network - and nothing different anywhere else.
 */
class NetworkModeTest extends BaseTestCase
{
    use SwitchesNetworkMode;

    /** @var int a second site of the network */
    private $site;

    public function setUp(): void
    {
        parent::setUp();

        if (is_multisite()) {
            $this->site = self::factory()->blog->create();
        }
    }

    public function tearDown(): void
    {
        if (is_multisite()) {
            while (ms_is_switched()) {
                restore_current_blog();
            }

            NetworkMode::reset();
        }

        unset($_SERVER['REMOTE_ADDR']);
        wp_set_current_user(0);

        parent::tearDown();
    }

    // ------------------------------------------------------------- everywhere else

    public function test_a_single_site_answers_for_itself()
    {
        if (is_multisite()) {
            $this->markTestSkipped('Single site only.');
        }

        global $wpdb;
        $user = self::factory()->user->create_and_get(['role' => 'editor']);

        $this->assertSame($wpdb->prefix, Helper::tablePrefix());
        $this->assertSame(['editor'], Helper::rolesOf($user));
        $this->assertSame(get_bloginfo('admin_email'), Helper::adminEmail());
        $this->assertEqualsWithDelta(current_time('timestamp'), Helper::currentTime('timestamp'), 2);
        $this->assertSame('manage_options', Helper::getAppPermission());
        $this->assertSame('list_users', Helper::sharedCapability('list_users'));
        $this->assertTrue(Helper::ownsSharedData());
        $this->assertTrue(Helper::isAccountGone($user->ID));
        $this->assertFalse(has_filter('pre_option___fls_auth_settings'));
        $this->assertFalse(class_exists(NetworkMode::class, false), 'The module is not even loaded.');
    }

    public function test_a_network_that_did_not_switch_it_on_keeps_a_setup_per_site()
    {
        $this->requireMultisite();

        global $wpdb;
        $user = self::factory()->user->create_and_get(['role' => 'subscriber']);
        add_user_to_blog($this->site, $user->ID, 'administrator');
        update_option('__fls_auth_settings', ['login_try_limit' => 3]);

        switch_to_blog($this->site);

        $this->assertSame($wpdb->prefix, Helper::tablePrefix());
        $this->assertStringContainsString($wpdb->prefix . 'fls_auth_logs', flsDb()->table('fls_auth_logs')->getQuery()->getSql());
        $this->assertFalse(get_option('__fls_auth_settings'));
        $this->assertSame('manage_options', Helper::getAppPermission());
        $this->assertTrue(Helper::ownsSharedData());

        restore_current_blog();

        $this->assertSame(['subscriber'], Helper::rolesOf(get_userdata($user->ID)));
    }

    public function test_it_stays_off_while_the_plugin_is_active_on_some_sites_only()
    {
        $this->requireMultisite();
        $this->switchOn();

        update_site_option('active_sitewide_plugins', []);
        NetworkMode::reset();

        $this->assertFalse(NetworkMode::isOn());
    }

    // ------------------------------------------------------------- shared data

    public function test_other_sites_read_and_write_the_settings_of_the_main_site()
    {
        $this->requireMultisite();

        switch_to_blog($this->site);
        update_option('__fls_auth_settings', ['login_try_limit' => 99]);
        restore_current_blog();

        update_option('__fls_auth_settings', ['login_try_limit' => 3]);
        $this->switchOn();

        switch_to_blog($this->site);
        $this->assertSame(3, get_option('__fls_auth_settings')['login_try_limit']);

        update_option('__fls_auth_settings', ['login_try_limit' => 7]);
        $this->assertSame(7, get_option('__fls_auth_settings')['login_try_limit']);
        restore_current_blog();

        $this->assertSame(7, get_option('__fls_auth_settings')['login_try_limit']);

        NetworkMode::reset();
        $this->assertSame(99, get_blog_option($this->site, '__fls_auth_settings')['login_try_limit'], 'Its own row is still there.');
    }

    public function test_a_setting_the_main_site_never_saved_does_not_fall_back_to_an_old_one()
    {
        $this->requireMultisite();

        switch_to_blog($this->site);
        update_option('__fls_auth_ip_rules', ['block' => ['1.2.3.4']]);
        restore_current_blog();

        delete_option('__fls_auth_ip_rules');
        $this->switchOn();
        switch_to_blog($this->site);

        $this->assertEmpty(get_option('__fls_auth_ip_rules'));
        $this->assertSame(['none'], get_option('__fls_auth_ip_rules', ['none']));
    }

    public function test_each_site_keeps_its_own_login_page_design()
    {
        $this->requireMultisite();
        $this->switchOn();

        foreach (NetworkMode::SITE_OPTIONS as $option) {
            update_option($option, ['from' => 'main']);
            switch_to_blog($this->site);
            update_option($option, ['from' => 'site']);
            restore_current_blog();

            $this->assertSame(['from' => 'main'], get_option($option));
        }
    }

    public function test_failed_logins_on_one_site_block_the_address_on_the_others()
    {
        $this->requireMultisite();
        $this->switchOn();
        $_SERVER['REMOTE_ADDR'] = '45.148.10.72';

        update_option('timezone_string', 'Pacific/Auckland');
        update_blog_option($this->site, 'timezone_string', 'Pacific/Honolulu');

        $limit = (int)Helper::getSetting('login_try_limit');
        $user = self::factory()->user->create_and_get();

        switch_to_blog($this->site);
        for ($i = 0; $i < $limit; $i++) {
            Helper::insertLog([
                'username'   => $user->user_login,
                'ip'         => '45.148.10.72',
                'status'     => 'failed',
                'media'      => 'web',
                'created_at' => Helper::currentTime('mysql'),
                'updated_at' => Helper::currentTime('mysql')
            ]);
        }
        $this->assertSame($limit, (int)flsDb()->table('fls_auth_logs')->where('ip', '45.148.10.72')->count());
        restore_current_blog();

        $this->assertWpErrorWithCode(
            (new LoginSecurityHandler())->maybeCheckLoginAttempts($user, $user->user_login, 'pw'),
            'login_error'
        );
    }

    public function test_every_site_uses_the_clock_and_alert_address_of_the_main_site()
    {
        $this->requireMultisite();
        $this->switchOn();

        update_option('timezone_string', 'Pacific/Auckland');
        update_option('admin_email', 'network@example.org');
        update_blog_option($this->site, 'timezone_string', 'Pacific/Honolulu');
        update_blog_option($this->site, 'admin_email', 'site@example.org');
        $now = current_time('timestamp');

        switch_to_blog($this->site);

        $this->assertEqualsWithDelta($now, Helper::currentTime('timestamp'), 2);
        $this->assertSame('network@example.org', Helper::adminEmail());
        $this->assertSame($this->site, get_current_blog_id());
    }

    /** An option in neither list would quietly stay per site, or be read from the wrong one. */
    public function test_every_option_the_plugin_saves_is_shared_or_kept_per_site()
    {
        $found = $used = $values = [];

        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(FLUENT_AUTH_PLUGIN_PATH . 'app')) as $file) {
            if ($file->getExtension() !== 'php') {
                continue;
            }

            $class = $file->getBasename('.php');
            $code = file_get_contents($file->getPathname());

            preg_match_all('/(?:update|add)_option\(\s*[\'"]([^\'"]+)[\'"]/', $code, $literals);
            $found = array_merge($found, $literals[1]);

            preg_match_all('/(?:update|add)_option\(\s*(\w+)::(\w++)(?!\()/', $code, $constants, PREG_SET_ORDER);
            foreach ($constants as $constant) {
                $used[] = ($constant[1] === 'self' ? $class : $constant[1]) . '::' . $constant[2];
            }

            preg_match_all('/const (\w+)\s*=\s*[\'"]([^\'"]+)/', $code, $defined, PREG_SET_ORDER);
            foreach ($defined as $constant) {
                $values[$class . '::' . $constant[1]] = $constant[2];
            }
        }

        array_push($found, FactorStore::VERSION_OPTION, FactorStore::NETWORK_VERSION_OPTION);

        foreach ($used as $constant) {
            $this->assertArrayHasKey($constant, $values);
            $found[] = $values[$constant];
        }

        $this->assertGreaterThan(20, count(array_unique($found)));
        $this->assertSame([], array_values(array_diff(
            array_unique($found),
            NetworkMode::SHARED_OPTIONS,
            NetworkMode::SITE_OPTIONS
        )));
    }

    // ------------------------------------------------------------- people

    public function test_an_administrator_of_any_site_counts_as_one_everywhere()
    {
        $this->requireMultisite();
        $this->switchOn();
        $this->requireDeviceFor(['administrator']);

        $admin = self::factory()->user->create_and_get(['role' => 'subscriber']);
        $other = self::factory()->user->create_and_get(['role' => 'subscriber']);
        add_user_to_blog($this->site, $admin->ID, 'administrator');
        add_user_to_blog($this->site, $other->ID, 'editor');

        $this->assertTrue(DeviceRequirement::isRequiredForUser(get_userdata($admin->ID)));
        $this->assertFalse(DeviceRequirement::isRequiredForUser(get_userdata($other->ID)));

        remove_user_from_blog($admin->ID, $this->site);
        $this->assertFalse(DeviceRequirement::isRequiredForUser(get_userdata($admin->ID)));
    }

    public function test_a_network_admin_counts_as_an_administrator()
    {
        $this->requireMultisite();
        $this->switchOn();
        $this->requireDeviceFor(['administrator']);

        $user = self::factory()->user->create_and_get(['role' => 'subscriber']);
        $this->assertFalse(DeviceRequirement::isRequiredForUser($user));

        grant_super_admin($user->ID);
        $this->assertTrue(DeviceRequirement::isRequiredForUser(get_userdata($user->ID)));
    }

    public function test_only_a_harmless_role_on_another_site_leaves_an_account_harmless()
    {
        $this->requireMultisite();
        $this->switchOn();

        $check = new \ReflectionMethod(TwoFaHandler::class, 'canChangeTheSite');
        $check->setAccessible(true);

        $user = self::factory()->user->create_and_get(['role' => 'subscriber']);
        add_user_to_blog($this->site, $user->ID, 'subscriber');
        $this->assertFalse($check->invoke(null, get_userdata($user->ID)));

        foreach (['author', 'a_role_only_that_site_has'] as $role) {
            update_user_meta($user->ID, $GLOBALS['wpdb']->get_blog_prefix($this->site) . 'capabilities', [$role => true]);
            $this->assertTrue($check->invoke(null, get_userdata($user->ID)), $role);
        }
    }

    public function test_leaving_one_site_keeps_the_second_factor_and_deleting_the_account_does_not()
    {
        $this->requireMultisite();
        $this->switchOn();

        $user = self::factory()->user->create();
        add_user_to_blog($this->site, $user, 'editor');
        FactorStore::insert(['user_id' => $user, 'type' => FactorStore::TYPE_TOTP, 'secret' => 'abc']);

        switch_to_blog($this->site);
        wp_delete_user($user);
        restore_current_blog();
        $this->assertSame(1, $this->factorsOf($user));

        wpmu_delete_user($user);
        $this->assertSame(0, $this->factorsOf($user));
    }

    // ------------------------------------------------------------- who may manage it

    public function test_only_a_network_admin_on_the_main_site_can_manage_the_shared_setup()
    {
        $this->requireMultisite();
        $this->switchOn();

        $admin = self::factory()->user->create(['role' => 'administrator']);
        add_user_to_blog($this->site, $admin, 'administrator');
        wp_set_current_user($admin);

        $this->assertFalse(current_user_can(Helper::getAppPermission()));
        $this->assertFalse(current_user_can(Helper::sharedCapability('list_users')));

        grant_super_admin($admin);
        $this->assertTrue(current_user_can(Helper::getAppPermission()));
        $this->assertTrue(current_user_can(Helper::sharedCapability('list_users')));

        switch_to_blog($this->site);
        $this->assertFalse(current_user_can(Helper::getAppPermission()), 'Not from another site.');
        restore_current_blog();
    }

    /** The filter opens a site's own screens to other roles. It must not open the network's. */
    public function test_the_permission_filter_cannot_hand_over_the_shared_setup()
    {
        $this->requireMultisite();
        $this->switchOn();

        $filter = function () {
            return 'edit_posts';
        };
        add_filter('fluent_auth/app_permission', $filter);
        $shared = Helper::getAppPermission();
        $own = Helper::getSitePermission();
        remove_filter('fluent_auth/app_permission', $filter);

        $this->assertSame('manage_network_options', $shared);
        $this->assertSame('edit_posts', $own);
    }

    public function test_the_daily_job_runs_on_the_main_site_only()
    {
        $this->requireMultisite();
        $this->switchOn();

        Helper::insertLog([
            'username'   => 'old',
            'status'     => 'failed',
            'created_at' => '2001-01-01 00:00:00',
            'updated_at' => '2001-01-01 00:00:00'
        ]);

        switch_to_blog($this->site);
        do_action('fluent_auth_daily_tasks');
        $this->assertSame(1, (int)flsDb()->table('fls_auth_logs')->where('username', 'old')->count());
        restore_current_blog();

        do_action('fluent_auth_daily_tasks');
        $this->assertSame(0, (int)flsDb()->table('fls_auth_logs')->where('username', 'old')->count());
    }

    // ------------------------------------------------------------- helpers

    private function requireDeviceFor($roles)
    {
        $settings = Helper::getAuthSettings();
        $settings['totp_2fa'] = 'yes';
        $settings['totp_2fa_roles'] = $roles;
        $settings['totp_required_roles'] = $roles;
        update_option('__fls_auth_settings', $settings);
        Helper::resetStatics();
    }

    private function factorsOf($userId)
    {
        return (int)flsDb()->table(FactorStore::name())->where('user_id', $userId)->count();
    }
}
