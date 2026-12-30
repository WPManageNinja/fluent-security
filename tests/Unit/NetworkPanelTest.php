<?php

namespace FluentAuth\Tests\Unit;

use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Hooks\Handlers\AdminMenuHandler;
use FluentAuth\App\Http\Controllers\TwoFaController;
use FluentAuth\App\Modules\Network\NetworkMode;
use FluentAuth\App\Modules\Network\NetworkUsers;
use FluentAuth\App\Services\AppPasswords;
use FluentAuth\App\Services\Checks\Finding;
use FluentAuth\App\Services\Checks\Users\AdminUsernameCheck;
use FluentAuth\App\Services\Checks\Users\DormantAdminCheck;
use FluentAuth\App\Services\Checks\Users\HiddenUsersCheck;
use FluentAuth\App\Services\Recovery\RecoveryService;

/**
 * The panel in Network Admin, and the small menu each site keeps.
 */
class NetworkPanelTest extends BaseTestCase
{
    use SwitchesNetworkMode;

    /** @var int */
    private $site;

    /** @var int administrator of the second site only */
    private $siteAdmin;

    /** @var int */
    private $networkAdmin;

    public function setUp(): void
    {
        parent::setUp();
        $this->requireMultisite();

        $this->site = self::factory()->blog->create();
        $this->siteAdmin = self::factory()->user->create(['user_login' => 'siteadmin', 'role' => 'subscriber']);
        add_user_to_blog($this->site, $this->siteAdmin, 'administrator');

        // No role anywhere, which is how a network admin often looks to a single site.
        $this->networkAdmin = self::factory()->user->create(['user_login' => 'boss']);
        remove_user_from_blog($this->networkAdmin, get_main_site_id());
        grant_super_admin($this->networkAdmin);

        // Later tests use this server, and the plugin adds its routes to the first one only.
        rest_get_server();

        // Its ALTER would commit this test's rows for good.
        update_option('__fls_hashes_ip_widened', 'yes');
        AppPasswords::reset();
    }

    public function tearDown(): void
    {
        if (!is_multisite()) {
            parent::tearDown();
            return;
        }

        while (ms_is_switched()) {
            restore_current_blog();
        }

        unset($GLOBALS['menu'], $GLOBALS['submenu'], $GLOBALS['current_screen']);
        wp_dequeue_script('fluent_auth_app');
        wp_deregister_script('fluent_auth_app');
        wp_set_current_user(0);
        AppPasswords::reset();
        NetworkMode::reset();

        parent::tearDown();
    }

    // ------------------------------------------------------------- menus

    public function test_the_full_menu_moves_to_network_admin_and_sites_keep_three_screens()
    {
        $this->switchOn();

        wp_set_current_user($this->networkAdmin);
        $this->assertSame(
            ['fluent-auth', 'fluent-auth#/logs', 'fluent-auth#/security', 'fluent-auth#/settings'],
            $this->menuIn('dashboard-network')
        );

        wp_set_current_user($this->siteAdmin);
        switch_to_blog($this->site);
        $this->assertSame(
            ['fluent-auth', 'fluent-auth#/login-page-design', 'fluent-auth#/settings/redirects'],
            $this->menuIn('dashboard')
        );
    }

    public function test_a_network_that_did_not_switch_it_on_keeps_the_menu_on_each_site()
    {
        wp_set_current_user($this->networkAdmin);
        $this->assertSame([], $this->menuIn('dashboard-network'));

        wp_set_current_user($this->siteAdmin);
        switch_to_blog($this->site);
        $this->assertContains('fluent-auth#/security', $this->menuIn('dashboard'));
    }

    // ------------------------------------------------------------- what a site may do

    public function test_a_site_administrator_reaches_only_the_endpoints_of_those_screens()
    {
        $this->switchOn();
        $kept = [
            'GET /fluent-auth/auth-customizer',
            'GET /fluent-auth/auth-forms-settings',
            'POST /fluent-auth/auth-customizer',
            'POST /fluent-auth/auth-forms-settings',
            'POST /fluent-auth/upload-image'
        ];

        switch_to_blog($this->site);

        foreach ([$this->siteAdmin, $this->networkAdmin] as $user) {
            wp_set_current_user($user);
            $this->assertSame($kept, $this->allowedRoutes(), 'On a site, for user ' . $user);
        }

        restore_current_blog();

        $this->assertGreaterThan(60, count($this->allowedRoutes()), 'All of them, for the network admin on the main site.');

        wp_set_current_user(self::factory()->user->create(['role' => 'administrator']));
        $this->assertSame($kept, $this->allowedRoutes(), 'An administrator of the main site is a site administrator too.');
    }

    public function test_the_page_of_a_site_carries_nothing_about_the_network()
    {
        $this->switchOn();
        update_option('__fls_auth_settings', array_merge(Helper::getAuthSettings(), ['notification_email' => 'private@example.org']));
        Helper::resetStatics();

        wp_set_current_user($this->siteAdmin);
        switch_to_blog($this->site);
        $vars = $this->pageVars('dashboard');

        $this->assertSame('site', $vars['scope']);
        $this->assertSame('', $vars['network_url']);
        $this->assertStringNotContainsString('private@example.org', wp_json_encode($vars));
        $this->assertSame([], array_intersect(
            ['auth_settings', 'recommended_settings', 'auth_log_views', 'is_onboarding', 'optin_required', 'can_list_users'],
            array_keys($vars)
        ));
        restore_current_blog();

        wp_set_current_user($this->networkAdmin);
        $vars = $this->pageVars('dashboard-network');
        $this->assertSame('network', $vars['scope']);
        $this->assertSame('private@example.org', $vars['auth_settings']['notification_email']);

        $this->assertSame(network_admin_url('admin.php?page=fluent-auth#/settings'), $this->pageVars('dashboard')['network_url']);
    }

    public function test_a_site_saves_its_own_redirects()
    {
        $this->switchOn();
        wp_set_current_user($this->siteAdmin);
        switch_to_blog($this->site);

        $request = new \WP_REST_Request('POST', '/fluent-auth/auth-forms-settings');
        $request->set_body_params(['redirect_settings' => ['login_redirects' => 'yes', 'default_login_redirect' => '/members/']]);
        $this->assertSame(200, $this->restServer()->dispatch($request)->get_status());
        $this->assertSame('/members/', Helper::getAuthFormsSettings()['default_login_redirect']);
        restore_current_blog();

        $this->assertSame('', Helper::getAuthFormsSettings()['default_login_redirect']);
    }

    // ------------------------------------------------------------- people

    public function test_the_enrollment_list_covers_administrators_of_every_site()
    {
        $other = self::factory()->user->create(['user_login' => 'justreads', 'role' => 'subscriber']);

        $settings = array_merge(Helper::getAuthSettings(), ['totp_2fa' => 'yes', 'totp_2fa_roles' => ['administrator']]);
        update_option('__fls_auth_settings', $settings);
        Helper::resetStatics();
        wp_set_current_user($this->networkAdmin);

        $this->assertNotContains('siteadmin', $this->enrollmentList(), 'Per site: a member with no role here is not on the list.');

        $this->switchOn();
        $listed = $this->enrollmentList();

        $this->assertContains('siteadmin', $listed);
        $this->assertContains('boss', $listed);
        $this->assertNotContains(get_userdata($other)->user_login, $listed);
        $this->assertSame(array_unique($listed), $listed);
        $this->assertSame(count($listed), TwoFaController::countEligibleUsers());
    }

    public function test_recovery_lists_administrators_of_every_site()
    {
        wp_set_current_user($this->networkAdmin);
        $this->assertNotContains('siteadmin', array_column(RecoveryService::administrators(), 'login'));

        $this->switchOn();
        $logins = array_column(RecoveryService::administrators(), 'login');

        $this->assertContains('siteadmin', $logins);
        $this->assertContains('boss', $logins);
    }

    public function test_a_reset_for_administrators_reaches_those_of_every_site()
    {
        $this->switchOn();
        $administrators = count(RecoveryService::administratorIds());
        $this->assertSame(count(RecoveryService::administrators()), $administrators);

        RecoveryService::queuePasswordResets('administrators');

        $this->assertSame($administrators, get_option(RecoveryService::QUEUE_OPTION)['total']);
    }

    public function test_the_administrator_checks_cover_every_site()
    {
        global $wpdb;

        $webmaster = self::factory()->user->create(['user_login' => 'webmaster', 'role' => 'subscriber']);
        add_user_to_blog($this->site, $webmaster, 'administrator');
        $wpdb->update($wpdb->users, ['user_registered' => '2020-01-01 00:00:00'], ['ID' => $webmaster]);

        $this->assertSame([], $this->ask(new AdminUsernameCheck(), 'guessableAdmins', ['webmaster']));

        $this->switchOn();
        $this->assertSame(['webmaster'], $this->ask(new AdminUsernameCheck(), 'guessableAdmins', ['webmaster']));
        $this->assertStringContainsString('webmaster', implode(' ', $this->ask(new DormantAdminCheck(), 'dormantAdmins')));
    }

    public function test_people_who_are_only_on_other_sites_are_not_called_hidden()
    {
        remove_user_from_blog($this->siteAdmin, get_main_site_id());
        $this->switchOn();

        $this->assertSame(Finding::STATE_PASSED, (new HiddenUsersCheck())->run()[0]->toArray()['state']);
    }

    public function test_asking_for_a_role_nobody_has_does_not_return_everybody()
    {
        $this->switchOn();

        $this->assertSame([], get_users(Helper::userArgs(['role' => 'nobody_has_this'])));
        $this->assertSame(0, NetworkUsers::countWithRoles([]));
        $this->assertGreaterThan(2, count(get_users(Helper::userArgs([]))));
    }

    public function test_application_passwords_are_listed_for_the_network()
    {
        \WP_Application_Passwords::create_new_application_password($this->siteAdmin, ['name' => 'Shop sync']);
        remove_user_from_blog($this->siteAdmin, get_main_site_id());
        wp_set_current_user($this->networkAdmin);

        $this->assertNotContains('Shop sync', array_column(AppPasswords::all(), 'name'));

        AppPasswords::reset();
        $this->switchOn();
        $this->assertContains('Shop sync', array_column(AppPasswords::all(), 'name'));
    }

    public function test_an_application_password_names_a_role_only_another_site_has()
    {
        $manager = self::factory()->user->create(['role' => 'subscriber']);
        update_user_meta($manager, $GLOBALS['wpdb']->get_blog_prefix($this->site) . 'capabilities', ['shop_manager' => true]);
        \WP_Application_Passwords::create_new_application_password($manager, ['name' => 'Stock app']);
        wp_set_current_user($this->networkAdmin);
        $this->switchOn();

        $rows = array_column(AppPasswords::all(), 'roles', 'name');
        $this->assertSame(['Subscriber', 'shop_manager'], $rows['Stock app']);
    }

    public function test_a_capability_given_to_one_person_is_not_called_a_role()
    {
        $user = self::factory()->user->create_and_get(['role' => 'subscriber']);
        $user->add_cap('upload_files');
        $this->switchOn();

        $this->assertSame(['subscriber'], Helper::rolesOf(new \WP_User($user->ID)));
    }

    public function test_a_hidden_account_is_shown_with_its_roles_on_other_sites()
    {
        $this->switchOn();

        $this->assertContains('administrator', $this->ask(new HiddenUsersCheck(), 'grantsOf', [], (object)['ID' => $this->siteAdmin, 'fls_caps' => '']));
    }

    /** A batch scheduled on a site before the network shared its setup would mail the network's queue. */
    public function test_a_site_does_not_work_through_the_password_reset_queue_of_the_network()
    {
        $this->switchOn();
        update_option(RecoveryService::QUEUE_OPTION, ['pending' => [$this->siteAdmin], 'total' => 1, 'sent' => 0, 'failed' => 0]);

        switch_to_blog($this->site);
        do_action('fluent_auth_recovery_resets');
        $this->assertCount(1, get_option(RecoveryService::QUEUE_OPTION)['pending']);
        restore_current_blog();

        do_action('fluent_auth_recovery_resets');
        $this->assertCount(0, get_option(RecoveryService::QUEUE_OPTION)['pending']);
    }

    /** With or without one setup: the screen counts them for the network, so it deletes them there. */
    public function test_recovery_deletes_the_application_passwords_it_counted()
    {
        \WP_Application_Passwords::create_new_application_password($this->siteAdmin, ['name' => 'Shop sync']);
        remove_user_from_blog($this->siteAdmin, get_main_site_id());

        $this->assertSame(1, RecoveryService::impact()['passwords']);

        $revoke = new \ReflectionMethod(RecoveryService::class, 'revokeApplicationPasswords');
        $revoke->setAccessible(true);
        $this->assertSame(1, $revoke->invoke(null));
        $this->assertSame(0, RecoveryService::impact()['passwords']);
    }

    public function test_a_role_only_one_site_has_can_be_picked_for_a_shared_rule()
    {
        switch_to_blog($this->site);
        add_role('shop_manager', 'Shop manager', ['read' => true]);
        restore_current_blog();
        wp_set_current_user($this->networkAdmin);

        $this->assertArrayNotHasKey('shop_manager', Helper::getUserRoles(true));

        $this->switchOn();
        $this->assertSame('Shop manager', Helper::getUserRoles(true)['shop_manager']);
        $this->assertArrayHasKey('shop_manager', Helper::getLowLevelRoles());
        $this->assertArrayNotHasKey('shop_manager', Helper::getUserRoles(true, true), 'Not for a setting the site keeps.');
    }

    // ------------------------------------------------------------- links

    public function test_links_to_the_app_open_network_admin()
    {
        $this->assertSame(admin_url('admin.php?page=fluent-auth#/logs'), Helper::appUrl('/logs'));

        $this->switchOn();
        $this->assertSame(network_admin_url('admin.php?page=fluent-auth#/logs'), Helper::appUrl('/logs'));

        switch_to_blog($this->site);
        $this->assertSame(network_admin_url('admin.php?page=fluent-auth#/'), Helper::appUrl());
    }

    // ------------------------------------------------------------- helpers

    /** @return string[] the submenu slugs this person sees there */
    private function menuIn($screen)
    {
        global $menu, $submenu;

        $menu = $submenu = [];
        set_current_screen($screen);
        (new AdminMenuHandler())->addMenu();

        return array_column(isset($submenu['fluent-auth']) ? $submenu['fluent-auth'] : [], 2);
    }

    /** @return array what the page prints for the app */
    private function pageVars($screen)
    {
        set_current_screen($screen);
        wp_deregister_script('fluent_auth_app');

        ob_start();
        (new AdminMenuHandler())->render();
        ob_end_clean();

        $data = wp_scripts()->get_data('fluent_auth_app', 'data');

        return json_decode(rtrim(substr($data, strpos($data, '{')), ";\n"), true);
    }

    /**
     * The routes ask for a permission when they are registered, so each site needs them
     * registered again. The plugin loads the file once per process.
     */
    private function restServer()
    {
        $register = function () {
            require FLUENT_AUTH_PLUGIN_PATH . 'app/Http/routes.php';
        };

        $shared = $GLOBALS['wp_rest_server'];
        $GLOBALS['wp_rest_server'] = null;
        add_action('rest_api_init', $register);
        $server = rest_get_server();
        remove_action('rest_api_init', $register);
        $GLOBALS['wp_rest_server'] = $shared;

        return $server;
    }

    /** @return string[] "METHOD path", without the ones open to everybody */
    private function allowedRoutes()
    {
        $allowed = [];

        foreach ($this->restServer()->get_routes('fluent-auth') as $path => $handlers) {
            foreach ($handlers as $handler) {
                $permission = isset($handler['permission_callback']) ? $handler['permission_callback'] : null;

                if ($permission instanceof \Closure && call_user_func($permission, new \WP_REST_Request())) {
                    $allowed[] = key($handler['methods']) . ' ' . $path;
                }
            }
        }

        sort($allowed);

        return array_values(array_diff(array_unique($allowed), ['POST /fluent-auth/child-sites/validate-token']));
    }

    /** @return string[] what a check finds, only $names when given */
    private function ask($check, $method, $names = [], ...$arguments)
    {
        $reflected = new \ReflectionMethod($check, $method);
        $reflected->setAccessible(true);
        $found = $reflected->invoke($check, ...$arguments);

        return $names ? array_values(array_intersect($found, $names)) : $found;
    }

    /** @return string[] */
    private function enrollmentList()
    {
        $response = TwoFaController::getUsers(new \WP_REST_Request());

        return array_column($response['users']['data'], 'user_login');
    }
}
