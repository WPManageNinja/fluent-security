<?php

namespace FluentAuth\Tests\Unit;

use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Http\Controllers\AppPasswordsController;
use FluentAuth\App\Http\Controllers\SettingsController;
use FluentAuth\App\Services\AppPasswords;
use FluentAuth\App\Services\Checks\Finding;
use FluentAuth\App\Services\Checks\Users\AppPasswordsCheck;

class AppPasswordsTest extends BaseTestCase
{
    private $admin;

    public function setUp(): void
    {
        parent::setUp();
        add_filter('wp_is_application_passwords_available', '__return_true');
        AppPasswords::reset();

        $this->admin = self::factory()->user->create(['role' => 'administrator', 'user_login' => 'owner']);
        wp_set_current_user($this->admin);
    }

    public function tearDown(): void
    {
        remove_filter('wp_is_application_passwords_available', '__return_true');
        AppPasswords::reset();
        parent::tearDown();
    }

    /**
     * @return string the new password's uuid
     */
    private function addPassword($userId, $name, $createdDaysAgo = 0, $lastUsedDaysAgo = null)
    {
        [, $item] = \WP_Application_Passwords::create_new_application_password($userId, ['name' => $name]);

        $all = get_user_meta($userId, \WP_Application_Passwords::USERMETA_KEY_APPLICATION_PASSWORDS, true);
        foreach ($all as &$row) {
            if ($row['uuid'] === $item['uuid']) {
                $row['created'] = time() - $createdDaysAgo * DAY_IN_SECONDS;
                $row['last_used'] = $lastUsedDaysAgo === null ? null : time() - $lastUsedDaysAgo * DAY_IN_SECONDS;
                $row['last_ip'] = $lastUsedDaysAgo === null ? null : '203.0.113.4';
            }
        }
        update_user_meta($userId, \WP_Application_Passwords::USERMETA_KEY_APPLICATION_PASSWORDS, $all);
        AppPasswords::reset();

        return $item['uuid'];
    }

    public function test_it_lists_every_users_passwords_with_who_and_when()
    {
        $editor = self::factory()->user->create(['role' => 'editor', 'user_login' => 'jane']);
        $this->addPassword($editor, 'Zapier', 300, 240);
        $this->addPassword($this->admin, 'Mobile app', 30, 2);

        $rows = AppPasswords::all();

        $this->assertCount(2, $rows);
        $this->assertSame('Mobile app', $rows[0]['name'], 'Most recently used first');
        $this->assertSame('jane', $rows[1]['user_login']);
        $this->assertSame('203.0.113.4', $rows[1]['last_ip']);
        $this->assertTrue($rows[1]['unused']);
        $this->assertFalse($rows[0]['unused']);
    }

    public function test_never_used_counts_as_unused_only_once_it_is_old()
    {
        $this->addPassword($this->admin, 'Fresh, never used', 10);
        $this->addPassword($this->admin, 'Old, never used', 120);

        $unused = AppPasswords::unused();

        $this->assertCount(1, $unused);
        $this->assertSame('Old, never used', $unused[0]['name']);
    }

    /** Core leaves an empty array behind when someone revokes their last password. */
    public function test_a_user_whose_passwords_were_all_revoked_is_not_listed()
    {
        $uuid = $this->addPassword($this->admin, 'Gone', 5);
        \WP_Application_Passwords::delete_application_password($this->admin, $uuid);
        AppPasswords::reset();

        $this->assertSame([], AppPasswords::all());
    }

    public function test_revoking_deletes_through_core_and_logs_it()
    {
        global $wpdb;
        $editor = self::factory()->user->create(['role' => 'editor', 'user_login' => 'jane']);
        $uuid = $this->addPassword($editor, 'Zapier', 300, 240);

        $this->assertTrue(AppPasswords::revoke($editor, $uuid));

        $this->assertNull(\WP_Application_Passwords::get_user_application_password($editor, $uuid));
        $log = $wpdb->get_row("SELECT * FROM {$wpdb->prefix}fls_auth_logs WHERE media = 'app_password_revoked' ORDER BY id DESC LIMIT 1");
        $this->assertNotNull($log);
        $this->assertStringContainsString('"Zapier" of jane', $log->description);
        $this->assertSame('owner', $log->username);
    }

    public function test_revoking_someone_you_cannot_edit_is_refused()
    {
        $other = self::factory()->user->create(['role' => 'administrator']);
        $uuid = $this->addPassword($other, 'Theirs', 5);

        $editor = self::factory()->user->create(['role' => 'editor']);
        wp_set_current_user($editor);

        $result = AppPasswords::revoke($other, $uuid);

        $this->assertWPError($result);
        $this->assertSame('forbidden', $result->get_error_code());
        $this->assertNotNull(\WP_Application_Passwords::get_user_application_password($other, $uuid));
    }

    /**
     * WooCommerce's shop manager holds list_users and edit_users, and Woo denies it
     * edit_user on administrators. Core then hides an administrator's application
     * passwords from it, so this list must too, and must not offer to revoke them.
     */
    public function test_a_shop_manager_does_not_see_or_revoke_an_administrators_passwords()
    {
        $adminUuid = $this->addPassword($this->admin, 'Owner phone', 10, 1);
        $customer = self::factory()->user->create(['role' => 'subscriber', 'user_login' => 'customer']);
        $this->addPassword($customer, 'Customer app', 10, 1);

        add_role('fls_test_shop_manager', 'Shop manager', ['read' => true, 'list_users' => true, 'edit_users' => true]);
        $manager = self::factory()->user->create(['role' => 'fls_test_shop_manager']);
        $denyAdmins = function ($caps, $cap, $userId, $args) {
            if ($cap === 'edit_user' && !empty($args[0]) && user_can((int)$args[0], 'manage_options') && !user_can($userId, 'manage_options')) {
                return ['do_not_allow'];
            }
            return $caps;
        };
        add_filter('map_meta_cap', $denyAdmins, 10, 4);

        try {
            wp_set_current_user($manager);
            AppPasswords::reset();

            $logins = array_column(AppPasswords::all(), 'user_login');
            $revoke = AppPasswords::revoke($this->admin, $adminUuid);
        } finally {
            remove_filter('map_meta_cap', $denyAdmins, 10);
            remove_role('fls_test_shop_manager');
        }

        $this->assertSame(['customer'], $logins);
        $this->assertSame(1, AppPasswords::hiddenUsers());
        $this->assertWPError($revoke);
        $this->assertNotNull(\WP_Application_Passwords::get_user_application_password($this->admin, $adminUuid));
    }

    public function test_the_check_does_not_claim_a_pass_when_the_list_was_cut_short()
    {
        $this->addPassword($this->admin, 'In use', 10, 1);
        $this->addPassword(self::factory()->user->create(), 'Also in use', 10, 1);

        $limit = new \ReflectionProperty(AppPasswords::class, 'maxUsers');
        $limit->setAccessible(true);
        $limit->setValue(null, 1);

        try {
            AppPasswords::reset();
            $findings = (new AppPasswordsCheck())->run();
            $truncated = AppPasswords::isTruncated();
            $rows = AppPasswords::all();
        } finally {
            $limit->setValue(null, AppPasswords::MAX_USERS);
        }

        $this->assertTrue($truncated);
        $this->assertCount(1, $rows);
        $this->assertSame([], $findings, 'No "every password is in use" claim about passwords it did not read');
    }

    /** Nothing unused among what this viewer can see says nothing about what they cannot. */
    public function test_the_check_does_not_claim_a_pass_over_users_it_could_not_see()
    {
        $other = self::factory()->user->create(['role' => 'administrator']);
        $this->addPassword($other, 'Old and hidden', 300, 200);

        add_role('fls_test_lister', 'Lister', ['read' => true, 'list_users' => true]);
        wp_set_current_user(self::factory()->user->create(['role' => 'fls_test_lister']));

        try {
            AppPasswords::reset();
            $findings = (new AppPasswordsCheck())->run();
        } finally {
            remove_role('fls_test_lister');
        }

        $this->assertSame([], $findings);
        $this->assertSame(1, AppPasswords::hiddenUsers());
    }

    /**
     * The meta is network-wide. A network admin on one site manages that site's members,
     * so revoking "all unused" there cannot reach another site's integrations.
     */
    public function test_on_multisite_the_list_is_this_sites_members()
    {
        if (!is_multisite()) {
            $this->markTestSkipped('Multisite only: run with WP_MULTISITE=1.');
        }

        grant_super_admin($this->admin);
        $this->addPassword($this->admin, 'Owner phone', 10, 1);

        $outsider = self::factory()->user->create(['user_login' => 'outsider']);
        $this->addPassword($outsider, 'Elsewhere', 300, 200);
        remove_user_from_blog($outsider, get_current_blog_id());

        AppPasswords::reset();
        $logins = array_column(AppPasswords::all(), 'user_login');

        $this->assertContains('owner', $logins);
        $this->assertNotContains('outsider', $logins);
    }

    public function test_revoke_unused_leaves_the_ones_in_use()
    {
        $kept = $this->addPassword($this->admin, 'In use', 300, 3);
        $this->addPassword($this->admin, 'Stale', 300, 200);
        $this->addPassword($this->admin, 'Never', 200);

        $this->assertSame(2, AppPasswords::revokeUnused());

        AppPasswords::reset();
        $left = AppPasswords::all();
        $this->assertCount(1, $left);
        $this->assertSame($kept, $left[0]['uuid']);
    }

    /** The list reads users and meta in a fixed number of queries, however many users hold passwords. */
    public function test_listing_does_not_query_per_user()
    {
        global $wpdb;

        foreach (range(1, 25) as $i) {
            $this->addPassword(self::factory()->user->create(), 'App ' . $i, 10, 1);
        }

        wp_cache_flush();
        AppPasswords::reset();

        $before = $wpdb->num_queries;
        $rows = AppPasswords::all();
        $queries = $wpdb->num_queries - $before;

        $this->assertCount(25, $rows);
        $this->assertLessThan(10, $queries, "Listing 25 users took $queries queries");
    }

    public function test_the_endpoint_returns_the_list_and_whether_they_can_sign_in()
    {
        $this->addPassword($this->admin, 'Mobile app', 30, 2);

        $result = AppPasswordsController::index(new \WP_REST_Request('GET', '/fluent-auth/app-passwords'));

        $this->assertCount(1, $result['passwords']);
        $this->assertSame(90, $result['unused_days']);
        $this->assertTrue($result['available']);
    }

    private function allowRoles($roles)
    {
        update_option('__fls_auth_settings', array_merge(Helper::getAuthSettings(), ['app_password_roles' => $roles]));
        Helper::resetStatics();
        AppPasswords::reset();
    }

    /**
     * @return string 'yes', or the reason core gives
     */
    private function canSignIn($userId)
    {
        [$password] = \WP_Application_Passwords::create_new_application_password($userId, ['name' => 'Sign-in ' . wp_rand()]);

        add_filter('application_password_is_api_request', '__return_true');
        $result = wp_authenticate_application_password(null, get_userdata($userId)->user_login, $password);
        remove_filter('application_password_is_api_request', '__return_true');

        return is_wp_error($result) ? $result->get_error_code() : ($result instanceof \WP_User ? 'yes' : 'not checked');
    }

    public function test_only_the_chosen_roles_can_sign_in_with_one()
    {
        $editor = self::factory()->user->create(['role' => 'editor']);
        $both = self::factory()->user->create(['role' => 'editor']);
        get_userdata($both)->add_role('author');

        $this->assertSame(['yes', 'yes', 'yes'], array_map([$this, 'canSignIn'], [$this->admin, $editor, $both]), 'no choice means every role');

        $this->allowRoles(['administrator', 'author']);
        $refused = 'application_passwords_disabled_for_user';
        $this->assertSame(['yes', $refused, 'yes'], array_map([$this, 'canSignIn'], [$this->admin, $editor, $both]));
        $this->assertFalse(wp_is_application_passwords_available_for_user($editor), 'the profile screen asks the same');

        $this->allowRoles([]);
        $this->assertSame('yes', $this->canSignIn($editor));
    }

    public function test_a_refusal_by_another_plugin_stands()
    {
        $this->allowRoles(['administrator']);
        add_filter('wp_is_application_passwords_available_for_user', '__return_false', 5);

        try {
            $this->assertFalse(wp_is_application_passwords_available_for_user($this->admin));
        } finally {
            remove_filter('wp_is_application_passwords_available_for_user', '__return_false', 5);
        }
    }

    public function test_the_list_marks_passwords_whose_role_is_not_allowed()
    {
        $editor = self::factory()->user->create(['role' => 'editor']);
        $this->addPassword($editor, 'Zapier');
        $this->addPassword($this->admin, 'Mobile app');
        $this->allowRoles(['administrator']);
        if (is_multisite()) {
            grant_super_admin($this->admin);
        }

        $this->assertEquals(['Zapier' => true, 'Mobile app' => false], array_column(AppPasswords::all(), 'role_blocked', 'name'));
    }

    public function test_the_settings_screen_gets_how_many_there_are_per_role()
    {
        $editor = self::factory()->user->create(['role' => 'editor']);
        $this->addPassword($editor, 'Zapier');
        $this->addPassword($editor, 'Backup');
        $this->addPassword($this->admin, 'Mobile app');

        $counts = SettingsController::getSettings(new \WP_REST_Request('GET', '/fluent-auth/settings'))['app_password_counts'];

        $this->assertEqualsCanonicalizing([
            ['roles' => ['administrator'], 'count' => 1],
            ['roles' => ['editor'], 'count' => 2]
        ], $counts);
    }

    /** jQuery leaves an emptied list out of the request, and other clients send an empty string. */
    public function test_an_emptied_role_list_is_saved_as_every_role()
    {
        foreach ([null, ''] as $emptied) {
            $this->allowRoles([]);
            $posted = array_merge(Helper::getAuthSettings(), ['app_password_roles' => ['administrator']]);
            $this->assertSame(['administrator'], $this->savedRoles($posted));

            $posted['app_password_roles'] = $emptied;
            $this->assertSame([], $this->savedRoles(array_filter($posted, function ($value) {
                return $value !== null;
            })));
        }
    }

    private function savedRoles($posted)
    {
        $request = new \WP_REST_Request('POST', '/fluent-auth/settings');
        $request->set_body_params(['settings' => $posted]);

        $this->assertIsArray(SettingsController::updateSettings($request));
        Helper::resetStatics();

        return Helper::getSetting('app_password_roles');
    }

    public function test_the_security_check_points_at_unused_passwords()
    {
        $check = new AppPasswordsCheck();

        $this->assertSame(Finding::STATE_PASSED, $check->run()[0]->toArray()['state']);

        $this->addPassword($this->admin, 'Stale', 300, 200);
        $finding = $check->run()[0]->toArray();

        $this->assertSame(Finding::STATE_OPEN, $finding['state']);
        $this->assertSame('settings_app_passwords', $finding['route']);
        $this->assertStringContainsString('"Stale" of owner', implode(' ', $finding['details']));
    }
}
