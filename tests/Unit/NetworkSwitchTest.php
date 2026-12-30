<?php

namespace FluentAuth\Tests\Unit;

use FluentAuth\App\Helpers\Activator;
use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Http\Controllers\TwoFaEncryptionController;
use FluentAuth\App\Modules\Network\NetworkMode;
use FluentAuth\App\Modules\Network\NetworkSwitch;
use FluentAuth\App\Modules\Network\NetworkSwitchPage;
use FluentAuth\App\Services\TwoFa\FactorStore;
use FluentAuth\App\Services\TwoFa\RecoveryCodes;
use FluentAuth\App\Services\TwoFa\SecretKey;
use FluentAuth\App\Services\TwoFa\TotpProvider;
use FluentAuth\App\Services\TwoFa\TotpTwoFaMethod;
use FluentAuth\App\Services\TwoFa\WebAuthn\PasskeyStore;

/**
 * Going from a setup per site to one, without anybody losing the way they sign in.
 */
class NetworkSwitchTest extends BaseTestCase
{
    use SwitchesNetworkMode;

    /** @var int */
    private $shop;

    /** @var int */
    private $members;

    /** @var int */
    private $user;

    /** @var string what the filter answers with */
    private $key = '';

    public function setUp(): void
    {
        parent::setUp();
        $this->requireMultisite();

        $this->shop = self::factory()->blog->create(['path' => '/shop/']);
        $this->members = self::factory()->blog->create(['domain' => 'members.test', 'path' => '/']);
        $this->user = self::factory()->user->create(['role' => 'subscriber']);

        add_filter('fluent_auth/secret_key_material', [$this, 'key']);
        $this->activateForNetwork();
        FactorStore::resetTableState();
    }

    public function tearDown(): void
    {
        if (is_multisite()) {
            while (ms_is_switched()) {
                restore_current_blog();
            }

            NetworkMode::reset();
            FactorStore::resetTableState();
        }

        remove_filter('fluent_auth/secret_key_material', [$this, 'key']);
        remove_all_actions('network_admin_edit_' . NetworkSwitchPage::ACTION);
        unset($_REQUEST['_wpnonce']);
        wp_set_current_user(0);

        parent::tearDown();
    }

    public function key()
    {
        return $this->key;
    }

    // ------------------------------------------------------------- what is carried over

    public function test_every_method_from_every_site_works_afterwards()
    {
        $secret = $this->on($this->shop, function () {
            $secret = $this->pairApp($this->user, 100);
            $this->addPasskey($this->user, 'shop-key', 7);

            return $secret;
        });

        $codes = $this->on($this->shop, function () {
            return RecoveryCodes::generate($this->user);
        });

        $this->on($this->members, function () {
            $this->addPasskey($this->user, 'members-key', 3);
        });

        $this->addPasskey($this->user, 'main-key', 1);

        $this->assertTrue(NetworkSwitch::run());
        $this->assertTrue(NetworkMode::isOn());

        $this->assertSame($secret, TotpTwoFaMethod::getSecret($this->user));
        $this->assertTrue(RecoveryCodes::consume($this->user, $codes[0]));
        $this->assertSame(9, RecoveryCodes::countRemaining($this->user));

        $keys = [];
        foreach (FactorStore::forUser($this->user, FactorStore::TYPE_PASSKEY) as $row) {
            $meta = FactorStore::readMeta($row);
            $keys[$row->identifier] = [(int)$row->counter, $row->label, isset($meta['rp_id']) ? $meta['rp_id'] : null, $meta['algorithm']];
        }

        $this->assertEquals([
            'main-key'    => [1, 'main-key', WP_TESTS_DOMAIN, -7],
            'shop-key'    => [7, 'shop-key', WP_TESTS_DOMAIN, -7],
            'members-key' => [3, 'members-key', 'members.test', -7]
        ], $keys);
    }

    public function test_the_app_used_last_is_the_one_that_stays()
    {
        $older = self::factory()->user->create();
        $main = $this->pairApp($this->user, 500);
        $this->pairApp($older, 100);

        $this->on($this->shop, function () use ($older) {
            $this->pairApp($this->user, 400);
            $this->pairApp($older, 200);
        });

        $newest = $this->on($this->members, function () use ($older) {
            return $this->pairApp($older, 300);
        });

        $this->assertSame(2, NetworkSwitch::countPeopleWithSeveralApps());
        $this->assertTrue(NetworkSwitch::run());

        $this->assertSame($main, TotpTwoFaMethod::getSecret($this->user));
        $this->assertSame($newest, TotpTwoFaMethod::getSecret($older));

        $rows = FactorStore::forUser($older, FactorStore::TYPE_TOTP);
        $this->assertCount(1, $rows);
        $this->assertSame(300, (int)$rows[0]->counter, 'A code that was used stays used.');
    }

    public function test_somebody_with_one_app_is_not_counted()
    {
        $this->on($this->shop, function () {
            $this->pairApp($this->user, 100);
            $this->addPasskey($this->user, 'shop-key', 1);
        });
        $this->addPasskey($this->user, 'main-key', 1);

        $this->assertSame(0, NetworkSwitch::countPeopleWithSeveralApps());
    }

    public function test_a_setup_nobody_finished_and_a_spent_code_stay_behind()
    {
        $codes = $this->on($this->shop, function () {
            $codes = RecoveryCodes::generate($this->user);
            RecoveryCodes::consume($this->user, $codes[0]);
            FactorStore::insert(['user_id' => $this->user, 'type' => FactorStore::TYPE_TOTP, 'status' => FactorStore::STATUS_PENDING, 'secret' => TotpProvider::generateSecret()]);

            return $codes;
        });

        $this->assertTrue(NetworkSwitch::run());

        $this->assertFalse(RecoveryCodes::consume($this->user, $codes[0]));
        $this->assertTrue(RecoveryCodes::consume($this->user, $codes[1]));
        $this->assertSame([], FactorStore::forUser($this->user, FactorStore::TYPE_TOTP, null));
    }

    public function test_every_site_keeps_its_own_rows_and_a_second_run_adds_nothing()
    {
        $main = $this->pairApp($this->user, 50);
        $shop = $this->on($this->shop, function () {
            $secret = $this->pairApp($this->user, 100);
            RecoveryCodes::generate($this->user);
            $this->addPasskey($this->user, 'shop-key', 1);

            return $secret;
        });

        $this->assertTrue(NetworkSwitch::run());
        $this->switchOff();
        $this->assertTrue(NetworkSwitch::run());

        $this->assertCount(12, FactorStore::forUser($this->user));
        $this->assertSame($shop, TotpTwoFaMethod::getSecret($this->user));
        $this->assertSame(FactorStore::DB_VERSION, get_option(FactorStore::NETWORK_VERSION_OPTION), 'Each table is upgraded by its own version.');

        $this->switchOff();
        $this->assertSame($main, TotpTwoFaMethod::getSecret($this->user));
        $this->assertCount(1, FactorStore::forUser($this->user));
        $this->assertCount(12, $this->on($this->shop, function () {
            return FactorStore::forUser($this->user);
        }));
    }

    public function test_a_second_click_does_not_undo_what_people_did_since()
    {
        $this->assertTrue(NetworkSwitch::run());
        $this->addPasskey($this->user, 'new-key', 1);

        $this->assertTrue(NetworkSwitch::run());
        $this->assertSame(1, PasskeyStore::countForUser($this->user));
    }

    public function test_more_rows_than_one_batch_are_all_copied()
    {
        $this->on($this->shop, function () {
            for ($i = 1; $i <= NetworkSwitch::BATCH_SIZE + 1; $i++) {
                FactorStore::insert(['user_id' => $this->user, 'type' => FactorStore::TYPE_RECOVERY, 'identifier' => 'code-' . $i]);
            }
        });

        $this->assertTrue(NetworkSwitch::run());
        $this->assertSame(NetworkSwitch::BATCH_SIZE + 1, RecoveryCodes::countRemaining($this->user));
    }

    /** A site can say it has the table and not have it, after half a restore. */
    public function test_a_site_that_lost_its_table_does_not_hide_the_others()
    {
        global $wpdb;

        $this->on($this->shop, function () {
            $this->pairApp($this->user, 100);
        });

        foreach ([get_main_site_id(), $this->members] as $site) {
            $this->on($site, function () use ($wpdb) {
                $wpdb->query('DROP TABLE IF EXISTS ' . FactorStore::table());
                update_option(FactorStore::VERSION_OPTION, FactorStore::DB_VERSION);
                $this->assertFalse(FactorStore::hasTable());
            });
        }

        $this->assertFalse(FactorStore::hasTable(), 'Remembered for the main site only.');
        $this->assertTrue(NetworkSwitch::run());
        $this->assertTrue(TotpTwoFaMethod::isEnrolled($this->user));
    }

    public function test_times_are_shown_on_the_main_sites_clock()
    {
        update_option('timezone_string', '');
        update_option('gmt_offset', 6);

        $this->on($this->shop, function () {
            update_option('timezone_string', '');
            update_option('gmt_offset', -5);
            FactorStore::insert(['user_id' => $this->user, 'type' => FactorStore::TYPE_PASSKEY, 'identifier' => 'k', 'created_at' => '2026-12-01 08:00:00', 'last_used_at' => '2026-12-02 08:00:00']);
        });

        $this->assertTrue(NetworkSwitch::run());

        $row = FactorStore::forUser($this->user)[0];
        $this->assertSame(['2026-12-01 19:00:00', '2026-12-02 19:00:00'], [$row->created_at, $row->last_used_at]);
    }

    // ------------------------------------------------------------- encrypted secrets

    public function test_a_secret_that_was_encrypted_never_ends_up_in_the_clear()
    {
        $this->requireEncryption();
        $this->key = 'the key in wp-config.php';
        $other = self::factory()->user->create();
        $this->pairApp($other, 1);

        $secret = $this->on($this->shop, function () {
            SecretKey::adopt();

            return $this->pairApp($this->user, 100);
        });

        $this->assertTrue(NetworkSwitch::run());

        $this->assertSame($secret, TotpTwoFaMethod::getSecret($this->user));
        $this->assertNotSame('', TotpTwoFaMethod::getSecret($other));

        global $wpdb;
        $stored = $wpdb->get_col('SELECT secret FROM ' . FactorStore::table());
        $this->assertCount(2, $stored);
        foreach ($stored as $value) {
            $this->assertStringStartsWith('fa1$', $value);
        }
    }

    public function test_nothing_happens_while_the_main_sites_key_is_lost()
    {
        $this->requireEncryption();
        $this->key = 'first';
        SecretKey::adopt();
        $this->key = 'second';

        $this->on($this->shop, function () {
            $this->addPasskey($this->user, 'shop-key', 1);
        });

        $this->assertWPError(NetworkSwitch::run());
        $this->assertFalse(NetworkMode::isOn());
        $this->assertSame([], FactorStore::forUser($this->user));

        ob_start();
        (new NetworkSwitchPage())->render();
        $page = ob_get_clean();
        $this->assertStringContainsString('encryption key', $page);
        $this->assertStringNotContainsString('<form', $page);
    }

    /** It says apps are kept, and one that cannot be read is not. */
    public function test_nothing_happens_while_another_sites_key_is_lost()
    {
        $this->requireEncryption();
        $this->key = 'first';

        $secret = $this->on($this->shop, function () {
            update_option('blogname', 'Shop');
            SecretKey::adopt();
            $this->addPasskey($this->user, 'shop-key', 1);

            return $this->pairApp($this->user, 100);
        });

        $this->key = '';
        $result = NetworkSwitch::run();
        $this->assertWPError($result);
        $this->assertStringContainsString('"Shop"', $result->get_error_message());
        $this->assertFalse(NetworkMode::isOn());

        $this->key = 'first';
        $this->assertTrue(NetworkSwitch::run());
        $this->assertSame($secret, TotpTwoFaMethod::getSecret($this->user));
    }

    public function test_a_key_lost_for_good_does_not_stop_the_rest()
    {
        $this->requireEncryption();
        $this->key = 'first';

        $this->on($this->shop, function () {
            SecretKey::adopt();
            $this->pairApp($this->user, 100);
            $this->addPasskey($this->user, 'shop-key', 1);

            $this->key = 'second';
            $this->assertFalse(SecretKey::isHealthy());
            TwoFaEncryptionController::disable(new \WP_REST_Request());
        });

        $this->assertTrue(NetworkSwitch::run());
        $this->assertFalse(TotpTwoFaMethod::isEnrolled($this->user));
        $this->assertSame(1, PasskeyStore::countForUser($this->user));
    }

    /** The second of two clicks waits, and then finds the work done. */
    public function test_a_run_that_waited_for_another_one_does_not_empty_the_table()
    {
        $this->on($this->shop, function () {
            $this->addPasskey($this->user, 'shop-key', 1);
        });

        $otherRun = function ($query) use (&$otherRun) {
            if (strpos($query, 'GET_LOCK') !== false) {
                remove_filter('query', $otherRun);
                $this->assertFalse(get_site_option(NetworkMode::OPTION));
                $GLOBALS['wpdb']->insert($GLOBALS['wpdb']->sitemeta, ['site_id' => get_current_network_id(), 'meta_key' => NetworkMode::OPTION, 'meta_value' => 'yes']);
                NetworkMode::asIfOn(function () {
                    $this->addPasskey($this->user, 'made-since', 1);
                });
            }

            return $query;
        };
        add_filter('query', $otherRun);

        $this->assertTrue(NetworkSwitch::run());

        wp_cache_flush();
        NetworkMode::reset();
        $this->assertTrue(NetworkMode::isOn());
        $this->assertSame(['made-since'], array_column(FactorStore::forUser($this->user), 'identifier'));
    }

    public function test_nothing_happens_while_another_run_does_not_finish()
    {
        $this->addPasskey($this->user, 'main-key', 1);
        $busy = function ($query) {
            return strpos($query, 'GET_LOCK') !== false ? 'SELECT 0' : $query;
        };
        add_filter('query', $busy);
        $result = NetworkSwitch::run();
        remove_filter('query', $busy);

        $this->assertWPError($result);
        $this->assertSame('already_running', $result->get_error_code());
        $this->assertFalse(NetworkMode::isOn());
        $this->assertSame([], NetworkMode::asIfOn(function () {
            FactorStore::resetTableState();

            return FactorStore::forUser($this->user);
        }));
    }

    /**
     * @dataProvider writesThatCanFail
     */
    public function test_the_mode_stays_off_when_something_cannot_be_written($query)
    {
        $main = $this->pairApp($this->user, 1);
        $this->on($this->shop, function () {
            $this->pairApp($this->user, 2);
            $this->addPasskey($this->user, 'shop-key', 1);
        });

        $this->assertWPError($this->runWhileFailing($query, 'shop-key'));
        $this->assertFalse(NetworkMode::isOn());
        $this->assertSame($main, TotpTwoFaMethod::getSecret($this->user));
        $this->assertCount(1, FactorStore::forUser($this->user));
    }

    public function writesThatCanFail()
    {
        return ['copying a row' => ['INSERT INTO'], 'emptying the table' => ['DELETE FROM']];
    }

    public function test_a_code_used_after_a_run_that_failed_does_not_work_again()
    {
        $codes = $this->on($this->shop, function () {
            $codes = RecoveryCodes::generate($this->user);
            $this->addPasskey($this->user, 'shop-key', 1);

            return $codes;
        });

        $this->assertWPError($this->runWhileFailing('INSERT INTO', 'shop-key'));

        $this->on($this->shop, function () use ($codes) {
            $this->assertTrue(RecoveryCodes::consume($this->user, $codes[0]));
        });

        $this->assertTrue(NetworkSwitch::run());
        $this->assertFalse(RecoveryCodes::consume($this->user, $codes[0]));
        $this->assertTrue(RecoveryCodes::consume($this->user, $codes[1]));
    }

    // ------------------------------------------------------------- the screen

    public function test_the_screen_switches_it_on_for_a_network_admin_only()
    {
        NetworkMode::register();
        $admin = self::factory()->user->create(['role' => 'administrator']);
        wp_set_current_user($admin);
        $_REQUEST['_wpnonce'] = wp_create_nonce(NetworkSwitchPage::ACTION);

        $this->assertSame('died', $this->submit());
        $this->assertFalse(NetworkMode::isOn());

        grant_super_admin($admin);
        $_REQUEST['_wpnonce'] = 'wrong';
        $this->assertSame('died', $this->submit());
        $this->assertFalse(NetworkMode::isOn());

        $_REQUEST['_wpnonce'] = wp_create_nonce(NetworkSwitchPage::ACTION);
        $this->assertSame(network_admin_url('admin.php?page=fluent-auth'), $this->submit());
        $this->assertTrue(NetworkMode::isOn());
    }

    public function test_the_screen_says_how_many_people_lose_an_app()
    {
        $this->pairApp($this->user, 1);
        $this->assertStringNotContainsString('more than one site', $this->page());

        $this->on($this->shop, function () {
            $this->pairApp($this->user, 2);
        });
        $this->assertStringContainsString('1 person has an authenticator app on more than one site', $this->page());
    }

    public function test_the_screen_is_there_only_while_the_mode_is_off_and_the_network_uses_the_plugin()
    {
        $hook = 'network_admin_edit_' . NetworkSwitchPage::ACTION;

        update_site_option('active_sitewide_plugins', []);
        NetworkMode::register();
        $this->assertFalse(has_action($hook));

        $this->switchOn();
        $this->assertFalse(has_action($hook));

        update_site_option(NetworkMode::OPTION, 'no');
        NetworkMode::reset();
        NetworkMode::register();
        $this->assertTrue(has_action($hook));
    }

    // ------------------------------------------------------------- activation

    public function test_a_network_new_to_the_plugin_starts_with_one_setup()
    {
        delete_option('__fluent_security_db_version');

        Activator::activate(true);

        $this->assertTrue(NetworkMode::isOn());
        $this->assertNotFalse(get_option('__fluent_security_db_version'));
        $this->assertFalse(get_blog_option($this->shop, '__fluent_security_db_version'), 'The other sites need no tables.');
    }

    public function test_a_network_that_used_it_before_keeps_a_setup_per_site()
    {
        delete_option('__fluent_security_db_version');
        update_blog_option($this->shop, '__fluent_security_db_version', '1.0.0');

        Activator::activate(true);

        $this->assertFalse(NetworkMode::isOn());
        $this->assertNotFalse(get_blog_option($this->members, '__fluent_security_db_version'));
    }

    // ------------------------------------------------------------- helpers

    private function activateForNetwork()
    {
        update_site_option('active_sitewide_plugins', [
            plugin_basename(FLUENT_AUTH_PLUGIN_PATH . 'fluent-security.php') => time()
        ]);
        delete_site_option(NetworkMode::OPTION);
        NetworkMode::reset();
        Helper::resetStatics();
    }

    private function switchOff()
    {
        update_site_option(NetworkMode::OPTION, 'no');
        NetworkMode::reset();
        FactorStore::resetTableState();
    }

    /** Fails one kind of write to the network's table: the row named, or the emptying. */
    private function runWhileFailing($start, $row)
    {
        $break = function ($query) use ($start, $row) {
            $isIt = strpos($query, $start) === 0
                && strpos($query, 'fls_network_factors') !== false
                && ($start === 'DELETE FROM' || strpos($query, $row) !== false);

            return $isIt ? 'SELECT * FROM no_such_table' : $query;
        };
        $GLOBALS['wpdb']->suppress_errors();
        add_filter('query', $break);

        try {
            return NetworkSwitch::run();
        } finally {
            remove_filter('query', $break);
            $GLOBALS['wpdb']->suppress_errors(false);
        }
    }

    private function requireEncryption()
    {
        if (!SecretKey::isSupported()) {
            $this->markTestSkipped('OpenSSL is needed.');
        }
    }

    private function on($site, $callback)
    {
        FactorStore::resetTableState();
        switch_to_blog($site);

        try {
            return $callback();
        } finally {
            restore_current_blog();
            FactorStore::resetTableState();
        }
    }

    private function pairApp($user, $counter)
    {
        $secret = TotpProvider::generateSecret();
        $this->assertTrue(TotpTwoFaMethod::activate($user, $secret, $counter));

        return $secret;
    }

    private function addPasskey($user, $id, $counter)
    {
        $this->assertIsInt(PasskeyStore::add($user, [
            'credential_id' => $id,
            'public_key'    => 'pem',
            'sign_count'    => $counter,
            'algorithm'     => -7
        ], $id));
    }

    private function page()
    {
        ob_start();
        (new NetworkSwitchPage())->render();

        return ob_get_clean();
    }

    private function submit()
    {
        $trap = function ($location) {
            throw new \RuntimeException($location);
        };
        add_filter('wp_redirect', $trap);

        try {
            do_action('network_admin_edit_' . NetworkSwitchPage::ACTION);
        } catch (\WPDieException $e) {
            return 'died';
        } catch (\RuntimeException $e) {
            return $e->getMessage();
        } finally {
            remove_filter('wp_redirect', $trap);
        }

        return '';
    }
}
