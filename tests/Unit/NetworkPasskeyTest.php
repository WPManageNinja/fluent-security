<?php

namespace FluentAuth\Tests\Unit;

use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Hooks\Handlers\TwoFaProfileHandler;
use FluentAuth\App\Modules\Network\NetworkMode;
use FluentAuth\App\Modules\Network\NetworkSwitch;
use FluentAuth\App\Modules\Network\NetworkSwitchPage;
use FluentAuth\App\Services\TwoFa\AuthFactor;
use FluentAuth\App\Services\TwoFa\FactorStore;
use FluentAuth\App\Services\TwoFa\PasskeyLogin;
use FluentAuth\App\Services\TwoFa\PasskeyTwoFaMethod;
use FluentAuth\App\Services\TwoFa\RecoveryCodes;
use FluentAuth\App\Services\TwoFa\TotpTwoFaMethod;
use FluentAuth\App\Services\TwoFa\TwoFaService;
use FluentAuth\App\Services\TwoFa\WebAuthn\Assertion;
use FluentAuth\App\Services\TwoFa\WebAuthn\Base64Url;
use FluentAuth\App\Services\TwoFa\WebAuthn\PasskeyStore;
use FluentAuth\App\Services\TwoFa\WebAuthn\Registration;
use FluentAuth\App\Services\TwoFa\WebAuthn\RelyingParty;

/**
 * Passkeys belong to a domain, and one account can be used on several.
 */
class NetworkPasskeyTest extends BaseTestCase
{
    use SwitchesNetworkMode;

    /** @var int[] host => site id */
    private $sites = [];

    /** @var \WP_User */
    private $user;

    public function setUp(): void
    {
        parent::setUp();
        $this->requireMultisite();

        $this->sites['example.org'] = get_main_site_id();
        foreach (['shop.example.org', 'brand.test', 'notexample.org'] as $host) {
            $this->sites[$host] = self::factory()->blog->create(['domain' => $host, 'path' => '/']);
        }
        foreach ($this->sites as $host => $id) {
            update_blog_option($id, 'home', 'https://' . $host);
            update_blog_option($id, 'siteurl', 'https://' . $host);
        }

        update_option('__fls_auth_settings', array_merge(Helper::getAuthSettings(), [
            'passkey_2fa'       => 'yes',
            'passkey_2fa_roles' => ['administrator'],
            'totp_2fa'          => 'yes',
            'totp_2fa_roles'    => ['administrator']
        ]));
        Helper::resetStatics();
        FactorStore::ensureTable();

        $this->user = self::factory()->user->create_and_get(['role' => 'administrator']);
    }

    public function tearDown(): void
    {
        if (is_multisite()) {
            while (ms_is_switched()) {
                restore_current_blog();
            }

            NetworkMode::reset();
        }

        wp_set_current_user(0);
        parent::tearDown();
    }

    // ------------------------------------------------------------- which domain

    public function test_sites_below_the_main_domain_share_it()
    {
        $this->assertSame('shop.example.org', $this->on('shop.example.org', [RelyingParty::class, 'getId']), 'Each has its own while the mode is off.');

        $this->switchNetwork();

        $this->assertSame('example.org', RelyingParty::getId());
        $this->assertSame('example.org', $this->on('shop.example.org', [RelyingParty::class, 'getId']));
        $this->assertSame('brand.test', $this->on('brand.test', [RelyingParty::class, 'getId']));
        $this->assertSame('notexample.org', $this->on('notexample.org', [RelyingParty::class, 'getId']));
    }

    public function test_a_passkey_the_main_site_already_had_opens_a_subdomain()
    {
        $key = $this->makePasskey('example.org');
        RecoveryCodes::generate($this->user);
        $this->switchNetwork();

        $this->on('shop.example.org', function () use ($key) {
            $this->assertSame('example.org', $this->optionsOffered()['rpId']);
            $this->assertTrue($this->signIn($key, 'https://shop.example.org'));
            $this->assertFalse($this->signIn($key, 'https://evil.example.org'), 'Only pages of this site may ask.');
        });
    }

    public function test_a_passkey_made_on_a_subdomain_opens_the_main_site()
    {
        $this->switchNetwork();
        RecoveryCodes::generate($this->user);

        $key = $this->on('shop.example.org', function () {
            return $this->makePasskey('example.org', 'https://shop.example.org');
        });

        $this->assertSame('example.org', $this->optionsOffered()['rpId']);
        $this->assertTrue($this->signIn($key, 'https://example.org'));
    }

    public function test_the_passkey_button_works_across_subdomains()
    {
        $settings = Helper::getAuthSettings();
        $settings['passkey_primary_login'] = 'yes';
        update_option('__fls_auth_settings', $settings);
        $key = $this->makePasskey('example.org');
        $this->switchNetwork();

        $this->on('shop.example.org', function () use ($key) {
            $issued = PasskeyLogin::issueChallenge();
            $this->assertSame('example.org', $issued['options']['rpId']);

            $signedIn = PasskeyLogin::authenticate($issued['token'], $key->createAssertionResponse([
                'challenge' => Base64Url::decode($issued['options']['challenge']),
                'origin'    => 'https://shop.example.org'
            ]));
            $this->assertInstanceOf(\WP_User::class, $signedIn);
            $this->assertSame($this->user->ID, $signedIn->ID);
        });
    }

    // ------------------------------------------------------------- made for one site

    public function test_a_passkey_from_before_the_switch_still_opens_its_own_site()
    {
        $key = $this->makeOldPasskey('shop.example.org');
        RecoveryCodes::generate($this->user);
        $this->switchNetwork();

        $this->on('shop.example.org', function () use ($key) {
            $this->assertSame('shop.example.org', $this->optionsOffered()['rpId']);
            $this->assertTrue($this->signIn($key, 'https://shop.example.org'));

            $this->makePasskey('example.org', 'https://shop.example.org');
            $offered = $this->optionsOffered();
            $this->assertSame('example.org', $offered['rpId'], 'One domain at a time, and new passkeys get this one.');
            $this->assertCount(1, $offered['allowCredentials']);
        });
    }

    /** The account is shared, so a site where the passkey cannot be used is not a way past it. */
    public function test_a_password_alone_does_not_open_a_site_where_the_passkey_does_not_work()
    {
        $this->makePasskey('example.org');
        $codes = RecoveryCodes::generate($this->user);
        $this->switchNetwork();

        $this->on('brand.test', function () use ($codes) {
            $method = $this->methodAsked();
            $this->assertSame('passkey', $method->getKey());

            $form = $this->form();
            $this->assertStringContainsString('only works on example.org', $form);
            $this->assertStringContainsString('name="login_passcode"', $form);
            $this->assertStringNotContainsString('fls_passkey_start', $form);
            $this->assertStringNotContainsString('fls_passkey_config', $form);

            $this->assertTrue($method->verifyProof($this->user, (object)[PasskeyTwoFaMethod::CHALLENGE_COLUMN => ''], ['login_passcode' => $codes[0]]));
        });
    }

    public function test_an_authenticator_app_is_asked_for_instead()
    {
        $this->makePasskey('example.org');
        TotpTwoFaMethod::activate($this->user, 'JBSWY3DPEHPK3PXP');
        $this->switchNetwork();

        $this->assertSame('passkey', $this->methodAsked()->getKey());
        $this->assertSame('totp', $this->on('brand.test', [$this, 'methodAsked'])->getKey());
    }

    public function test_an_app_the_network_switched_off_does_not_let_anybody_past()
    {
        $this->makePasskey('example.org');
        TotpTwoFaMethod::activate($this->user, 'JBSWY3DPEHPK3PXP');
        update_option('__fls_auth_settings', array_merge(Helper::getAuthSettings(), ['totp_2fa' => 'no']));
        $this->switchNetwork();

        $this->on('brand.test', function () {
            $this->assertSame('passkey', $this->methodAsked()->getKey());
            $this->assertStringNotContainsString('Use your authenticator app instead', $this->form(), 'It would lead back here.');
        });
    }

    public function test_somebody_with_nothing_to_type_is_told_where_to_go()
    {
        $this->makePasskey('example.org');
        $this->makePasskey('example.org');
        $this->switchNetwork();

        $this->on('brand.test', function () {
            $this->assertSame('passkey', $this->methodAsked()->getKey());
            $form = $this->form();
            $this->assertStringContainsString('only works on example.org', $form);
            $this->assertStringContainsString('Sign in there first', $form);
            $this->assertStringNotContainsString('name="login_passcode"', $form);
        });
    }

    public function test_a_site_without_https_is_not_a_way_past_it_either()
    {
        $this->makePasskey('example.org');
        RecoveryCodes::generate($this->user);
        $this->switchNetwork();
        update_blog_option($this->sites['shop.example.org'], 'home', 'http://shop.example.org');

        $this->on('shop.example.org', function () {
            $this->assertSame('passkey', $this->methodAsked()->getKey());
            $form = $this->form();
            $this->assertStringContainsString('name="login_passcode"', $form);
            $this->assertStringNotContainsString('fls_passkey_start', $form);
            $this->assertFalse(PasskeyTwoFaMethod::isAllowedForUser($this->user), 'Nobody can make one there.');
        });

        update_option('home', 'http://example.org');
        $this->assertNull($this->methodAsked(), 'No https anywhere is the same as on a single site.');
    }

    // ------------------------------------------------------------- everything else

    public function test_the_profile_says_where_a_passkey_works()
    {
        $this->makeOldPasskey('shop.example.org');
        $this->switchNetwork();

        $this->assertStringContainsString('Only works on shop.example.org', $this->profile());
        $this->assertStringNotContainsString('Only works on', $this->on('shop.example.org', [$this, 'profile']));
    }

    public function test_the_domain_is_stored_only_on_a_network_with_one_setup()
    {
        $this->makePasskey('example.org');
        $this->assertArrayNotHasKey('rp_id', FactorStore::readMeta(FactorStore::forUser($this->user)[0]));

        $this->switchNetwork();
        $this->on('brand.test', function () {
            $this->makePasskey('brand.test', 'https://brand.test');
        });
        $this->assertSame('brand.test', FactorStore::readMeta(FactorStore::forUser($this->user)[1])['rp_id']);
    }

    public function test_the_switch_screen_mentions_it_only_with_several_domains()
    {
        $page = function () {
            ob_start();
            (new NetworkSwitchPage())->render();

            return ob_get_clean();
        };
        $this->assertStringContainsString('its own domain or subdomain', $page());

        foreach (array_diff($this->sites, [get_main_site_id()]) as $site) {
            wp_delete_site($site);
        }
        $this->assertStringNotContainsString('its own domain or subdomain', $page());
    }

    // ------------------------------------------------------------- helpers

    private function on($host, $callback)
    {
        FactorStore::resetTableState();
        switch_to_blog($this->sites[$host]);

        try {
            return $callback();
        } finally {
            restore_current_blog();
            FactorStore::resetTableState();
        }
    }

    public function methodAsked()
    {
        return TwoFaService::getRequiredMethod($this->user, [AuthFactor::KNOWLEDGE]);
    }

    public function profile()
    {
        wp_set_current_user($this->user->ID);
        ob_start();
        (new TwoFaProfileHandler())->render($this->user);

        return ob_get_clean();
    }

    private function optionsOffered()
    {
        return Assertion::getRequestOptions('challenge', PasskeyStore::getUsable($this->user));
    }

    private function form()
    {
        $method = new PasskeyTwoFaMethod();
        flsDb()->table('fls_login_hashes')->insert(array_merge([
            'login_hash' => 'pending-' . get_current_blog_id(),
            'user_id'    => $this->user->ID,
            'use_type'   => 'passkey',
            'status'     => 'issued'
        ], $method->prepareChallenge($this->user)['columns']));

        return $method->renderForm(['login_hash' => 'pending-' . get_current_blog_id()]);
    }

    private function signIn(WebAuthnFixture $key, $origin)
    {
        $method = new PasskeyTwoFaMethod();
        $pending = (object)$method->prepareChallenge($this->user)['columns'];

        return $method->verifyProof($this->user, $pending, [
            'webauthn_response' => wp_json_encode($key->createAssertionResponse([
                'challenge' => Base64Url::decode($pending->{PasskeyTwoFaMethod::CHALLENGE_COLUMN}),
                'origin'    => $origin,
                'signCount' => 0
            ]))
        ]);
    }

    private function makePasskey($domain, $origin = 'https://example.org')
    {
        $key = new WebAuthnFixture($domain, $origin);
        $challenge = random_bytes(32);
        $verified = Registration::verify($key->createRegistrationResponse(['challenge' => $challenge]), $challenge);
        $this->assertIsInt(PasskeyStore::add($this->user, $verified, 'Laptop'));

        return $key;
    }

    /** Made while every site had its own setup. */
    private function makeOldPasskey($host)
    {
        return $this->on($host, function () use ($host) {
            return $this->makePasskey($host, 'https://' . $host);
        });
    }

    private function switchNetwork()
    {
        update_site_option('active_sitewide_plugins', [
            plugin_basename(FLUENT_AUTH_PLUGIN_PATH . 'fluent-security.php') => time()
        ]);
        $this->assertTrue(NetworkSwitch::run());
        $this->switchOn();
    }
}
