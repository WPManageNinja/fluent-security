<?php

namespace FluentAuth\Tests\Unit;

use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Hooks\Handlers\SocialAuthHandler;
use FluentAuth\App\Modules\Network\NetworkMode;
use FluentAuth\App\Services\AuthService;
use FluentAuth\App\Services\FacebookAuthService;
use FluentAuth\App\Services\GithubAuthService;
use FluentAuth\App\Services\GoogleAuthService;
use FluentAuth\App\Services\LinkedInAuthService;

/**
 * One callback address for a network with one setup, and a sign-in that still finishes on
 * the site where it started.
 */
class NetworkSocialLoginTest extends BaseTestCase
{
    use SwitchesNetworkMode;

    /** @var int */
    private $shop;

    /** @var int a site with a domain of its own */
    private $members;

    /** @var int a site on a subdomain of the main site */
    private $news;

    public function setUp(): void
    {
        parent::setUp();
        $this->requireMultisite();

        $this->shop = self::factory()->blog->create(['path' => '/shop/']);
        $this->members = self::factory()->blog->create(['domain' => 'members.test', 'path' => '/']);
        $this->news = self::factory()->blog->create(['domain' => 'news.' . WP_TESTS_DOMAIN, 'path' => '/']);
    }

    public function tearDown(): void
    {
        if (is_multisite()) {
            while (ms_is_switched()) {
                restore_current_blog();
            }

            NetworkMode::reset();
        }

        unset($_COOKIE['fs_auth_state']);
        $_GET = [];

        parent::tearDown();
    }

    public function test_every_site_sends_the_provider_the_address_the_panel_shows()
    {
        $shown = $this->callbacks();
        $this->assertNotSame($shown, $this->callbacks($this->shop), 'Each site has its own while the mode is off.');

        $this->switchOn();

        $this->assertSame($shown, $this->callbacks());
        $this->assertSame($shown, $this->callbacks($this->shop));
        $this->assertSame($shown, $this->callbacks($this->news));
    }

    public function test_the_answer_goes_back_to_the_site_that_asked()
    {
        $this->switchOn();

        foreach ([$this->shop, $this->news] as $site) {
            switch_to_blog($site);
            $state = AuthService::setStateToken();
            $login = wp_login_url();
            restore_current_blog();

            $url = AuthService::getStartingSiteUrl([
                'fs_auth'     => 'github',
                'code'        => '4/a+b=c&d',
                'state'       => $state,
                'redirect_to' => 'https://elsewhere.example/'
            ]);

            $this->assertStringStartsWith($login . '?', $url);
            wp_parse_str(wp_parse_url($url, PHP_URL_QUERY), $query);
            $this->assertSame(['fs_auth' => 'github', 'code' => '4/a+b=c&d', 'state' => $state], $query);

            switch_to_blog($site);
            $this->assertSame('', AuthService::getStartingSiteUrl($query), 'That site finishes it, and sends nobody on.');
            $this->assertTrue(AuthService::verifyStateToken($query['state']));
            restore_current_blog();
        }
    }

    /** The code opens the account on the main site too, for whoever runs that other domain. */
    public function test_a_login_code_never_goes_to_another_domain()
    {
        $this->switchOn();
        $lookalike = self::factory()->blog->create(['domain' => 'not' . WP_TESTS_DOMAIN, 'path' => '/']);

        foreach ([$this->members, $lookalike] as $site) {
            switch_to_blog($site);
            $issued = AuthService::setStateToken();
            restore_current_blog();

            foreach ([$issued, str_repeat('a', 32) . '-' . $site] as $state) {
                $_GET = ['fs_auth' => 'github', 'code' => 'x', 'state' => $state];
                $this->assertSame('', AuthService::getStartingSiteUrl($_GET));
                $this->assertSame('', $this->redirectOf(new SocialAuthHandler()));
            }
        }
    }

    public function test_a_login_page_moved_to_another_domain_gets_no_code()
    {
        $this->switchOn();
        $answer = ['fs_auth' => 'github', 'code' => 'x', 'state' => str_repeat('a', 32) . '-' . $this->shop];
        $this->assertNotSame('', AuthService::getStartingSiteUrl($answer));

        add_filter('login_url', function () {
            return 'https://members.test/login/';
        });
        $this->assertSame('', AuthService::getStartingSiteUrl($answer));
    }

    public function test_social_login_is_off_on_a_site_with_another_domain()
    {
        $this->allowGithub();
        $handler = new SocialAuthHandler();
        $isOn = function ($site) use ($handler) {
            return NetworkMode::onSite($site, function () use ($handler) {
                Helper::resetStatics();

                return $handler->isEnabled('github');
            });
        };

        NetworkMode::onSite($this->members, [$this, 'allowGithub']);
        $this->assertTrue($isOn($this->members), 'Each site has its own social login while the mode is off.');

        $this->switchOn();

        $this->assertTrue($isOn(get_main_site_id()));
        $this->assertTrue($isOn($this->shop));
        $this->assertTrue($isOn($this->news));
        $this->assertFalse($isOn($this->members));
    }

    public function test_a_main_site_on_www_covers_the_domain_without_it()
    {
                $www = function ($url) {
            return str_replace('://' . WP_TESTS_DOMAIN, '://www.' . WP_TESTS_DOMAIN, $url);
        };
        add_filter('site_url', $www);

        foreach ([WP_TESTS_DOMAIN, 'www.' . WP_TESTS_DOMAIN, 'news.' . WP_TESTS_DOMAIN] as $host) {
            $this->assertTrue(NetworkMode::isOnMainDomain('https://' . $host . ':8443/a/'), $host);
        }

        foreach (['not' . WP_TESTS_DOMAIN, WP_TESTS_DOMAIN . '.evil.test', 'members.test', ''] as $host) {
            $this->assertFalse(NetworkMode::isOnMainDomain('https://' . $host . '/'), $host);
        }
    }

    public function allowGithub()
    {
        update_option('__fls_social_auth_settings', ['enabled' => 'yes', 'enable_github' => 'yes', 'github_key_method' => 'db', 'github_client_id' => 'x', 'github_client_secret' => 'y']);
        Helper::resetStatics();
    }

    public function test_somebody_who_cancels_goes_back_too()
    {
        $this->switchOn();
        switch_to_blog($this->shop);
        $state = AuthService::setStateToken();
        $login = wp_login_url();
        restore_current_blog();

        $_GET = ['error' => 'access_denied', 'state' => $state];
        $this->assertSame($login . '?state=' . $state . '&error=access_denied', $this->redirectOf(new SocialAuthHandler()));
    }

    public function test_a_sign_in_that_started_on_the_main_site_stays_there()
    {
        $this->switchOn();

        $this->assertSame('', AuthService::getStartingSiteUrl(['code' => 'x', 'state' => AuthService::setStateToken()]));
    }

    public function test_a_state_that_names_no_other_site_sends_nobody_anywhere()
    {
        $this->switchOn();
        $token = str_repeat('a', 32);

        foreach ([$token . '-999999', $token . '-' . get_main_site_id(), $token . '-', 'short-' . $this->shop, $token . '-' . $this->shop . 'x', [$token], null] as $state) {
            $this->assertSame('', AuthService::getStartingSiteUrl(['code' => 'x', 'state' => $state]));
        }
    }

    public function test_nothing_is_passed_on_while_the_mode_is_off()
    {
        switch_to_blog($this->shop);
        $this->assertMatchesRegularExpression('/^[A-Za-z0-9]{32}$/', AuthService::setStateToken());
        restore_current_blog();

        $this->assertSame('', AuthService::getStartingSiteUrl(['code' => 'x', 'state' => str_repeat('a', 32) . '-' . $this->shop]));
    }

    /** @return string[] */
    private function callbacks($site = 0)
    {
        switch_to_blog($site ?: get_main_site_id());

        $urls = [
            GoogleAuthService::getAppRedirect(),
            GoogleAuthService::getAuthConfirmParams('x')['redirect_uri'],
            GithubAuthService::getAppRedirect(),
            FacebookAuthService::getAppRedirect(),
            LinkedInAuthService::getAppRedirect()
        ];

        restore_current_blog();

        return $urls;
    }

    /** @return string */
    private function redirectOf(SocialAuthHandler $handler)
    {
        $trap = function ($location) {
            throw new \RuntimeException($location);
        };
        add_filter('wp_redirect', $trap);

        try {
            $handler->maybeSocialAuth();
        } catch (\RuntimeException $e) {
            return $e->getMessage();
        } finally {
            remove_filter('wp_redirect', $trap);
        }

        return '';
    }
}
