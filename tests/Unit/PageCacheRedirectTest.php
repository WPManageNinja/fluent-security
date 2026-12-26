<?php

namespace FluentAuth\Tests\Unit;

use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Hooks\Handlers\TotpNudgeHandler;
use FluentAuth\App\Hooks\Handlers\TwoFaHandler;

/**
 * Two redirects run on ordinary pages, where a page cache would store and replay them (#101).
 *
 * Its own class, and its own process: a define() cannot be taken back.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class PageCacheRedirectTest extends BaseTestCase
{
    private function policy($settings)
    {
        update_option('__fls_auth_settings', array_merge(Helper::getAuthSettings(), $settings));
        Helper::resetStatics();
    }

    private function assertRedirectIsNotCached($callback)
    {
        $markedBeforeRedirect = null;

        add_filter('wp_redirect', function () use (&$markedBeforeRedirect) {
            $markedBeforeRedirect = defined('DONOTCACHEPAGE');
            throw new \RuntimeException('redirected');
        });

        $this->assertFalse(defined('DONOTCACHEPAGE'));

        try {
            $callback();
        } catch (\RuntimeException $e) {
            // Escapes the exit() below the redirect.
        }

        $this->assertTrue($markedBeforeRedirect);
    }

    public function testTheOfferAfterLogin()
    {
        $this->policy(['totp_2fa' => 'yes', 'totp_2fa_roles' => ['subscriber'], 'totp_required_roles' => []]);

        $user = $this->factory->user->create_and_get(['role' => 'subscriber']);
        wp_set_current_user($user->ID);

        $handler = new TotpNudgeHandler();
        $handler->markPending($user->user_login, $user);

        $this->assertRedirectIsNotCached([$handler, 'maybeAsk']);
    }

    public function testResumingAChallenge()
    {
        $this->policy(['email2fa' => 'yes', 'email2fa_roles' => ['editor']]);
        add_filter('pre_wp_mail', '__return_true');

        $user = $this->factory->user->create_and_get(['role' => 'editor']);

        $handler = new TwoFaHandler();
        $handler->raiseChallengeForDirectLogin($user);

        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_SERVER['REQUEST_URI'] = '/community/';

        $this->assertRedirectIsNotCached([$handler, 'maybeResumePendingChallenge']);
    }
}
