<?php

namespace FluentAuth\Tests\Unit;

use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Hooks\Handlers\TwoFaHandler;

/**
 * The unattended exemption belongs to XML-RPC method calls, which run once WordPress has
 * loaded. A login made before that owes the same second factor as anywhere else.
 *
 * Its own class, and its own process: a define() cannot be taken back.
 *
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class XmlRpcLoginTest extends BaseTestCase
{
    private $user;

    private $mails = 0;

    public function setUp(): void
    {
        parent::setUp();

        $settings = Helper::getAuthSettings();
        $settings['email2fa'] = 'yes';
        $settings['email2fa_roles'] = ['administrator'];
        update_option('__fls_auth_settings', $settings);
        Helper::resetStatics();

        $this->user = $this->factory->user->create_and_get(['role' => 'administrator']);

        add_filter('pre_wp_mail', function () {
            $this->mails++;
            return true;
        });

        define('XMLRPC_REQUEST', true);
    }

    public function tearDown(): void
    {
        TwoFaHandler::resetRequestState();
        parent::tearDown();
    }

    private function login()
    {
        return (new TwoFaHandler())->maybeDenyHeadlessLogin($this->user);
    }

    private function loginOnWpLoaded()
    {
        global $wp_current_filter;

        $wp_current_filter[] = 'wp_loaded';

        try {
            return $this->login();
        } finally {
            array_pop($wp_current_filter);
        }
    }

    public function testALoginOnWpLoadedOwesTheSecondFactor()
    {
        $result = $this->loginOnWpLoaded();

        $this->assertWPError($result);
        $this->assertSame('fls_2fa_required', $result->get_error_code());
    }

    public function testAnApplicationPasswordBeforeTheServerStartsOwesTheSecondFactor()
    {
        (new TwoFaHandler())->rememberAppPasswordAuth($this->user);

        $result = $this->loginOnWpLoaded();

        $this->assertWPError($result);
        $this->assertSame('fls_2fa_required', $result->get_error_code());
    }

    /**
     * With the unattended exemption filtered off, the application password's own exemption
     * is the only thing left to let a real client in.
     */
    public function testAnApplicationPasswordOnAnXmlRpcMethodIsStillExempt()
    {
        add_filter('fluent_auth/unattended_login_request', '__return_false');
        (new TwoFaHandler())->rememberAppPasswordAuth($this->user);

        $this->assertSame($this->user, $this->login());
        $this->assertSame(0, $this->mails);
    }

    public function testALoginBeforeWpLoadedOwesTheSecondFactor()
    {
        global $wp_actions;

        $fired = $wp_actions['wp_loaded'];
        unset($wp_actions['wp_loaded']);

        try {
            $result = $this->login();
        } finally {
            $wp_actions['wp_loaded'] = $fired;
        }

        $this->assertWPError($result);
        $this->assertSame('fls_2fa_required', $result->get_error_code());
    }

    public function testAnXmlRpcMethodLoginIsStillLetThroughWithoutMailingACode()
    {
        $this->assertSame($this->user, $this->login());
        $this->assertSame(0, $this->mails);
    }
}
