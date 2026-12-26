<?php

namespace FluentAuth\Tests\Unit;

use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Hooks\Handlers\CustomAuthHandler;
use FluentAuth\App\Services\IpRules;

/**
 * A password reset endpoint that answers differently for real and fake accounts is a
 * free username oracle, which undoes the careful wording on the login form.
 */
class PasswordResetEnumerationTest extends BaseTestCase
{
    private $handler;

    public function setUp(): void
    {
        parent::setUp();

        global $wpdb;
        $wpdb->query("DELETE FROM {$wpdb->prefix}fls_auth_logs");

        $formSettings = Helper::getAuthFormsSettings();
        $formSettings['enabled'] = 'yes';
        update_option('__fls_auth_forms_settings', $formSettings);
        Helper::resetStatics();

        $this->handler = new CustomAuthHandler();

        $this->factory->user->create(['user_login' => 'realuser', 'user_email' => 'real@example.test']);
    }

    public function throwingDieHandler()
    {
        return function ($message = '') {
            throw new \WPDieException((string)$message);
        };
    }

    private function requestReset($usernameOrEmail)
    {
        $_REQUEST['user_login'] = $usernameOrEmail;
        $_REQUEST['_fls_reset_pass_nonce'] = wp_create_nonce('fluent_auth_reset_pass_nonce');

        add_filter('wp_doing_ajax', '__return_true');
        add_filter('wp_die_ajax_handler', [$this, 'throwingDieHandler']);
        add_filter('pre_wp_mail', '__return_true', 1);   // do not actually send

        ob_start();
        try {
            $this->handler->handlePasswordResentAjax();
        } catch (\WPDieException $e) {
            // expected
        }
        $output = ob_get_clean();

        remove_filter('pre_wp_mail', '__return_true', 1);
        remove_filter('wp_doing_ajax', '__return_true');
        remove_filter('wp_die_ajax_handler', [$this, 'throwingDieHandler']);

        unset($_REQUEST['user_login'], $_REQUEST['_fls_reset_pass_nonce']);

        return json_decode($output, true);
    }

    public function testAnUnknownUsernameGetsTheSameAnswerAsARealOne()
    {
        $real = $this->requestReset('realuser');
        $fake = $this->requestReset('definitely-not-a-user');

        $this->assertSame($real, $fake, 'The response must not reveal whether the account exists');
    }

    public function testAnUnknownEmailGetsTheSameAnswerAsARealOne()
    {
        $real = $this->requestReset('real@example.test');
        $fake = $this->requestReset('nobody@example.test');

        $this->assertSame($real, $fake);
    }

    /**
     * The old early return also skipped `lostpassword_errors`, which is where the
     * attempt limit hooks in - so probing for accounts was never counted.
     */
    public function testProbingForUnknownAccountsIsRateLimited()
    {
        $this->requestReset('definitely-not-a-user');

        global $wpdb;
        $logged = (int)$wpdb->get_var(
            "SELECT COUNT(*) FROM {$wpdb->prefix}fls_auth_logs WHERE `status` = 'password_reset'"
        );

        $this->assertSame(1, $logged);
    }

    /**
     * Wordfence redirects an unknown account to wp-login.php from `lostpassword_post`.
     */
    private function redirectUnknownAccounts()
    {
        add_action('lostpassword_post', function ($errors, $user) {
            if (!$user) {
                wp_safe_redirect('wp-login.php?checkemail=confirm');
                // Stands in for the exit that follows it in Wordfence.
                throw new \WPDieException('redirected');
            }
        }, 1, 2);
    }

    public function testARedirectFromAnotherPluginGetsTheSameAnswer()
    {
        $this->redirectUnknownAccounts();

        $real = $this->requestReset('real@example.test');
        $fake = $this->requestReset('nobody@example.test');

        $this->assertNotEmpty($real['message']);
        $this->assertSame($real, $fake);
    }

    public function testAProbeAnotherPluginRedirectsIsStillRateLimited()
    {
        $this->redirectUnknownAccounts();

        for ($i = 0; $i < 8; $i++) {
            $response = $this->requestReset('nobody@example.test');
        }

        $this->assertStringContainsString('too many attempts', strtolower($response['message']));
    }

    /**
     * Unknown accounts write a row with no user_id. The column has to be omitted, not
     * set to '' or null - the query builder sends both as an empty string, which a
     * BIGINT column rejects outright under MySQL strict mode.
     */
    public function testLoggingAnUnknownAccountSurvivesStrictMode()
    {
        global $wpdb;

        $previousMode = $wpdb->get_var('SELECT @@SESSION.sql_mode');
        $wpdb->query("SET SESSION sql_mode = 'STRICT_TRANS_TABLES'");

        try {
            $wpdb->last_error = '';
            $this->requestReset('definitely-not-a-user');

            $this->assertSame('', $wpdb->last_error, 'The insert must not be rejected');

            $row = $wpdb->get_row("SELECT * FROM {$wpdb->prefix}fls_auth_logs WHERE `status` = 'password_reset'");
            $this->assertNotNull($row);
            $this->assertNull($row->user_id);
            /*
             * The log shows these beside plugin updates and file quarantines, so the row
             * has to name the event rather than the form it arrived through.
             */
            $this->assertSame('password_reset_request', $row->media);
            $this->assertSame(
                'Password reset requested',
                \FluentAuth\App\Helpers\Helper::getLoginMediaLabel($row->media)
            );
        } finally {
            $wpdb->query($wpdb->prepare('SET SESSION sql_mode = %s', $previousMode));
        }
    }

    /**
     * Being rate limited is a fact about the requester, not the account, so unlike the
     * outcomes above it is safe - and useful - to report.
     */
    public function testTheRateLimitMessageIsStillReported()
    {
        for ($i = 0; $i < 8; $i++) {
            $response = $this->requestReset('realuser');
        }

        $this->assertStringContainsString('too many attempts', strtolower($response['message']));
    }

    /**
     * One reset on wp-login.php, beside a plugin that redirects unknown accounts as
     * Wordfence does. Returns where the visitor ends up.
     */
    private function requestResetOnLoginPage($usernameOrEmail)
    {
        if (!did_action('login_form_lostpassword')) {
            // WordPress names it in the email, and other tests unset it.
            $_SERVER['REMOTE_ADDR'] = '127.0.0.1';
            do_action('login_form_lostpassword');

            $redirect = function ($location) {
                throw new \RuntimeException($location);
            };

            add_filter('pre_wp_mail', '__return_true', 1);
            add_filter('wp_redirect', $redirect);
            add_action('lostpassword_post', function ($errors, $user) {
                if (!$user) {
                    wp_safe_redirect('wp-login.php?checkemail=confirm');
                }
            }, 1, 2);
        }

        try {
            $result = retrieve_password($usernameOrEmail);
        } catch (\RuntimeException $e) {
            return $e->getMessage();
        }

        // What wp-login.php does with a reset that went through.
        return $result === true ? 'wp-login.php?checkemail=confirm' : $result->get_error_message();
    }

    public function testTheLoginPageLimitAnswersTheSameForEveryAccount()
    {
        for ($i = 0; $i < 8; $i++) {
            $this->requestResetOnLoginPage('realuser');
        }

        $real = $this->requestResetOnLoginPage('realuser');

        $this->assertStringContainsString('fls_reset=limited', $real);
        $this->assertSame($real, $this->requestResetOnLoginPage('definitely-not-a-user'));
        $this->assertSame($real, $this->requestResetOnLoginPage('nobody@example.test'));
    }

    /**
     * An unknown account that did not count would show itself by leaving the limit alone.
     */
    public function testTheLoginPageCountsEachResetOnceForEveryAccount()
    {
        global $wpdb;

        foreach (['realuser', 'definitely-not-a-user', 'nobody@example.test'] as $index => $account) {
            $this->assertStringContainsString('checkemail=confirm', $this->requestResetOnLoginPage($account));
            $this->assertSame(
                $index + 1,
                (int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}fls_auth_logs WHERE `status` = 'password_reset'")
            );
        }
    }

    /**
     * What the Users screen does for each selected user.
     */
    private function sendResetLinks($number)
    {
        $_SERVER['REMOTE_ADDR'] = '198.51.100.30';
        Helper::resetStatics();
        add_filter('pre_wp_mail', '__return_true', 1);

        $sent = 0;

        for ($i = 0; $i < $number; $i++) {
            $sent += retrieve_password($this->factory->user->create_and_get()->user_login) === true ? 1 : 0;
        }

        return $sent;
    }

    public function testAnAdministratorCanSendMoreResetLinksThanTheLimit()
    {
        global $wpdb;

        wp_set_current_user($this->factory->user->create(['role' => 'administrator']));

        $this->assertSame(8, $this->sendResetLinks(8));
        $this->assertSame(8, (int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}fls_auth_logs WHERE `status` = 'password_reset'"));
    }

    public function testSomebodyWhoCannotEditUsersIsStillLimited()
    {
        wp_set_current_user($this->factory->user->create(['role' => 'editor']));

        $this->assertSame(5, $this->sendResetLinks(8));
    }

    public function testAnAllowedAddressGetsMoreResetsButNotUnlimited()
    {
        wp_set_current_user(0);
        $this->assertNotWPError(IpRules::save(['allow' => ['198.51.100.30'], 'block' => []]));

        $this->assertSame(50, $this->sendResetLinks(52));

        $this->assertNotWPError(IpRules::save(['allow' => ['198.51.100.31'], 'block' => []]));

        $this->assertSame(0, $this->sendResetLinks(1));
    }

    /**
     * Tutor LMS fires `lostpassword_post` with the errors only, as WordPress did before 5.4.
     */
    public function testAResetFromAPluginThatPassesNoUserIsNotBroken()
    {
        $errors = new \WP_Error();
        do_action('lostpassword_post', $errors);

        $this->assertFalse($errors->has_errors());
    }

    /**
     * wp_safe_redirect() allows the host of the home URL only, and WordPress may be on another.
     */
    public function testARefusedResetReturnsToTheFormWhenWordPressHasItsOwnHost()
    {
        update_option('home', 'http://example.com');
        update_option('siteurl', 'http://www.example.com');

        for ($i = 0; $i < 6; $i++) {
            $reply = $this->requestResetOnLoginPage('realuser');
        }

        $this->assertSame('http://www.example.com/wp-login.php?action=lostpassword&fls_reset=limited', $reply);
    }

    public function testTheLoginPageSaysWhyAResetWasLimited()
    {
        $errors = new \WP_Error();
        do_action('lost_password', $errors);
        $this->assertFalse($errors->has_errors());

        $_GET['fls_reset'] = 'limited';
        do_action('lost_password', $errors);
        $this->assertStringContainsString('too many attempts', strtolower($errors->get_error_message()));
    }
}
