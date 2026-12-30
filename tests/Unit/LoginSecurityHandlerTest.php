<?php

namespace FluentAuth\Tests\Unit;

use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Hooks\Handlers\LoginSecurityHandler;
use FluentAuth\App\Services\AppPasswords;
use FluentAuth\App\Services\Recovery\RecoveryService;

/**
 * The login attempt limit, and the separate count for Basic-auth application passwords,
 * which core checks at bootstrap outside the `authenticate` chain.
 */
class LoginSecurityHandlerTest extends BaseTestCase
{
    use SwitchesNetworkMode;

    private $handler;

    private function invokeNotification($method, array $arguments)
    {
        $reflection = new \ReflectionMethod(LoginSecurityHandler::class, $method);

        return $reflection->invokeArgs($this->handler, $arguments);
    }

    public function setUp(): void
    {
        parent::setUp();

        global $wpdb;
        $wpdb->query("DELETE FROM {$wpdb->prefix}fls_auth_logs");

        $this->handler = new LoginSecurityHandler();

        unset($_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW']);
    }

    public function tearDown(): void
    {
        unset($_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW']);
        parent::tearDown();
    }

    /**
     * An unknown email, an unknown username and a wrong password read the same, or the
     * login form tells a stranger which addresses have an account.
     */
    public function testAnUnknownEmailReadsLikeAWrongPassword()
    {
        $replies = [];

        foreach (['invalid_email', 'invalid_username', 'incorrect_password'] as $code) {
            $result = $this->handler->maybeCheckLoginAttempts(new \WP_Error($code, 'core says ' . $code), 'someone@example.test', 'pw');
            $this->assertWpErrorWithCode($result, $code);
            $replies[] = $result->get_error_message();
        }

        $this->assertCount(1, array_unique($replies));
    }

    private function seedFailedAttempts($count, $media = 'app_password')
    {
        global $wpdb;

        for ($i = 0; $i < $count; $i++) {
            $wpdb->insert("{$wpdb->prefix}fls_auth_logs", [
                'username'   => 'admin',
                'ip'         => Helper::getIp(),
                'status'     => 'failed',
                'media'      => $media,
                'count'      => 1,
                'created_at' => current_time('mysql'),
                'updated_at' => current_time('mysql'),
            ]);
        }
    }

    private function countRows($status)
    {
        global $wpdb;

        return (int)$wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->prefix}fls_auth_logs WHERE `status` = %s",
            $status
        ));
    }

    public function testAppPasswordAuthIsAllowedWhenUnderTheLimit()
    {
        $_SERVER['PHP_AUTH_USER'] = 'admin';
        $_SERVER['PHP_AUTH_PW'] = 'wrong password';

        $this->seedFailedAttempts(2);

        $this->assertTrue($this->handler->maybeBlockAppPasswordAuth(true));
    }

    public function testAppPasswordAuthIsBlockedOnceTheLimitIsExceeded()
    {
        $_SERVER['PHP_AUTH_USER'] = 'admin';
        $_SERVER['PHP_AUTH_PW'] = 'wrong password';

        // Default limit is 5 within 30 minutes.
        $this->seedFailedAttempts(6);

        $this->assertFalse($this->handler->maybeBlockAppPasswordAuth(true));
        $this->assertSame(1, $this->countRows('blocked'));
    }

    public function testTheBlockedAppPasswordEmailSaysWhatWasRefusedAndByWhichClient()
    {
        $settings = Helper::getAuthSettings();
        $settings['notify_on_blocked'] = 'yes';
        $settings['notification_email'] = 'owner@example.test';
        update_option('__fls_auth_settings', $settings);
        Helper::resetStatics();
        delete_option('fls_last_blocked_email_send_time');

        $server = $_SERVER;
        $_SERVER['PHP_AUTH_USER'] = 'admin';
        $_SERVER['PHP_AUTH_PW'] = 'wrong password';
        $_SERVER['HTTP_USER_AGENT'] = 'WordPress/6.8; https://client.example';
        $_SERVER['REQUEST_URI'] = '/wp-json/wp/v2/posts?token=secret-value';

        $mail = null;
        $capture = function ($short, $atts) use (&$mail) {
            $mail = $atts;
            return true;
        };
        add_filter('pre_wp_mail', $capture, 10, 2);

        try {
            $this->seedFailedAttempts(6);
            $this->assertFalse($this->handler->maybeBlockAppPasswordAuth(true));
        } finally {
            remove_filter('pre_wp_mail', $capture, 10);
            $_SERVER = $server;
        }

        $this->assertNotNull($mail, 'the owner is emailed');
        $body = $mail['message'];
        $this->assertStringContainsString('A sign-in with an application password was refused. This IP address had 5 or more failed application password sign-ins in the last 30 minutes.', $body);
        $this->assertStringContainsString('WordPress/6.8; https://client.example', $body);
        $this->assertStringContainsString('/wp-json/wp/v2/posts', $body);
        $this->assertStringNotContainsString('secret-value', $body, 'the query string can carry tokens');
        $this->assertStringNotContainsString('Too many failed application password attempts', $body);
    }

    public function testApplicationPasswordFailuresAndWebFailuresAreCountedApart()
    {
        $_SERVER['PHP_AUTH_USER'] = 'admin';
        $_SERVER['PHP_AUTH_PW'] = 'wrong password';

        // Many failed web sign-ins from this IP do not stop the site's API clients.
        $this->seedFailedAttempts(6, 'web');
        $this->assertTrue($this->handler->maybeBlockAppPasswordAuth(true));

        // Many failed application passwords do not stop the owner's browser sign-in.
        global $wpdb;
        $wpdb->query("DELETE FROM {$wpdb->prefix}fls_auth_logs");
        $this->seedFailedAttempts(6, 'app_password');
        unset($_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW']);

        $user = self::factory()->user->create_and_get(['user_login' => 'owner_' . wp_rand(), 'user_pass' => 'right-password']);
        $this->assertInstanceOf(\WP_User::class, wp_authenticate($user->user_login, 'right-password'));
    }

    public function testTheLoginAlertEscapesUserFieldsAndNamesAnApiClient()
    {
        $settings = Helper::getAuthSettings();
        $settings['notification_user_roles'] = ['subscriber'];
        $settings['notification_email'] = 'owner@example.test';
        update_option('__fls_auth_settings', $settings);
        Helper::resetStatics();

        $user = self::factory()->user->create_and_get(['role' => 'subscriber', 'last_name' => 'Doe']);
        // Written raw, as a plugin or an import can; wp_insert_user() would strip it.
        update_user_meta($user->ID, 'first_name', '<img src=x onerror=alert(1)>');
        $user = get_user_by('ID', $user->ID);

        $server = $_SERVER;
        $_SERVER['HTTP_USER_AGENT'] = 'python-requests/2.31';

        $mail = null;
        $capture = function ($short, $atts) use (&$mail) {
            $mail = $atts;
            return true;
        };
        add_filter('pre_wp_mail', $capture, 10, 2);

        try {
            $this->handler->logAuthSuccess($user->user_login, $user);
        } finally {
            remove_filter('pre_wp_mail', $capture, 10);
            $_SERVER = $server;
        }

        $this->assertNotNull($mail, 'the owner is emailed');
        $this->assertStringNotContainsString('<img src=x', $mail['message']);
        $this->assertStringContainsString('&lt;img src=x onerror=alert(1)&gt; Doe', $mail['message']);
        $this->assertStringContainsString('python-requests/2.31', $mail['message']);
    }

    public function testTheBlockedEmailEscapesAKnownAccountAndKeepsSubjectAndPreview()
    {
        $settings = Helper::getAuthSettings();
        $settings['notify_on_blocked'] = 'yes';
        $settings['notification_email'] = 'owner@example.test';
        update_option('__fls_auth_settings', $settings);
        update_option('blogname', 'A & B');
        Helper::resetStatics();
        delete_option('fls_last_blocked_email_send_time');

        $user = self::factory()->user->create_and_get(['last_name' => 'Doe']);
        update_user_meta($user->ID, 'first_name', '<img src=x onerror=alert(1)>');
        $user = get_user_by('ID', $user->ID);

        $mail = null;
        $capture = function ($short, $atts) use (&$mail) {
            $mail = $atts;
            return true;
        };
        add_filter('pre_wp_mail', $capture, 10, 2);

        try {
            $send = new \ReflectionMethod(LoginSecurityHandler::class, 'maybeSendBlockedEmail');
            $send->setAccessible(true);
            $send->invoke($this->handler, $user, $user->user_login, 1);
        } finally {
            remove_filter('pre_wp_mail', $capture, 10);
        }

        $this->assertNotNull($mail);
        $this->assertStringContainsString('&lt;img src=x onerror=alert(1)&gt; Doe', $mail['message']);
        $this->assertStringStartsWith('[A & B] ', $mail['subject']);
        $this->assertMatchesRegularExpression('/class="preheader"[^>]*>Blocked from login at A &(amp;)? B</', $mail['message']);
    }

    /**
     * The handler keeps per-request state, so each simulated request gets a fresh one.
     */
    private function freshRegisteredHandler()
    {
        global $wp_filter;

        foreach ($wp_filter as $tag => $hook) {
            foreach ($hook->callbacks as $priority => $callbacks) {
                foreach ($callbacks as $callback) {
                    if (is_array($callback['function']) && $callback['function'][0] instanceof LoginSecurityHandler) {
                        remove_filter($tag, $callback['function'], $priority);
                    }
                }
            }
        }

        (new LoginSecurityHandler())->register();
    }

    /**
     * wp_authenticate() (XML-RPC, Basic-auth plugins) also tests the account password, so a
     * Basic header must not move those guesses onto the application-password count.
     */
    public function testAccountPasswordGuessesInsideWpAuthenticateStayOnTheOrdinaryLimit()
    {
        update_site_option('using_application_passwords', 1);
        add_filter('application_password_is_api_request', '__return_true');
        // Core only offers them over HTTPS or on a local site; the test site is neither.
        add_filter('wp_is_application_passwords_available', '__return_true', 1);
        $_SERVER['PHP_AUTH_USER'] = 'anything';
        $_SERVER['PHP_AUTH_PW'] = 'anything';

        self::factory()->user->create(['user_login' => 'xmlrpc_victim', 'user_pass' => 'right-password', 'role' => 'administrator']);

        // A full application-password count from REST must not take over either.
        $this->seedFailedAttempts(6, 'app_password');

        try {
            for ($i = 0; $i < 6; $i++) {
                $this->freshRegisteredHandler();
                $this->assertWPError(wp_authenticate('xmlrpc_victim', 'wrong-' . $i));
            }

            $this->freshRegisteredHandler();
            $this->assertWPError(wp_authenticate('xmlrpc_victim', 'right-password'), 'the ordinary limit still blocks the IP');
            $this->assertSame(6, (int)$GLOBALS['wpdb']->get_var("SELECT COUNT(*) FROM {$GLOBALS['wpdb']->prefix}fls_auth_logs WHERE `media` = 'app_password'"), 'nothing new on the application-password count');
        } finally {
            remove_filter('application_password_is_api_request', '__return_true');
            remove_filter('wp_is_application_passwords_available', '__return_true', 1);
            delete_site_option('using_application_passwords');
            $this->freshRegisteredHandler();
        }
    }

    private function logRow($status, $media, $userId = 0)
    {
        global $wpdb;

        $wpdb->insert("{$wpdb->prefix}fls_auth_logs", array_filter([
            'username'   => 'someone',
            'user_id'    => $userId,
            'ip'         => Helper::getIp(),
            'status'     => $status,
            'media'      => $media,
            'count'      => 1,
            'created_at' => current_time('mysql'),
            'updated_at' => current_time('mysql'),
        ]));
    }

    private function rowCount($media)
    {
        global $wpdb;

        return (int)$wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->prefix}fls_auth_logs WHERE `media` = %s", $media));
    }

    /**
     * Every request runs core's application-password check at bootstrap, outside
     * `authenticate`. A blocked or failed row there must not stop the account-password
     * failure later in the same request from being counted.
     */
    public function testABasicHeaderDoesNotSilenceAccountPasswordFailures()
    {
        add_filter('wp_is_application_passwords_available', '__return_true', 1);
        $_SERVER['PHP_AUTH_USER'] = 'x';
        $_SERVER['PHP_AUTH_PW'] = 'y';
        self::factory()->user->create(['user_login' => 'boot_victim', 'user_pass' => 'right-password', 'role' => 'administrator']);
        $this->seedFailedAttempts(6, 'app_password');

        try {
            for ($i = 0; $i < 6; $i++) {
                $this->freshRegisteredHandler();
                wp_is_application_passwords_available(); // what wp_validate_application_password() asks at bootstrap
                $this->assertWPError(wp_authenticate('boot_victim', 'wrong-' . $i));
            }

            // 5 failed, then the 6th is refused by the limit: every guess has a row.
            $this->assertSame(6, $this->rowCount('web'), 'the account-password guesses were counted');

            $this->freshRegisteredHandler();
            wp_is_application_passwords_available();
            $this->assertWPError(wp_authenticate('boot_victim', 'right-password'), 'the ordinary limit still blocks');
        } finally {
            remove_filter('wp_is_application_passwords_available', '__return_true', 1);
            $this->freshRegisteredHandler();
        }
    }

    public function testAnXmlRpcBootstrapFailureDoesNotMoveBodyGuessesToTheApplicationPasswordCount()
    {
        update_site_option('using_application_passwords', 1);
        add_filter('application_password_is_api_request', '__return_true');
        add_filter('wp_is_application_passwords_available', '__return_true', 1);
        $_SERVER['PHP_AUTH_USER'] = 'nobody';
        $_SERVER['PHP_AUTH_PW'] = 'y';
        self::factory()->user->create(['user_login' => 'body_victim', 'user_pass' => 'right-password', 'role' => 'administrator']);

        try {
            for ($i = 0; $i < 5; $i++) {
                $this->freshRegisteredHandler();
                wp_validate_application_password(null);
                $this->assertWPError(wp_authenticate('body_victim', 'wrong-' . $i));
            }

            $this->assertSame(5, $this->rowCount('web'));
        } finally {
            remove_filter('application_password_is_api_request', '__return_true');
            remove_filter('wp_is_application_passwords_available', '__return_true', 1);
            delete_site_option('using_application_passwords');
            $this->freshRegisteredHandler();
        }
    }

    public function testOldRowsWithoutAMediaStillCountOnTheOrdinaryLimit()
    {
        global $wpdb;

        for ($i = 0; $i < 6; $i++) {
            $wpdb->query($wpdb->prepare(
                "INSERT INTO {$wpdb->prefix}fls_auth_logs (`username`, `ip`, `status`, `media`, `count`, `created_at`, `updated_at`) VALUES ('someone', %s, 'failed', NULL, 1, %s, %s)",
                Helper::getIp(), current_time('mysql'), current_time('mysql')
            ));
        }

        $user = self::factory()->user->create_and_get(['user_login' => 'null_media_owner', 'user_pass' => 'right-password']);

        $this->assertWPError(wp_authenticate($user->user_login, 'right-password'));
    }

    public function testABlockedApplicationPasswordRowDoesNotBlockABrowserLogin()
    {
        $this->logRow('blocked', 'app_password');
        $user = self::factory()->user->create_and_get(['user_login' => 'blocked_app_owner', 'user_pass' => 'right-password']);

        $this->assertInstanceOf(\WP_User::class, wp_authenticate($user->user_login, 'right-password'));
    }

    public function testABlockOnOnePathDoesNotExtendTheOtherPathsBlockedRow()
    {
        $this->logRow('blocked', 'web');
        $_SERVER['PHP_AUTH_USER'] = 'admin';
        $_SERVER['PHP_AUTH_PW'] = 'wrong password';
        $this->seedFailedAttempts(6, 'app_password');

        $this->assertFalse($this->handler->maybeBlockAppPasswordAuth(true));

        global $wpdb;
        $this->assertSame(1, (int)$wpdb->get_var("SELECT COUNT(*) FROM {$wpdb->prefix}fls_auth_logs WHERE `status` = 'blocked' AND `media` = 'app_password'"));
        $this->assertSame(1, (int)$wpdb->get_var("SELECT `count` FROM {$wpdb->prefix}fls_auth_logs WHERE `status` = 'blocked' AND `media` = 'web'"));
    }

    public function testApplicationPasswordFailuresDoNotTriggerTheLoginChallenge()
    {
        $user = self::factory()->user->create_and_get();
        for ($i = 0; $i < 20; $i++) {
            $this->logRow('failed', 'app_password', $user->ID);
        }

        $this->assertFalse($this->handler->maybeRequireLoginChallenge(false, $user));

        for ($i = 0; $i < 20; $i++) {
            $this->logRow('failed', 'web', $user->ID);
        }

        $this->assertTrue($this->handler->maybeRequireLoginChallenge(false, $user));
    }

    public function testABlockListRefusalSaysSo()
    {
        $settings = Helper::getAuthSettings();
        $settings['notify_on_blocked'] = 'yes';
        $settings['notification_email'] = 'owner@example.test';
        update_option('__fls_auth_settings', $settings);
        update_option(\FluentAuth\App\Services\IpRules::OPTION, [
            'allow' => [],
            'block' => [['ip' => Helper::getIp(), 'label' => 'Test', 'expires_at' => '']]
        ], false);
        Helper::resetStatics();
        delete_option('fls_last_blocked_email_send_time');

        $_SERVER['PHP_AUTH_USER'] = 'admin';
        $_SERVER['PHP_AUTH_PW'] = 'wrong password';

        $mail = null;
        $capture = function ($short, $atts) use (&$mail) {
            $mail = $atts;
            return true;
        };
        add_filter('pre_wp_mail', $capture, 10, 2);

        try {
            $this->assertFalse($this->handler->maybeBlockAppPasswordAuth(true));
        } finally {
            remove_filter('pre_wp_mail', $capture, 10);
            delete_option(\FluentAuth\App\Services\IpRules::OPTION);
        }

        $this->assertNotNull($mail);
        $this->assertStringContainsString('block list', $mail['message']);
        $this->assertStringNotContainsString('failed application password sign-ins', $mail['message']);
    }

    public function testApplicationPasswordFailuresDoNotBlockAPasswordReset()
    {
        $this->seedFailedAttempts(6, 'app_password');
        $user = self::factory()->user->create_and_get();

        $errors = new \WP_Error();
        $this->assertSame($errors, $this->handler->maybeBlockPasswordReset($errors, $user));

        $this->seedFailedAttempts(6, 'web');
        $refused = $this->handler->maybeBlockPasswordReset(new \WP_Error(), $user);
        $this->assertWPError($refused);
        $this->assertSame('blocked', $refused->get_error_code());
    }

    /**
     * Core calls wp_is_application_passwords_available() more than once per request.
     * The block must be resolved once so a single attempt is not counted twice.
     */
    public function testRepeatedChecksInOneRequestOnlyRecordTheBlockOnce()
    {
        global $wpdb;

        $_SERVER['PHP_AUTH_USER'] = 'admin';
        $_SERVER['PHP_AUTH_PW'] = 'wrong password';

        $this->seedFailedAttempts(6);

        $this->assertFalse($this->handler->maybeBlockAppPasswordAuth(true));
        $this->assertFalse($this->handler->maybeBlockAppPasswordAuth(true));
        $this->assertFalse($this->handler->maybeBlockAppPasswordAuth(true));

        $this->assertSame(1, $this->countRows('blocked'));

        $blockedCount = (int)$wpdb->get_var(
            "SELECT `count` FROM {$wpdb->prefix}fls_auth_logs WHERE `status` = 'blocked' LIMIT 1"
        );

        $this->assertSame(1, $blockedCount);
    }

    public function testABlockIsAnnouncedOnceNotOnEveryFurtherAttempt()
    {
        $_SERVER['PHP_AUTH_USER'] = 'admin';
        $_SERVER['PHP_AUTH_PW'] = 'wrong password';

        $blocks = [];
        add_action('fluent_auth/login_blocked', function ($data) use (&$blocks) {
            $blocks[] = $data;
        });

        $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36';
        $this->seedFailedAttempts(6);

        (new LoginSecurityHandler())->maybeBlockAppPasswordAuth(true);
        (new LoginSecurityHandler())->maybeBlockAppPasswordAuth(true);

        $this->assertCount(1, $blocks);
        $this->assertSame(Helper::getIp(), $blocks[0]['ip']);
        $this->assertSame('admin', $blocks[0]['username']);
        $this->assertSame('app_password', $blocks[0]['media']);
        $this->assertSame('windows', $blocks[0]['device_os']);
    }

    /**
     * The same filter gates the Application Passwords UI on the profile screen.
     * Requests without Basic auth credentials must be left completely alone,
     * otherwise a blocked IP would also hide the UI from a legitimate admin.
     */
    public function testRequestsWithoutBasicAuthCredentialsAreUntouched()
    {
        $this->seedFailedAttempts(20);

        $this->assertTrue($this->handler->maybeBlockAppPasswordAuth(true));
        $this->assertSame(0, $this->countRows('blocked'));
    }

    /**
     * On an admin screen the language is the user's own, so a refusal that is translated while
     * core is still working out the user makes core start over.
     *
     * @return int how often core asked whether application passwords are available
     */
    private function askForTheUserOnAnAdminScreen()
    {
        $asked = 0;
        $count = function () use (&$asked) {
            if (++$asked > 10) {
                throw new \RuntimeException('Core keeps asking for the user.');
            }

            return true;
        };

        $_SERVER['PHP_AUTH_USER'] = 'admin';
        $_SERVER['PHP_AUTH_PW'] = 'wrong password';
        $this->freshRegisteredHandler();
        add_filter('wp_is_application_passwords_available', $count, 1);
        set_current_screen('dashboard');
        unset($GLOBALS['l10n']['fluent-security'], $GLOBALS['l10n_unloaded']['fluent-security']);
        $GLOBALS['current_user'] = null;

        try {
            $this->assertSame(0, wp_get_current_user()->ID);
        } finally {
            remove_filter('wp_is_application_passwords_available', $count, 1);
            set_current_screen('front');
            wp_set_current_user(0);
            $this->freshRegisteredHandler();
        }

        return $asked;
    }

    public function testRefusingAtTheLimitDoesNotStartOver()
    {
        $this->seedFailedAttempts(6);

        $this->assertSame(2, $this->askForTheUserOnAnAdminScreen());
        $this->assertSame(1, $this->countRows('blocked'));
    }

    public function testRefusingABlockedAddressDoesNotStartOver()
    {
        $this->blockFromElsewhere('45.148.10.0/24');
        $this->arriveFrom('45.148.10.72');

        $this->assertSame(2, $this->askForTheUserOnAnAdminScreen());
        $this->assertSame(1, $this->countRows('blocked'));
    }

    /**
     * With one setup the row goes to the main site, and switching there asks core for the user.
     */
    public function testAWrongAppPasswordOnANetworkSiteIsCountedOnce()
    {
        $this->requireMultisite();
        $shop = self::factory()->blog->create(['path' => '/shop/']);
        self::factory()->user->create(['user_login' => 'shop_owner']);
        $this->switchOn();
        update_site_option('using_application_passwords', 1);
        add_filter('application_password_is_api_request', '__return_true');
        add_filter('wp_is_application_passwords_available', '__return_true', 1);
        $_SERVER['PHP_AUTH_USER'] = 'shop_owner';
        $_SERVER['PHP_AUTH_PW'] = 'wrong password';
        $this->freshRegisteredHandler();

        try {
            \FluentAuth\App\Modules\Network\NetworkMode::onSite($shop, function () {
                // Core looks for the user before init, and again once it serves the REST request.
                $this->assertTrue(wp_is_application_passwords_available());
                $GLOBALS['current_user'] = null;
                $this->assertSame(0, wp_get_current_user()->ID);
            });

            $this->assertSame(1, $this->countRows('failed'));
        } finally {
            remove_filter('application_password_is_api_request', '__return_true');
            remove_filter('wp_is_application_passwords_available', '__return_true', 1);
            delete_site_option('using_application_passwords');
            wp_set_current_user(0);
            \FluentAuth\App\Modules\Network\NetworkMode::reset();
            $this->freshRegisteredHandler();
        }
    }

    public function testARefusalForTheRoleIsNotAFailedAttempt()
    {
        $_SERVER['PHP_AUTH_USER'] = 'admin';
        $_SERVER['PHP_AUTH_PW'] = 'whatever';

        $this->handler->logFailedAppPasswordAuth(new \WP_Error('application_passwords_disabled_for_user', 'Not for this role.'));
        $this->assertSame(0, $this->countRows('failed'));

        $this->handler->logFailedAppPasswordAuth(new \WP_Error('incorrect_password', 'Wrong.'));
        $this->assertSame(1, $this->countRows('failed'));
    }

    /** Over XML-RPC core gives a wrong account password the same error, so there it is a guess. */
    public function testARefusalForTheRoleStillCountsAsAnAccountPasswordGuess()
    {
        $userId = self::factory()->user->create(['role' => 'editor', 'user_login' => 'jane_editor', 'user_pass' => 'right-password']);
        \WP_Application_Passwords::create_new_application_password($userId, ['name' => 'Zapier']);

        add_filter('wp_is_application_passwords_available', '__return_true');
        add_filter('application_password_is_api_request', '__return_true');
        update_option('__fls_auth_settings', array_merge(Helper::getAuthSettings(), ['app_password_roles' => ['administrator']]));
        Helper::resetStatics();
        // The plugin's own handler logs once per request, and the whole suite is one request.
        remove_all_actions('wp_login_failed');
        add_action('wp_login_failed', [$this->handler, 'logFailedAuth'], 10, 2);

        try {
            $result = wp_authenticate('jane_editor', 'wrong-password');
        } finally {
            remove_filter('wp_is_application_passwords_available', '__return_true');
            remove_filter('application_password_is_api_request', '__return_true');
        }

        $this->assertWPError($result);
        $this->assertSame('application_passwords_disabled_for_user', $result->get_error_code());

        $rows = flsDb()->table('fls_auth_logs')->where('status', 'failed')->get();
        $this->assertCount(1, $rows);
        $this->assertNotSame('app_password', $rows[0]->media, 'counted with account passwords, not with app passwords');
    }

    public function testItNeverReEnablesAppPasswordsThatAreAlreadyDisabled()
    {
        $_SERVER['PHP_AUTH_USER'] = 'admin';
        $_SERVER['PHP_AUTH_PW'] = 'wrong password';

        $this->assertFalse($this->handler->maybeBlockAppPasswordAuth(false));
    }

    public function testFailedAppPasswordAttemptIsLoggedAndCountsTowardsTheLimit()
    {
        $_SERVER['PHP_AUTH_USER'] = 'admin';
        $_SERVER['PHP_AUTH_PW'] = 'wrong password';

        $error = new \WP_Error('incorrect_password', 'The provided password is an invalid application password.');

        $this->handler->logFailedAppPasswordAuth($error);

        global $wpdb;
        $row = $wpdb->get_row("SELECT * FROM {$wpdb->prefix}fls_auth_logs WHERE `status` = 'failed' LIMIT 1");

        $this->assertNotNull($row);
        $this->assertSame('admin', $row->username);
        $this->assertSame('app_password', $row->media);
        $this->assertSame('incorrect_password', $row->error_code);
        $this->assertSame(Helper::getIp(), $row->ip);
    }

    /**
     * XML-RPC carries credentials in the request body, not Basic auth headers, and
     * that path already fires `wp_login_failed`. Logging here too would double count.
     */
    public function testFailedAttemptWithoutBasicAuthCredentialsIsNotLogged()
    {
        $error = new \WP_Error('incorrect_password', 'The provided password is an invalid application password.');

        $this->handler->logFailedAppPasswordAuth($error);

        $this->assertSame(0, $this->countRows('failed'));
    }

    /**
     * The limit counts log rows, and $wpdb refuses a whole row over one value that does not fit.
     *
     * @dataProvider oversizedValues
     */
    public function testAnOversizedValueDoesNotCostTheFailedRow($agent, $message)
    {
        $this->withAgent($agent, function () use ($message) {
            for ($i = 0; $i < 5; $i++) {
                (new LoginSecurityHandler())->logFailedAuth('admin', new \WP_Error('incorrect_password', $message));
            }
            $this->assertSame(5, (int)$this->countRows('failed'));

            $refused = $this->handler->maybeCheckLoginAttempts(new \WP_User(1), 'admin', 'right');
            $this->assertWpErrorWithCode($refused, 'login_error');
            $this->assertSame(1, (int)$this->countRows('blocked'));
        });
    }

    public function oversizedValues()
    {
        return [
            'long browser name'            => [str_repeat('a', 220), 'No'],
            'browser name that escapes'    => ['<' . str_repeat('"', 189), 'No'],
            'long non-Latin browser name'  => [str_repeat('ব', 220), 'No'],
            'long message'                 => ['Mozilla/5.0', str_repeat('a', 300)],
            'translated message, in bytes' => ['Mozilla/5.0', str_repeat('ব', 100)]
        ];
    }

    public function testAnOversizedBrowserNameDoesNotCostTheSuccessRow()
    {
        $this->withAgent(str_repeat('a', 220), function () {
            $user = $this->factory->user->create_and_get();
            $this->handler->logAuthSuccess($user->user_login, $user);
            $this->assertSame(1, (int)$this->countRows('success'));
        });
    }

    /* 100 letters of Bangla are 300 bytes, and the description column holds 255. */
    public function testATranslatedDescriptionDoesNotCostARecoveryOrAppPasswordRow()
    {
        RecoveryService::log('probe_recovery', str_repeat('ব', 100));
        (new \ReflectionMethod(AppPasswords::class, 'log'))->invoke(null, $this->factory->user->create_and_get(), ['name' => str_repeat('ব', 100)]);

        $this->assertNotNull(flsDb()->table('fls_auth_logs')->where('media', 'probe_recovery')->first());
        $this->assertNotNull(flsDb()->table('fls_auth_logs')->where('media', 'app_password_revoked')->first());
    }

    private function withAgent($agent, callable $fn)
    {
        $previous = isset($_SERVER['HTTP_USER_AGENT']) ? $_SERVER['HTTP_USER_AGENT'] : null;
        $_SERVER['HTTP_USER_AGENT'] = $agent;

        try {
            $fn();
        } finally {
            if ($previous === null) {
                unset($_SERVER['HTTP_USER_AGENT']);
            } else {
                $_SERVER['HTTP_USER_AGENT'] = $previous;
            }
        }
    }

    public function testMissingUserAgentDoesNotBreakLogging()
    {
        $originalAgent = isset($_SERVER['HTTP_USER_AGENT']) ? $_SERVER['HTTP_USER_AGENT'] : null;
        unset($_SERVER['HTTP_USER_AGENT']);

        $_SERVER['PHP_AUTH_USER'] = 'admin';
        $_SERVER['PHP_AUTH_PW'] = 'wrong password';

        try {
            $this->handler->logFailedAppPasswordAuth(new \WP_Error('incorrect_password', 'nope'));
            $this->assertSame(1, $this->countRows('failed'));
        } finally {
            if ($originalAgent !== null) {
                $_SERVER['HTTP_USER_AGENT'] = $originalAgent;
            }
        }
    }

    private function blockedRow()
    {
        global $wpdb;

        return $wpdb->get_row("SELECT * FROM {$wpdb->prefix}fls_auth_logs WHERE `status` = 'blocked' LIMIT 1");
    }

    /**
     * checkLoginAttempt() used to bump the blocked row's count and then logBlockedAuth()
     * bumped it again, so `count` grew by 2 per blocked attempt.
     */
    public function testEachBlockedAttemptIsCountedExactlyOnce()
    {
        $this->seedFailedAttempts(6);

        // 4 separate requests, each hitting the limit. First creates the row, rest bump it.
        for ($i = 0; $i < 4; $i++) {
            $handler = new LoginSecurityHandler();
            $_SERVER['PHP_AUTH_USER'] = 'admin';
            $_SERVER['PHP_AUTH_PW'] = 'wrong password';
            $this->assertFalse($handler->maybeBlockAppPasswordAuth(true));
        }

        $this->assertSame(1, $this->countRows('blocked'), 'Only one blocked row should exist');
        $this->assertSame(4, (int)$this->blockedRow()->count);
    }

    public function testBlockedAttemptsOnTheWebLoginPathAreCountedOnceToo()
    {
        $this->seedFailedAttempts(6, 'web');

        for ($i = 0; $i < 3; $i++) {
            $handler = new LoginSecurityHandler();
            $error = $handler->maybeCheckLoginAttempts(
                new \WP_Error('incorrect_password', 'nope'),
                'admin',
                'wrong password'
            );
            $this->assertWpErrorWithCode($error, 'login_error');
        }

        $this->assertSame(1, $this->countRows('blocked'));
        $this->assertSame(3, (int)$this->blockedRow()->count);
    }

    /**
     * The lockout must keep sliding while attempts continue, so `created_at` is still
     * refreshed on every blocked attempt even though the count is no longer bumped here.
     */
    public function testBlockedAttemptRefreshesTheLockoutWindow()
    {
        global $wpdb;

        $this->seedFailedAttempts(6);

        $first = new LoginSecurityHandler();
        $_SERVER['PHP_AUTH_USER'] = 'admin';
        $_SERVER['PHP_AUTH_PW'] = 'wrong password';
        $this->assertFalse($first->maybeBlockAppPasswordAuth(true));

        // Age the blocked row so it is close to falling out of the window.
        $staleDate = date('Y-m-d H:i:s', current_time('timestamp') - 20 * 60);
        $wpdb->update(
            "{$wpdb->prefix}fls_auth_logs",
            ['created_at' => $staleDate],
            ['id' => $this->blockedRow()->id]
        );

        $second = new LoginSecurityHandler();
        $this->assertFalse($second->maybeBlockAppPasswordAuth(true));

        $this->assertNotSame(
            $staleDate,
            $this->blockedRow()->created_at,
            'created_at should be refreshed so the lockout slides'
        );
    }

    /**
     * logBlockedAuth() looked back a fixed 1 hour while checkLoginAttempt() uses
     * login_try_timing (30 minutes by default). A blocked row that had already expired
     * was therefore still visible to logBlockedAuth(), which bumped that stale row
     * instead of recording the new lockout - losing the log entry and the notification.
     */
    public function testAnExpiredBlockedRowIsNotRevivedByANewLockout()
    {
        global $wpdb;

        // A blocked row from 45 minutes ago: outside the 30 minute window, inside 1 hour.
        $staleDate = date('Y-m-d H:i:s', current_time('timestamp') - 45 * 60);
        $wpdb->insert("{$wpdb->prefix}fls_auth_logs", [
            'username'   => 'admin',
            'ip'         => Helper::getIp(),
            'status'     => 'blocked',
            'error_code' => 'blocked',
            'media'      => 'web',
            'count'      => 7,
            'created_at' => $staleDate,
            'updated_at' => $staleDate,
        ]);

        $staleId = (int)$wpdb->insert_id;

        $this->seedFailedAttempts(6);

        $_SERVER['PHP_AUTH_USER'] = 'admin';
        $_SERVER['PHP_AUTH_PW'] = 'wrong password';
        $this->assertFalse($this->handler->maybeBlockAppPasswordAuth(true));

        $stale = $wpdb->get_row("SELECT * FROM {$wpdb->prefix}fls_auth_logs WHERE id = {$staleId}");
        $this->assertSame(7, (int)$stale->count, 'The expired block must be left alone');

        $fresh = $wpdb->get_row(
            "SELECT * FROM {$wpdb->prefix}fls_auth_logs WHERE `status` = 'blocked' AND id != {$staleId}"
        );
        $this->assertNotNull($fresh, 'The new lockout must be recorded as its own entry');
        $this->assertSame(1, (int)$fresh->count);
        $this->assertSame('app_password', $fresh->media);
    }

    private function seedAccountFailures($userId, $count, $ipPrefix = '203.0.113.')
    {
        global $wpdb;

        for ($i = 0; $i < $count; $i++) {
            $wpdb->insert("{$wpdb->prefix}fls_auth_logs", [
                'username'   => 'site_admin',
                'user_id'    => $userId,
                // A different source each time: this is what the IP limit cannot see.
                'ip'         => $ipPrefix . (($i % 200) + 1),
                'status'     => 'failed',
                'media'      => 'web',
                'count'      => 1,
                'created_at' => current_time('mysql'),
                'updated_at' => current_time('mysql'),
            ]);
        }
    }

    private function seedSuccessFrom($userId, $ip)
    {
        global $wpdb;

        $wpdb->insert("{$wpdb->prefix}fls_auth_logs", [
            'username'   => 'site_admin',
            'user_id'    => $userId,
            'ip'         => $ip,
            'status'     => 'success',
            'media'      => 'web',
            'count'      => 1,
            'created_at' => current_time('mysql'),
            'updated_at' => current_time('mysql'),
        ]);
    }

    public function testNoChallengeForAnAccountThatIsNotUnderAttack()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $this->seedAccountFailures($user->ID, 4);

        $this->assertFalse($this->handler->maybeRequireLoginChallenge(false, $user));
    }

    /**
     * Default limit is 5, so the account threshold is 15 spread across any number of IPs.
     */
    public function testChallengeIsRaisedOnceAccountFailuresCrossTheThreshold()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $this->seedAccountFailures($user->ID, 15);

        $this->assertTrue($this->handler->maybeRequireLoginChallenge(false, $user));
    }

    /**
     * The whole point of counting per account: none of these IPs individually comes
     * close to the per IP limit, so the existing block never fires.
     */
    public function testFailuresAreCountedAcrossManyDistinctIps()
    {
        global $wpdb;

        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $this->seedAccountFailures($user->ID, 15);

        $maxPerIp = (int)$wpdb->get_var(
            "SELECT MAX(c) FROM (SELECT COUNT(*) AS c FROM {$wpdb->prefix}fls_auth_logs GROUP BY ip) t"
        );

        $this->assertSame(1, $maxPerIp, 'No single IP is anywhere near the IP limit');
        $this->assertTrue($this->handler->maybeRequireLoginChallenge(false, $user));
    }

    /**
     * Without this the owner would be challenged on every login for as long as someone
     * kept guessing - which is the lockout-as-a-weapon problem all over again.
     */
    public function testAnIpTheUserHasLoggedInFromBeforeIsNotChallenged()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $this->seedAccountFailures($user->ID, 40);
        $this->seedSuccessFrom($user->ID, Helper::getIp());

        $this->assertTrue($this->handler->isTrustedIpForUser($user));
        $this->assertFalse($this->handler->maybeRequireLoginChallenge(false, $user));
    }

    public function testTrustIsPerUserNotPerIp()
    {
        $victim = $this->factory->user->create_and_get(['role' => 'administrator']);
        $other = $this->factory->user->create_and_get(['role' => 'subscriber']);

        // Someone else signing in from this IP must not vouch for the victim's account.
        $this->seedSuccessFrom($other->ID, Helper::getIp());
        $this->seedAccountFailures($victim->ID, 15);

        $this->assertFalse($this->handler->isTrustedIpForUser($victim));
        $this->assertTrue($this->handler->maybeRequireLoginChallenge(false, $victim));
    }

    public function testAccountThresholdIsFilterable()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $this->seedAccountFailures($user->ID, 6);
        $this->assertFalse($this->handler->maybeRequireLoginChallenge(false, $user));

        $filter = function () {
            return 6;
        };

        add_filter('fluent_auth/account_attempt_limit', $filter);
        $result = $this->handler->maybeRequireLoginChallenge(false, $user);
        remove_filter('fluent_auth/account_attempt_limit', $filter);

        $this->assertTrue($result);
    }

    public function testChallengeIsSkippedWhenTheAttemptLimitIsDisabled()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $settings = Helper::getAuthSettings();
        $settings['login_try_limit'] = 0;
        update_option('__fls_auth_settings', $settings);
        Helper::resetStatics();

        $this->seedAccountFailures($user->ID, 50);

        $this->assertFalse($this->handler->maybeRequireLoginChallenge(false, $user));
    }

    // ------------------------------------------------------- login security always on

    /**
     * There is deliberately no setting for this. Every protection here reads the rows
     * the log writes, so an off switch would just be a way to silently disable the
     * plugin - and the old `enable_auth_logs` one did nothing anyway, because it
     * compared the string 'no' as a boolean.
     */
    public function testLoginSecurityIsOnAndCannotBeSwitchedOffFromSettings()
    {
        $settings = Helper::getAuthSettings();

        $this->assertArrayNotHasKey('enable_auth_logs', $settings);
        $this->assertTrue(Helper::isLoginSecurityEnabled());

        // Even an option left over from an older version must not turn it off.
        $settings['enable_auth_logs'] = 'no';
        update_option('__fls_auth_settings', $settings);
        Helper::resetStatics();

        $this->assertTrue(Helper::isLoginSecurityEnabled());
    }

    public function testAStaleDisabledOptionStillLogsAndEnforces()
    {
        $settings = Helper::getAuthSettings();
        $settings['enable_auth_logs'] = 'no';
        update_option('__fls_auth_settings', $settings);
        Helper::resetStatics();

        $this->handler->logFailedAuth('admin', new \WP_Error('incorrect_password', 'nope'));
        $this->assertSame(1, $this->countRows('failed'));

        $this->seedFailedAttempts(5);

        $_SERVER['PHP_AUTH_USER'] = 'admin';
        $_SERVER['PHP_AUTH_PW'] = 'wrong password';

        $this->assertFalse($this->handler->maybeBlockAppPasswordAuth(true));
    }

    public function testCodeCanStillOptOutThroughTheFilter()
    {
        add_filter('fluent_auth/login_security_enabled', '__return_false');

        try {
            $this->assertFalse(Helper::isLoginSecurityEnabled());

            $this->handler->logFailedAuth('admin', new \WP_Error('incorrect_password', 'nope'));
            $this->assertSame(0, $this->countRows('failed'));

            $this->seedFailedAttempts(50);

            $_SERVER['PHP_AUTH_USER'] = 'admin';
            $_SERVER['PHP_AUTH_PW'] = 'wrong password';

            $this->assertTrue((new LoginSecurityHandler())->maybeBlockAppPasswordAuth(true));

            $user = $this->factory->user->create_and_get(['role' => 'administrator']);
            $this->seedAccountFailures($user->ID, 50);
            $this->assertFalse($this->handler->maybeRequireLoginChallenge(false, $user));
        } finally {
            remove_filter('fluent_auth/login_security_enabled', '__return_false');
        }
    }

    // --------------------------------------------------------------- attempt boundary

    public function testTheConfiguredLimitIsTheActualNumberOfAllowedFailures()
    {
        // Limit is 5, so 4 previous failures still leave one attempt.
        $this->seedFailedAttempts(4);

        $_SERVER['PHP_AUTH_USER'] = 'admin';
        $_SERVER['PHP_AUTH_PW'] = 'wrong password';

        $this->assertTrue($this->handler->maybeBlockAppPasswordAuth(true));
    }

    public function testTheAttemptAfterTheLimitIsBlocked()
    {
        // Used to allow a 6th: the test was `$limit >= $count`.
        $this->seedFailedAttempts(5);

        $_SERVER['PHP_AUTH_USER'] = 'admin';
        $_SERVER['PHP_AUTH_PW'] = 'wrong password';

        $this->assertFalse($this->handler->maybeBlockAppPasswordAuth(true));
    }

    // ------------------------------------------------------ emailed token exemption

    /**
     * A magic link or 2FA code redeemed from the user's inbox is not a password guess.
     * Without this a locked out admin has no way back in until the window expires.
     */
    public function testATokenVerifiedLoginIsNotStoppedByTheBlock()
    {
        $this->seedFailedAttempts(20, 'web');

        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        // Control: an ordinary login from this IP is blocked.
        $blocked = $this->handler->maybeCheckLoginAttempts($user, $user->user_login, 'pw');
        $this->assertWpErrorWithCode($blocked, 'login_error');

        Helper::setTokenVerifiedLogin(true);
        $allowed = (new LoginSecurityHandler())->maybeCheckLoginAttempts($user, $user->user_login, 'pw');
        Helper::setTokenVerifiedLogin(false);

        $this->assertSame($user, $allowed);
    }

    /**
     * The exemption must skip the block only. If it skipped the rest of the method a
     * magic link would become a way around two factor authentication.
     */
    public function testATokenVerifiedLoginStillRunsTheTwoFactorHook()
    {
        $this->seedFailedAttempts(20);

        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $fired = false;
        $spy = function () use (&$fired) {
            $fired = true;
        };

        add_action('fluent_auth/login_attempts_checked', $spy);
        Helper::setTokenVerifiedLogin(true);
        (new LoginSecurityHandler())->maybeCheckLoginAttempts($user, $user->user_login, 'pw');
        Helper::setTokenVerifiedLogin(false);
        remove_action('fluent_auth/login_attempts_checked', $spy);

        $this->assertTrue($fired);
    }

    public function testTheTokenExemptionIsClearedByResetStatics()
    {
        Helper::setTokenVerifiedLogin(true);
        $this->assertTrue(Helper::isTokenVerifiedLogin());

        Helper::resetStatics();

        $this->assertFalse(Helper::isTokenVerifiedLogin());
    }

    public function testHooksAreRegistered()
    {
        $this->handler->register();

        $this->assertNotFalse(
            has_filter('wp_is_application_passwords_available', [$this->handler, 'maybeBlockAppPasswordAuth'])
        );
        $this->assertNotFalse(
            has_action('application_password_failed_authentication', [$this->handler, 'logFailedAppPasswordAuth'])
        );
    }

    // ------------------------------------------------------------- IP allow / block

    /**
     * The lists are checked at the same choke point the attempt limit uses, so these pin
     * down that both login routes honour them - and, for the allow list, that it changes
     * only whether the attempt is counted.
     *
     * A public REMOTE_ADDR is set first: the allow list refuses to apply while the site's
     * addresses are ambiguous, and the test suite's default loopback address is exactly
     * that case.
     */
    private function fromPublicAddress()
    {
        $_SERVER['REMOTE_ADDR'] = '198.51.100.20';
        Helper::resetStatics();

        return '198.51.100.20';
    }

    public function testAnAllowedAddressIsNotLockedOutByTheAttemptLimit()
    {
        $ip = $this->fromPublicAddress();
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $this->seedFailedAttempts(20, 'web');

        // Control: without the allow list this address is well past the limit.
        $this->assertWpErrorWithCode(
            $this->handler->maybeCheckLoginAttempts($user, $user->user_login, 'pw'),
            'login_error'
        );

        \FluentAuth\App\Services\IpRules::save(['allow' => [$ip], 'block' => []]);

        $this->assertSame(
            $user,
            (new LoginSecurityHandler())->maybeCheckLoginAttempts($user, $user->user_login, 'pw')
        );
    }

    public function testTheAllowListReachesTheApplicationPasswordPathToo()
    {
        $ip = $this->fromPublicAddress();

        $this->seedFailedAttempts(20);

        $_SERVER['PHP_AUTH_USER'] = 'admin';
        $_SERVER['PHP_AUTH_PW'] = 'wrong password';

        $this->assertFalse($this->handler->maybeBlockAppPasswordAuth(true));

        \FluentAuth\App\Services\IpRules::save(['allow' => [$ip], 'block' => []]);

        $this->assertTrue((new LoginSecurityHandler())->maybeBlockAppPasswordAuth(true));
    }

    /**
     * Blocks an address the way an administrator would: from their own, which is a
     * different one - the list refuses to store a rule covering whoever is saving it.
     *
     * @param string $range
     * @return void
     */
    private function blockFromElsewhere($range)
    {
        $_SERVER['REMOTE_ADDR'] = '198.51.100.20';
        Helper::resetStatics();

        $saved = \FluentAuth\App\Services\IpRules::save(['allow' => [], 'block' => [$range]]);

        $this->assertIsArray($saved, 'the block list should have saved');
    }

    /**
     * @param string $ip
     * @return void
     */
    private function arriveFrom($ip)
    {
        $_SERVER['REMOTE_ADDR'] = $ip;
        Helper::resetStatics();
    }

    public function testABlockedAddressIsRefusedEvenWithNoFailuresAtAll()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $this->blockFromElsewhere('45.148.10.0/24');
        $this->arriveFrom('45.148.10.72');

        $this->assertEquals(0, $this->countRows('failed'));

        $this->assertWpErrorWithCode(
            (new LoginSecurityHandler())->maybeCheckLoginAttempts($user, $user->user_login, 'pw'),
            'login_error'
        );
    }

    /**
     * The block list is not part of the attempt limit, so switching that off must not
     * switch this off with it.
     */
    public function testABlockedAddressIsRefusedEvenWhenTheAttemptLimitIsDisabled()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $this->blockFromElsewhere('45.148.10.72');

        $settings = get_option('__fls_auth_settings');
        $settings['login_try_limit'] = 0;
        $settings['login_try_timing'] = 0;
        update_option('__fls_auth_settings', $settings);

        $this->arriveFrom('45.148.10.72');

        $this->assertWpErrorWithCode(
            (new LoginSecurityHandler())->maybeCheckLoginAttempts($user, $user->user_login, 'pw'),
            'login_error'
        );
    }

    public function testAnAddressOutsideTheBlockedRangeIsUntouched()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $this->blockFromElsewhere('45.148.10.0/24');
        $this->arriveFrom('45.148.11.72');

        $this->assertSame(
            $user,
            (new LoginSecurityHandler())->maybeCheckLoginAttempts($user, $user->user_login, 'pw')
        );
    }

    public function testABlockedAddressIsToldThePasswordIsRightOnlyOnce()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $this->blockFromElsewhere('45.148.10.0/24');
        $this->arriveFrom('45.148.10.72');

        $first = (new LoginSecurityHandler())->maybeCheckLoginAttempts($user, $user->user_login, 'pw');
        $this->assertStringContainsString('password are correct', $first->get_error_message());

        foreach ([$user, new \WP_Error('incorrect_password', 'no')] as $attempt) {
            $again = (new LoginSecurityHandler())->maybeCheckLoginAttempts($attempt, $user->user_login, 'pw');
            $this->assertSame('Logins from your network are not permitted on this site.', $again->get_error_message());
        }
    }

    // ------------------------------------------------ restricting a role by address

    /**
     * @param string $role
     * @return \WP_User
     */
    private function restrictRoleToOfficeAddress($role = 'administrator')
    {
        $this->assertFalse(
            defined('FLUENT_AUTH_DISABLE_IP_RESTRICTION'),
            'the wp-config escape hatch leaked from an earlier test, so this proves nothing'
        );

        $_SERVER['REMOTE_ADDR'] = '198.51.100.20';
        Helper::resetStatics();

        $saved = \FluentAuth\App\Services\IpRules::save([
            'allow'            => ['198.51.100.20'],
            'block'            => [],
            'restricted_roles' => [$role]
        ]);

        $this->assertIsArray($saved, 'the restriction should have saved');

        return $this->factory->user->create_and_get(['role' => $role]);
    }

    public function testARestrictedRoleIsRefusedFromAnywhereElse()
    {
        $admin = $this->restrictRoleToOfficeAddress();

        // From the listed address it is an ordinary login.
        $this->assertSame(
            $admin,
            (new LoginSecurityHandler())->maybeCheckLoginAttempts($admin, $admin->user_login, 'pw')
        );

        $this->arriveFrom('45.148.10.72');

        $this->assertWpErrorWithCode(
            (new LoginSecurityHandler())->maybeCheckLoginAttempts($admin, $admin->user_login, 'pw'),
            'login_error'
        );
        $this->assertEquals(1, $this->countRows('blocked'));
    }

    public function testARestrictedRoleIsToldThePasswordIsRightOnlyOnce()
    {
        $admin = $this->restrictRoleToOfficeAddress();
        $this->arriveFrom('45.148.10.72');

        $first = (new LoginSecurityHandler())->maybeCheckLoginAttempts($admin, $admin->user_login, 'pw');
        $this->assertStringContainsString('password are correct', $first->get_error_message());

        $this->assertRightAndWrongPasswordsReadTheSame($admin);
    }

    public function testARestrictedRoleIsToldOnceEvenWithTheAttemptLimitOff()
    {
        $admin = $this->restrictRoleToOfficeAddress();

        $settings = get_option('__fls_auth_settings');
        $settings['login_try_limit'] = 0;
        $settings['login_try_timing'] = 0;
        update_option('__fls_auth_settings', $settings);
        Helper::resetStatics();

        $this->arriveFrom('45.148.10.72');

        $first = (new LoginSecurityHandler())->maybeCheckLoginAttempts($admin, $admin->user_login, 'pw');
        $this->assertStringContainsString('password are correct', $first->get_error_message());

        $this->assertRightAndWrongPasswordsReadTheSame($admin);
    }

    /**
     * After the first refusal, a right and a wrong password must get the same reply, or
     * the reply is a way to test passwords.
     */
    private function assertRightAndWrongPasswordsReadTheSame($user)
    {
        foreach (range(1, 3) as $round) {
            $right = (new LoginSecurityHandler())->maybeCheckLoginAttempts($user, $user->user_login, 'pw');
            $wrong = (new LoginSecurityHandler())->maybeCheckLoginAttempts(
                new \WP_Error('incorrect_password', 'core says no'),
                $user->user_login,
                'pw'
            );

            $this->assertInstanceOf(\WP_Error::class, $right, "round $round");
            $this->assertSame($wrong->get_error_code(), $right->get_error_code(), "round $round");
            $this->assertSame($wrong->get_error_message(), $right->get_error_message(), "round $round");
            $this->assertStringNotContainsString('correct', $right->get_error_message());
        }
    }

    public function testAnUnrestrictedRoleSignsInFromAnywhere()
    {
        $this->restrictRoleToOfficeAddress('administrator');
        $subscriber = $this->factory->user->create_and_get(['role' => 'subscriber']);

        $this->arriveFrom('45.148.10.72');

        $this->assertSame(
            $subscriber,
            (new LoginSecurityHandler())->maybeCheckLoginAttempts($subscriber, $subscriber->user_login, 'pw')
        );
    }

    /**
     * The exemption that lets a locked out administrator back in with a magic link must not
     * also be a way around "administrators may only sign in from the office".
     */
    public function testAMagicLinkDoesNotGetRoundTheAddressRestriction()
    {
        $admin = $this->restrictRoleToOfficeAddress();

        $this->arriveFrom('45.148.10.72');

        Helper::setTokenVerifiedLogin(true);

        $result = (new LoginSecurityHandler())->maybeCheckLoginAttempts($admin, $admin->user_login, 'pw');

        Helper::setTokenVerifiedLogin(false);

        $this->assertWpErrorWithCode($result, 'login_error');
    }

    /**
     * A provider vouching for who somebody is says nothing about where they are, and social
     * logins never reach the authenticate chain.
     */
    public function testASocialLoginDoesNotGetRoundTheAddressRestrictionEither()
    {
        $admin = $this->restrictRoleToOfficeAddress();
        $handler = new LoginSecurityHandler();

        $this->assertTrue($handler->maybeDenyRestrictedLocation(true, $admin, 'google'));

        $this->arriveFrom('45.148.10.72');

        $this->assertWpErrorWithCode(
            $handler->maybeDenyRestrictedLocation(true, $admin, 'google'),
            'login_error'
        );

        // Without a provider AuthService only understands a plain false as a refusal.
        $this->assertFalse($handler->maybeDenyRestrictedLocation(true, $admin, ''));
    }

    public function testTheRestrictionReachesApplicationPasswordsToo()
    {
        $admin = $this->restrictRoleToOfficeAddress();

        $_SERVER['PHP_AUTH_USER'] = $admin->user_login;
        $_SERVER['PHP_AUTH_PW'] = 'an application password';

        $this->assertTrue((new LoginSecurityHandler())->maybeBlockAppPasswordAuth(true));

        $this->arriveFrom('45.148.10.72');

        $this->assertFalse((new LoginSecurityHandler())->maybeBlockAppPasswordAuth(true));
    }


    /**
     * Refusing the login must not skip the record: the dashboard's view of who is
     * attacking the site is built entirely out of these rows.
     */
    public function testARefusedAttemptFromABlockedAddressIsStillLogged()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $this->blockFromElsewhere('45.148.10.72');
        $this->arriveFrom('45.148.10.72');

        (new LoginSecurityHandler())->maybeCheckLoginAttempts($user, $user->user_login, 'pw');

        $this->assertEquals(1, $this->countRows('blocked'));
    }

    // ----------------------------------------- what a blocked address is actually told

    /**
     * The message that stops the support ticket.
     *
     * Somebody typing the right password into a site that refuses them is owed more than
     * "not permitted": which address is being refused, and - if they run the place - how to
     * get back in without us.
     */
    public function testAnAdministratorWithTheRightPasswordIsToldTheAddressAndTheWayBackIn()
    {
        $admin = $this->factory->user->create_and_get(['role' => 'administrator']);

        $this->blockFromElsewhere('45.148.10.0/24');
        $this->arriveFrom('45.148.10.72');

        $error = (new LoginSecurityHandler())->maybeCheckLoginAttempts($admin, $admin->user_login, 'pw');

        $this->assertWpErrorWithCode($error, 'login_error');

        $message = $error->get_error_message();

        $this->assertStringContainsString('45.148.10.72', $message);
        $this->assertStringContainsString('FLUENT_AUTH_DISABLE_IP_RESTRICTION', $message);
    }

    /**
     * The constant is only useful to somebody who can edit wp-config.php, and telling a
     * subscriber to go and do that is how a support ticket becomes two support tickets.
     */
    public function testAnOrdinaryUserIsPointedAtTheAdministratorInstead()
    {
        $subscriber = $this->factory->user->create_and_get(['role' => 'subscriber']);

        $this->blockFromElsewhere('45.148.10.0/24');
        $this->arriveFrom('45.148.10.72');

        $error = (new LoginSecurityHandler())->maybeCheckLoginAttempts($subscriber, $subscriber->user_login, 'pw');

        $message = $error->get_error_message();

        $this->assertStringContainsString('45.148.10.72', $message);
        $this->assertStringNotContainsString('FLUENT_AUTH_DISABLE_IP_RESTRICTION', $message);
        $this->assertStringContainsString('contact', $message);
    }

    /**
     * The explanation is earned by proving you hold the account. Without that, naming the
     * rule only tells whoever is guessing which network to move to next.
     */
    public function testAWrongPasswordIsToldNothingItCouldNotGuess()
    {
        $this->blockFromElsewhere('45.148.10.0/24');
        $this->arriveFrom('45.148.10.72');

        $error = (new LoginSecurityHandler())->maybeCheckLoginAttempts(
            new \WP_Error('incorrect_password', 'nope'),
            'admin',
            'pw'
        );

        $message = $error->get_error_message();

        $this->assertStringNotContainsString('45.148.10.72', $message);
        $this->assertStringNotContainsString('FLUENT_AUTH_DISABLE_IP_RESTRICTION', $message);
    }

    /**
     * The log is where an administrator who is not locked out goes to find out why somebody
     * else is, so it names the rule rather than saying "blocked".
     */
    public function testTheLogNamesTheRuleThatRefusedTheLogin()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $this->blockFromElsewhere('45.148.10.0/24');
        $this->arriveFrom('45.148.10.72');

        (new LoginSecurityHandler())->maybeCheckLoginAttempts($user, $user->user_login, 'pw');

        $this->assertEquals('Blocked by IP rule 45.148.10.0/24', $this->blockedRow()->description);
    }

    /**
     * The wp-config escape hatch, the way back in when the list is wrong and nobody can log
     * in to change it.
     *
     * KEEP THIS LAST. A constant cannot be undefined, so from here on the restriction is
     * switched off for everything that runs afterwards in this process. Running it in a
     * separate process is not the answer either: the child runs wpTearDownAfterClass on its
     * way out, which drops the log tables, and DDL does not roll back - the parent is left
     * without them. Anything relying on the restriction asserts the constant is absent
     * first, so a leak fails loudly rather than passing quietly.
     */
    public function testTheRestrictionCanBeSwitchedOffFromWpConfig()
    {
        $admin = $this->restrictRoleToOfficeAddress();

        // Appended, not saved over the top: save() replaces both lists and the roles with it.
        $this->assertIsArray(\FluentAuth\App\Services\IpRules::add('block', '45.148.10.0/24'));

        $this->arriveFrom('45.148.10.72');

        $this->assertTrue(\FluentAuth\App\Services\IpRules::deniesSignIn($admin));
        $this->assertTrue(\FluentAuth\App\Services\IpRules::isBlocked('45.148.10.72'));

        define('FLUENT_AUTH_DISABLE_IP_RESTRICTION', true);

        $this->assertFalse(\FluentAuth\App\Services\IpRules::deniesSignIn($admin));

        /*
         * The half that was missing: the escape hatch used to stand down the role
         * restriction only, so an administrator who had blocked their own network had
         * nothing to edit wp-config.php *for*.
         */
        $this->assertFalse(\FluentAuth\App\Services\IpRules::isBlocked('45.148.10.72'));

        $this->assertSame(
            $admin,
            (new LoginSecurityHandler())->maybeCheckLoginAttempts($admin, $admin->user_login, 'pw')
        );

        /*
         * And the social path, which asks a different function entirely - it never enters
         * the authenticate chain. An escape hatch that reached one way in and not the other
         * would be an administrator editing wp-config.php and still being turned away.
         */
        $this->assertTrue(
            (new LoginSecurityHandler())->maybeDenyRestrictedLocation(true, $admin, 'google')
        );
    }

    /* ------------------------------------------- sign ins nothing else can see */

    /**
     * A management dashboard, a community invitation, a checkout that signs the customer
     * in: all of them call wp_set_auth_cookie() directly, none of them reaches the
     * `authenticate` chain, and until now none of them appeared in the log at all. The
     * owner could see the plugin updates a dashboard had performed but not the sign in
     * that performed them - which is exactly the question asked when something looks
     * wrong.
     */
    public function test_a_sign_in_made_by_a_plugin_is_recorded()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $this->handler->noteDirectLogin('cookie', 0, 0, $user->ID);
        $this->handler->logDirectLogins();

        $row = $this->lastRowFor($user->ID);

        $this->assertNotNull($row, 'a sign in that fires no wp_login still happened');
        $this->assertSame('success', $row->status);
        $this->assertSame('direct_login', $row->media);
        $this->assertSame(Helper::getIp(), $row->ip);
        $this->assertSame('Programmatic login', Helper::getLoginMediaLabel($row->media));
    }

    /**
     * An ordinary sign in reaches both hooks - core mints the cookie and then fires
     * `wp_login` - and must be written once, by the one that knows what kind it was.
     */
    public function test_an_ordinary_sign_in_is_not_recorded_twice()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        // The front door: the `authenticate` chain hands back a user, then the cookie.
        $this->handler->noteChainAuthenticated($user);
        $this->handler->noteDirectLogin('cookie', 0, 0, $user->ID);
        $this->handler->logAuthSuccess($user->user_login, $user);
        $this->handler->logDirectLogins();

        $this->assertSame(1, $this->countRowsFor($user->ID));
        $this->assertSame('web', $this->lastRowFor($user->ID)->media);
    }

    /**
     * The case this whole path was written for. MainWP mints its own cookie and then
     * fires `wp_login` by hand, which used to be enough to have it written down as a
     * login form somebody had filled in. Nothing came through the `authenticate` chain,
     * so it is named for what it is.
     */
    public function test_a_plugin_that_fires_wp_login_itself_is_still_a_programmatic_login()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $this->handler->noteDirectLogin('cookie', 0, 0, $user->ID);
        $this->handler->logAuthSuccess($user->user_login, $user);
        $this->handler->logDirectLogins();

        $this->assertSame(1, $this->countRowsFor($user->ID));
        $this->assertSame('direct_login', $this->lastRowFor($user->ID)->media);
    }

    /**
     * And it collapses like any other, rather than leaving a row per sync because the
     * dashboard happened to announce itself.
     */
    public function test_repeated_sign_ins_that_fire_wp_login_collapse_too()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        foreach (range(1, 3) as $ignored) {
            LoginSecurityHandler::resetRequestState();
            $this->handler->noteDirectLogin('cookie', 0, 0, $user->ID);
            $this->handler->logAuthSuccess($user->user_login, $user);
            $this->handler->logDirectLogins();
        }

        $this->assertSame(1, $this->countRowsFor($user->ID));
        $this->assertSame(3, (int)$this->lastRowFor($user->ID)->count);
    }

    /**
     * Our own passwordless flows mint the cookie themselves and so look exactly like
     * somebody else's plugin doing it. They own up first, and are then written down
     * under the route they actually came in by - a Google sign in reads as Google, not
     * as an unexplained programmatic login by a plugin the owner cannot name.
     */
    public function test_our_own_passwordless_login_is_not_blamed_on_another_plugin()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        Helper::setLoginMedia('google');
        LoginSecurityHandler::noteOwnLogin($user->ID);

        $this->handler->noteDirectLogin('cookie', 0, 0, $user->ID);
        $this->handler->logAuthSuccess($user->user_login, $user);
        $this->handler->logDirectLogins();

        $this->assertSame(1, $this->countRowsFor($user->ID));
        $this->assertSame('google', $this->lastRowFor($user->ID)->media);
    }

    /**
     * The auto login after signup: ours, so not somebody else's plugin - but a completed
     * sign in all the same, and the owner auditing who reached their site today should
     * find it. Declaring it and then saying nothing else left no row at all.
     */
    public function test_the_signup_auto_login_is_recorded_as_our_own()
    {
        $user = $this->factory->user->create_and_get(['role' => 'subscriber']);

        (new \FluentAuth\App\Hooks\Handlers\CustomAuthHandler())->login($user->ID);
        $this->handler->logDirectLogins();

        $this->assertSame(1, $this->countRowsFor($user->ID));
        $this->assertNotSame(
            'direct_login',
            $this->lastRowFor($user->ID)->media,
            'the site signing in the member it just created is not an unknown plugin'
        );
    }

    /*
     * `wp_login` and `set_auth_cookie` arrive in whichever order the caller chose, and
     * the log has to read the same either way.
     */

    /**
     * Core mints the cookie first, so this is the order everything in WordPress uses -
     * and the one an early return in logAuthSuccess() naturally handles.
     */
    public function test_a_cookie_before_the_announcement_leaves_one_row()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $this->handler->noteDirectLogin('cookie', 0, 0, $user->ID);
        $this->handler->logAuthSuccess($user->user_login, $user);
        $this->handler->logDirectLogins();

        $this->assertSame(1, $this->countRowsFor($user->ID));
        $this->assertSame('direct_login', $this->lastRowFor($user->ID)->media);
    }

    /**
     * And the other way round. A caller announcing the sign in before minting its cookie
     * used to be written down twice - once by each logger, neither knowing about the
     * other.
     */
    public function test_an_announcement_before_the_cookie_leaves_one_row_too()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $this->handler->logAuthSuccess($user->user_login, $user);
        $this->handler->noteDirectLogin('cookie', 0, 0, $user->ID);
        $this->handler->logDirectLogins();

        $this->assertSame(1, $this->countRowsFor($user->ID));
    }

    /**
     * A cookie minted before the login was put through the front door. What accounts for
     * a sign in can arrive after its cookie, and when it does this is an ordinary login
     * - with the row, the notification and the action that go with one.
     */
    public function test_a_cookie_the_chain_vouches_for_afterwards_is_an_ordinary_login()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $this->handler->noteDirectLogin('cookie', 0, 0, $user->ID);
        $this->handler->noteChainAuthenticated($user);
        $this->handler->logAuthSuccess($user->user_login, $user);
        $this->handler->logDirectLogins();

        $this->assertSame(1, $this->countRowsFor($user->ID));
        $this->assertSame('web', $this->lastRowFor($user->ID)->media);
    }

    /* --------------------------------------------- through the real hooks, not by hand */

    /**
     * Everything above calls the handler directly, which proves the rules and not the
     * wiring. This one goes through WordPress: if `noteChainAuthenticated` were never
     * hooked, or hooked below the checks that can still refuse a login, an ordinary
     * sign in would be filed as somebody else's code and every test above would still
     * pass.
     */
    public function test_a_real_sign_in_through_wp_signon_is_recorded_as_the_front_door()
    {
        $password = wp_generate_password(20);
        $user = $this->factory->user->create_and_get([
            'role'      => 'administrator',
            'user_pass' => $password
        ]);

        /*
         * The registered handler, not this test's own instance - and its priority, which
         * has to sit above the checks that can still refuse a login. Hooked below
         * maybeDenyHeadlessLogin (1000) it would mark a refused login as accounted.
         */
        $priority = $this->registeredChainPriority();

        $this->assertNotNull($priority, 'precondition: register() hooked the chain');
        $this->assertGreaterThan(1000, $priority, 'the verdict, not an opinion on the way to it');

        $signedIn = wp_signon([
            'user_login'    => $user->user_login,
            'user_password' => $password
        ]);

        // What shutdown would do, without firing WordPress's own shutdown handlers.
        $this->handler->logDirectLogins();

        $this->assertInstanceOf('WP_User', $signedIn, 'precondition: the password was right');
        $this->assertSame(1, $this->countRowsFor($user->ID));
        $this->assertSame('web', $this->lastRowFor($user->ID)->media);
    }

    /**
     * `wp_login` is documented as passing the user, and core always does - but a plugin
     * firing it by hand may pass the login alone. MainWP does, on the branch that opens
     * wp-admin, and a required second argument made that a fatal error in its request.
     */
    public function test_a_wp_login_fired_with_only_a_username_is_survived()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        do_action('wp_login', $user->user_login);

        $this->assertSame(1, $this->countRowsFor($user->ID));
    }

    /**
     * A dashboard syncing every few minutes would otherwise bury everything else in the
     * log the owner actually reads. One row, carrying a count, says the same thing.
     */
    public function test_repeated_plugin_sign_ins_collapse_into_one_row()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        foreach (range(1, 3) as $ignored) {
            LoginSecurityHandler::resetRequestState();
            $this->handler->noteDirectLogin('cookie', 0, 0, $user->ID);
            $this->handler->logDirectLogins();
        }

        $this->assertSame(1, $this->countRowsFor($user->ID));
        $this->assertSame(3, (int)$this->lastRowFor($user->ID)->count);
    }

    /**
     * A cookie re-issued to whoever is already here - after a password change, or the
     * recovery sweep - is not a sign in and must not read as one.
     */
    public function test_a_cookie_reissued_to_the_person_already_here_is_not_a_sign_in()
    {
        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        // What core does on the way in when the request carries a valid cookie.
        do_action('auth_cookie_valid', [], $user);

        $this->handler->noteDirectLogin('cookie', 0, 0, $user->ID);
        $this->handler->logDirectLogins();

        $this->assertSame(0, $this->countRowsFor($user->ID));
    }

    /**
     * No mail, whatever the success-email setting says. These arrive on a timer, and a
     * notification per sync is the noise this whole change exists to remove.
     */
    public function test_a_plugin_sign_in_mails_nobody()
    {
        $settings = Helper::getAuthSettings();
        $settings['notification_user_roles'] = ['administrator'];
        $settings['notification_email'] = 'owner@example.org';
        update_option('__fls_auth_settings', $settings);
        Helper::resetStatics();

        $user = $this->factory->user->create_and_get(['role' => 'administrator']);

        $mails = [];
        $spy = function ($atts) use (&$mails) {
            $mails[] = $atts;
            return $atts;
        };
        add_filter('wp_mail', $spy);

        try {
            $this->handler->noteDirectLogin('cookie', 0, 0, $user->ID);
            $this->handler->logDirectLogins();

            $this->assertSame([], $mails, 'a sync every few minutes must not mail every few minutes');

            // The same settings, a person signing in: that one is still announced.
            $this->handler->logAuthSuccess($user->user_login, $user);
        } finally {
            remove_filter('wp_mail', $spy);
        }

        $this->assertCount(1, $mails, 'precondition: the success email is switched on');
    }

    public function test_success_notification_uses_readable_values_and_translatable_text()
    {
        $settings = Helper::getAuthSettings();
        $settings['notification_user_roles'] = ['administrator'];
        $settings['notification_email'] = 'owner@example.org';
        update_option('__fls_auth_settings', $settings);
        Helper::resetStatics();

        $user = $this->factory->user->create_and_get([
            'role'       => 'administrator',
            'user_login' => 'admin-alert',
            'first_name' => 'Admin',
            'last_name'  => 'Alert'
        ]);

        $mail = null;
        $spy = function ($atts) use (&$mail) {
            $mail = $atts;
            return $atts;
        };
        add_filter('wp_mail', $spy);

        try {
            $this->invokeNotification('maybeSendSuccessEmail', [$user, 'two_factor_email']);
        } finally {
            remove_filter('wp_mail', $spy);
        }

        $this->assertNotNull($mail);
        $this->assertStringContainsString('Email code', $mail['message']);
        $this->assertStringNotContainsString('two_factor_email', $mail['message']);
        $this->assertStringContainsString('Administrator', $mail['message']);
        $this->assertStringNotContainsString('>administrator<', $mail['message']);
        $this->assertStringContainsString('Here are the details:', $mail['message']);
        $this->assertStringContainsString('Login success at', $mail['message']);
        $this->assertStringContainsString('Login success for admin-alert', $mail['subject']);
    }

    public function test_blocked_notification_uses_correct_grammar_and_translatable_text()
    {
        $settings = Helper::getAuthSettings();
        $settings['notify_on_blocked'] = 'yes';
        $settings['notification_email'] = 'owner@example.org';
        update_option('__fls_auth_settings', $settings);
        Helper::resetStatics();

        self::factory()->user->create(['user_login' => 'blocked-user']);

        $mail = null;
        $spy = function ($atts) use (&$mail) {
            $mail = $atts;
            return $atts;
        };
        add_filter('wp_mail', $spy);

        try {
            $this->invokeNotification('maybeSendBlockedEmail', [new \WP_Error('blocked', 'Blocked'), 'blocked-user', 1]);
        } finally {
            remove_filter('wp_mail', $spy);
        }

        $this->assertNotNull($mail);
        $this->assertStringContainsString('was blocked from logging in to your site. Here are the details:', $mail['message']);
        $this->assertStringNotContainsString('has been blocked from logged in', $mail['message']);
        $this->assertStringContainsString('Blocked from login', $mail['message']);
        $this->assertStringContainsString('Blocked from login - blocked-user', $mail['subject']);
    }

    /**
     * The priority `noteChainAuthenticated` is actually hooked at by register(), or null.
     *
     * @return int|null
     */
    private function registeredChainPriority()
    {
        global $wp_filter;

        foreach ($wp_filter['authenticate']->callbacks as $priority => $callbacks) {
            foreach ($callbacks as $callback) {
                $fn = $callback['function'];

                if (is_array($fn) && $fn[0] instanceof LoginSecurityHandler && $fn[1] === 'noteChainAuthenticated') {
                    return $priority;
                }
            }
        }

        return null;
    }

    private function lastRowFor($userId)
    {
        return flsDb()->table('fls_auth_logs')
            ->where('user_id', $userId)
            ->orderBy('id', 'DESC')
            ->first();
    }

    private function countRowsFor($userId)
    {
        return (int)flsDb()->table('fls_auth_logs')
            ->where('user_id', $userId)
            ->count();
    }

    /**
     * Locks the address out, then tries each name in turn from it.
     *
     * @param callable|null $beforeAttempt gets the attempt's index; returns whether mail works
     * @return array the names the owner was emailed about
     */
    private function emailedAboutBlocked(array $usernames, $beforeAttempt = null)
    {
        $settings = Helper::getAuthSettings();
        $settings['notify_on_blocked'] = 'yes';
        $settings['notification_email'] = 'owner@example.test';
        update_option('__fls_auth_settings', $settings);
        Helper::resetStatics();

        $subjects = [];
        $mailWorks = true;
        $capture = function ($short, $atts) use (&$subjects, &$mailWorks) {
            if ($mailWorks) {
                $subjects[] = substr($atts['subject'], strrpos($atts['subject'], ' - ') + 3);
            }
            return $mailWorks;
        };
        add_filter('pre_wp_mail', $capture, 10, 2);

        $this->seedFailedAttempts(6, 'web');

        foreach ($usernames as $index => $username) {
            // Past the one-a-minute limit, so only the rule under test can stop an email.
            delete_option('fls_last_blocked_email_send_time');
            $mailWorks = $beforeAttempt ? $beforeAttempt($index) : true;
            $result = (new LoginSecurityHandler())->maybeCheckLoginAttempts(new \WP_Error('invalid_username', ''), $username, 'wrong');
            $this->assertWPError($result);
        }

        remove_filter('pre_wp_mail', $capture, 10);

        return $subjects;
    }

    public function testABlockedGuessAtANameThatDoesNotExistIsLoggedButNotEmailed()
    {
        $this->assertSame([], $this->emailedAboutBlocked(['no-such-user', 'nobody@example.test']));
        $this->assertSame(1, $this->countRows('blocked'));
    }

    public function testABlockedRealAccountIsEmailedByUsernameOrEmail()
    {
        self::factory()->user->create(['user_login' => 'realone', 'user_email' => 'realone@example.test']);

        $this->assertSame(['realone'], $this->emailedAboutBlocked(['realone']));

        global $wpdb;
        $wpdb->query("DELETE FROM {$wpdb->prefix}fls_auth_logs");

        $this->assertSame(['realone@example.test'], $this->emailedAboutBlocked(['realone@example.test']));
    }

    public function testOneLockoutSendsOneEmailForTheFirstRealAccount()
    {
        self::factory()->user->create(['user_login' => 'realone']);
        self::factory()->user->create(['user_login' => 'realtwo']);

        $this->assertSame(['realone'], $this->emailedAboutBlocked(['no-such-user', 'realone', 'realone', 'realtwo']));
        $this->assertSame(1, $this->countRows('blocked'));
    }

    public function testAnEmailHeldBackByTheMinuteLimitGoesOutOnALaterAttempt()
    {
        self::factory()->user->create(['user_login' => 'realone']);

        $names = $this->emailedAboutBlocked(['realone', 'realone', 'realone'], function ($index) {
            if ($index === 0) {
                // Another lockout was emailed about a moment ago.
                update_option('fls_last_blocked_email_send_time', time(), false);
            }
            return true;
        });

        $this->assertSame(['realone'], $names);
    }

    public function testAnEmailThatFailedToSendIsTriedAgain()
    {
        self::factory()->user->create(['user_login' => 'realone']);

        $this->assertSame(['realone'], $this->emailedAboutBlocked(['realone', 'realone', 'realone'], function ($index) {
            return $index > 0;
        }));
    }
}
