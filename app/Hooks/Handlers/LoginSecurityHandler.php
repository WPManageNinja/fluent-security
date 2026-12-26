<?php

namespace FluentAuth\App\Hooks\Handlers;

use FluentAuth\App\Helpers\Arr;
use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Services\IpRules;
use FluentAuth\App\Hooks\Handlers\TwoFaHandler;
use FluentAuth\App\Services\SystemEmailService;

class LoginSecurityHandler
{
    /**
     * `error_code` of a blocked row whose lockout the owner was emailed about. Kept on the row,
     * so it goes when the lockout or the log does.
     */
    const BLOCKED_EMAILED = 'blocked_emailed';

    /**
     * Which attempt paths already have a row for this request, keyed by attemptPath().
     * Per path, because one request can carry both: a Basic header checked at bootstrap
     * and an account password checked later. One shared flag let the first silence the
     * second.
     *
     * @var array
     */
    private $failedLogged = [];

    /**
     * Sign-ins this request can account for, by id: either the `authenticate` chain
     * approved them, or one of our own passwordless flows said so before minting the
     * cookie. A cookie minted for anybody else is somebody else's code - see
     * noteDirectLogin().
     */
    private static $accountedLogins = [];

    /**
     * Users handed an auth cookie in this request that nothing accounted for, by id.
     * Resolved at shutdown - see noteDirectLogin().
     */
    private static $directLogins = [];

    private $appPasswordBlocked = null;

    public function register()
    {
        add_filter('authenticate', [$this, 'maybeCheckLoginAttempts'], 999, 3);
        add_filter('lostpassword_errors', [$this, 'maybeBlockPasswordReset'], 10, 2);
        // After Turnstile at -1 and before Wordfence, which redirects unknown accounts at 1.
        add_action('lostpassword_post', [$this, 'limitLoginPageReset'], 0, 2);
        add_action('lost_password', [$this, 'explainLimitedReset'], 10, 1);
        add_action('wp_login_failed', [$this, 'logFailedAuth'], 10, 2);
        add_action('wp_login', [$this, 'logAuthSuccess'], 10, 2);

        /*
         * The last word on the `authenticate` chain, which is how a sign in says it came
         * through the front door. Last, so that what is recorded is the verdict rather
         * than some earlier callback's opinion of it.
         */
        add_filter('authenticate', [$this, 'noteChainAuthenticated'], PHP_INT_MAX, 1);

        /*
         * A sign in performed by code rather than by a form. Recorded, not refused -
         * see TwoFaHandler::raiseChallengeForDirectLogin().
         */
        add_action('set_auth_cookie', [$this, 'noteDirectLogin'], 10, 4);

        /*
         * Basic-auth application passwords are checked at bootstrap by
         * wp_validate_application_password(), outside the `authenticate` chain, so the
         * attempt limit above never sees them. These two hooks give them their own count.
         * Inside `authenticate` (XML-RPC, Basic-auth plugins) the account password is
         * tested too, and both hooks step aside there - see attemptPathSql().
         */
        add_filter('wp_is_application_passwords_available', [$this, 'maybeBlockAppPasswordAuth'], 999);
        add_action('application_password_failed_authentication', [$this, 'logFailedAppPasswordAuth'], 10, 1);

        add_filter('fluent_auth/2fa_challenge_required', [$this, 'maybeRequireLoginChallenge'], 10, 2);

        /*
         * A social login never reaches the `authenticate` chain either - AuthService sets
         * the cookie itself once the provider has vouched for the address. Google saying
         * who somebody is does not say where they are, so the address restriction has to
         * be applied here as well or it is one OAuth button away from being bypassed.
         */
        add_filter('fluent_auth/can_user_login', [$this, 'maybeDenyRestrictedLocation'], 999, 3);
    }

    /**
     * The half of an address refusal that says what to do about it.
     *
     * An address rule is the one security setting whose owner can aim it at themselves, and
     * a site nobody can log in to is a support ticket by definition. So the refusal names
     * the address, and tells an administrator about the wp-config.php way back in rather
     * than leaving them to find it in the documentation of a site they cannot open.
     *
     * Only reached once a password has checked out, so the hint goes to somebody who has
     * already proved they hold the account. It names a documented constant, not a secret,
     * and acting on it needs write access to wp-config.php - which is not something a
     * blocked address has.
     *
     * @param string $lead
     * @param \WP_User $user
     * @return string
     */
    private function lockedOutMessage($lead, $user)
    {
        if (!user_can($user, 'manage_options')) {
            return $lead . ' ' . __('Please contact an administrator of this site to have your address allowed.', 'fluent-security');
        }

        /* translators: %s: a line of PHP to add to wp-config.php */
        $hint = __('You administer this site, so if that address is your own you have locked yourself out. Add %s to wp-config.php to switch the IP rules off, sign in, and correct the list.', 'fluent-security');

        return $lead . ' ' . sprintf($hint, '<code>define( \'FLUENT_AUTH_DISABLE_IP_RESTRICTION\', true );</code>');
    }

    /**
     * @param $canLogin bool|\WP_Error
     * @param $user \WP_User
     * @param $provider string
     * @return bool|\WP_Error
     */
    public function maybeDenyRestrictedLocation($canLogin, $user, $provider = '')
    {
        if (is_wp_error($canLogin) || !$canLogin) {
            return $canLogin;
        }

        /*
         * The block list, checked here as well as in the authenticate chain, because social
         * login never enters that chain: AuthService sets the cookie itself, and this filter
         * is the only thing it asks. The role restriction beside it was carried across when
         * this filter was written and the block list was not, which left the stricter of the
         * two rules as the one an OAuth button walked past.
         */
        $blockRule = $user instanceof \WP_User ? IpRules::blockingRule(Helper::getIp()) : '';

        if ($blockRule) {
            $this->logBlockedAuth($user, $user->user_login, 'web', 'Blocked by IP rule ' . $blockRule);

            return $provider
                ? $this->blockedAddressError($user, $blockRule)
                : false;
        }

        if (!IpRules::deniesSignIn($user)) {
            return $canLogin;
        }

        $this->logBlockedAuth($user, $user->user_login, 'web', 'Blocked: role restricted to the allow list');

        /*
         * A plain false rather than a WP_Error when there is no provider: AuthService only
         * reads an error object on the provider path, and an error returned anywhere else
         * is truthy enough to be mistaken for permission.
         */
        if (!$provider) {
            return false;
        }

        return new \WP_Error('login_error', $this->restrictedLocationMessage($user));
    }

    /**
     * @param $user \WP_User
     * @return string
     */
    private function restrictedLocationMessage($user)
    {
        /* translators: %s: the IP address the visitor is connecting from */
        $lead = __('Your username and password are correct, but this account can only be used from certain places, and the address you are connecting from (%s) is not one of them.', 'fluent-security');

        return $this->lockedOutMessage(sprintf($lead, Helper::getIp()), $user);
    }

    /**
     * Decides whether a correct password alone should be enough for this login.
     *
     * The IP limit only ever sees one source at a time, so a spread out attack never
     * trips it. Counting per account catches that - but blocking an account outright
     * would let anyone who knows a username lock its owner out on demand. So instead of
     * denying, we ask for the emailed code: the owner still gets in, a guesser does not.
     *
     * @param $required bool
     * @param $user \WP_User
     * @return bool
     */
    public function maybeRequireLoginChallenge($required, $user)
    {
        if ($required || !$user instanceof \WP_User) {
            return $required;
        }

        if (!Helper::isLoginSecurityEnabled()) {
            return false;
        }

        $minutes = (int)Helper::getSetting('login_try_timing');
        $limit = (int)Helper::getSetting('login_try_limit');

        if (!$minutes || !$limit) {
            return false;
        }

        /*
         * Higher than the per IP limit because this aggregates every source. Anything
         * reaching it has already spread itself across addresses to dodge the IP block.
         */
        $threshold = (int)apply_filters('fluent_auth/account_attempt_limit', $limit * 3, $user);

        if ($threshold < 1) {
            return false;
        }

        // A place this user has already signed in from successfully is not challenged.
        if ($this->isTrustedIpForUser($user)) {
            return false;
        }

        global $wpdb;

        $dateTime = date('Y-m-d H:i:s', current_time('timestamp') - $minutes * 60);

        $count = (int)$wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->prefix}fls_auth_logs WHERE `user_id` = %d AND `created_at` > %s AND `status` IN ('failed','blocked')" . self::attemptPathSql('web'),
            $user->ID,
            $dateTime
        ));

        return $count >= $threshold;
    }

    /**
     * Whether this user has ever completed a login from the current IP.
     *
     * Matched on user_id rather than the submitted username so casing and
     * email-vs-login variants all resolve to the same account.
     *
     * @param $user \WP_User
     * @return bool
     */
    public function isTrustedIpForUser($user)
    {
        if (!$user instanceof \WP_User) {
            return false;
        }

        global $wpdb;

        $found = $wpdb->get_var($wpdb->prepare(
            "SELECT `id` FROM {$wpdb->prefix}fls_auth_logs WHERE `user_id` = %d AND `ip` = %s AND `status` = 'success' LIMIT 1",
            $user->ID,
            Helper::getIp()
        ));

        return (bool)$found;
    }

    /**
     * Applies the login attempt limit to Application Password authentication.
     *
     * Runs before any password hashing is done, so a blocked IP costs us nothing.
     *
     * @param $status bool
     * @return bool
     */
    public function maybeBlockAppPasswordAuth($status)
    {
        if (!$status) {
            return $status;
        }

        /*
         * Only interfere with actual API auth attempts. This filter also gates the
         * Application Passwords UI on the profile screen, and those requests carry no
         * Basic auth credentials - we must not hide the UI from a legitimate admin.
         * This mirrors the check core itself does in wp_validate_application_password().
         */
        if (!isset($_SERVER['PHP_AUTH_USER'], $_SERVER['PHP_AUTH_PW'])) {
            return $status;
        }

        // Inside wp_authenticate() (XML-RPC, Basic-auth plugins) the account password is
        // tested too, so the ordinary attempt limit rules there, not this one.
        if (doing_filter('authenticate')) {
            return $status;
        }

        /*
         * Core calls wp_is_application_passwords_available() more than once per request.
         * Resolve the block once, otherwise we would count the same attempt twice.
         */
        if ($this->appPasswordBlocked !== null) {
            return $this->appPasswordBlocked ? false : $status;
        }

        $username = sanitize_user(wp_unslash($_SERVER['PHP_AUTH_USER']));

        /*
         * The address restriction is about the account, so this path has to resolve one
         * before it can apply it - there is no $user here, only whatever was typed into the
         * Basic auth header. An unknown name is left alone: core will reject it anyway, and
         * refusing differently for names that exist is how a login form tells an attacker
         * which accounts are real.
         */
        $appUser = get_user_by('login', $username) ?: get_user_by('email', $username);

        if ($appUser && IpRules::deniesSignIn($appUser)) {
            $this->appPasswordBlocked = true;
            $this->logBlockedAuth($appUser, $username, 'app_password', 'Blocked: role restricted to the allow list');

            return false;
        }

        $isLimitExceeded = $this->checkLoginAttempt(null, $username, 'app_password');

        $this->appPasswordBlocked = is_wp_error($isLimitExceeded);

        if (!$this->appPasswordBlocked) {
            return $status;
        }

        $ruleReason = $this->blockReason($isLimitExceeded);

        if ($ruleReason) {
            $refusal = __('A sign-in with an application password was refused. This IP address is on the site\'s block list.', 'fluent-security');
        } else {
            $refusal = sprintf(
                /* translators: 1: the failed sign-in limit, 2: minutes */
                __('A sign-in with an application password was refused. This IP address had %1$d or more failed application password sign-ins in the last %2$d minutes.', 'fluent-security'),
                (int)Helper::getSetting('login_try_limit'),
                (int)Helper::getSetting('login_try_timing')
            );
        }

        $this->logBlockedAuth(new \WP_Error('blocked', $refusal), $username, 'app_password', $ruleReason);

        return false;
    }

    /**
     * Logs a failed Application Password attempt so it counts towards the attempt limit.
     *
     * @param $error \WP_Error
     * @return void
     */
    public function logFailedAppPasswordAuth($error)
    {
        /*
         * XML-RPC sends credentials in the request body rather than Basic auth headers,
         * and that path already fires `wp_login_failed`. Bailing here keeps us from
         * logging the same attempt twice.
         */
        if (!isset($_SERVER['PHP_AUTH_USER'])) {
            return;
        }

        // Inside wp_authenticate() the account password was tested as well; wp_login_failed
        // logs that attempt on the ordinary path. Counting it here would let account
        // password guesses escape the ordinary limit.
        if (doing_filter('authenticate')) {
            return;
        }

        $username = sanitize_user(wp_unslash($_SERVER['PHP_AUTH_USER']));

        $this->logFailedAuth($username, $error, 'app_password');
    }

    /**
     * @return string
     */
    private function getUserAgent()
    {
        if (empty($_SERVER['HTTP_USER_AGENT'])) {
            return '';
        }

        return sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT']));
    }

    /**
     * Writes a log row, cutting every value to what its column can hold.
     *
     * $wpdb refuses the whole row when one value does not fit, and the attempt limits count
     * these rows. The browser name comes from the visitor and the reason can come from
     * another plugin or a translation, so neither length is ours to assume.
     *
     * @param array $data
     * @return int the row's id, 0 when it could not be written
     */
    private function insertLog($data)
    {
        global $wpdb;

        $table = $wpdb->prefix . 'fls_auth_logs';

        foreach ($data as $column => $value) {
            $value = $wpdb->strip_invalid_text_for_column($table, $column, $value);
            $data[$column] = is_wp_error($value) ? '' : $value;
        }

        return $wpdb->insert($table, $data) ? (int)$wpdb->insert_id : 0;
    }

    /**
     * @param $user \WP_User | \WP_Error
     * @param $username
     * @param $password
     * @return bool|mixed|\WP_Error|\WP_User
     */
    public function maybeCheckLoginAttempts($user, $username, $password)
    {
        if (empty($_POST) && !$username) {
            return $user;
        }

        /*
         * Deliberately outside the emailed token exemption below.
         *
         * That exemption exists so a locked out administrator can get back in with a magic
         * link, which is right for a rate limit - the limit is about guessing, and somebody
         * reading their own inbox is not guessing. The address restriction is about *where*
         * they are, and a rule saying administrators may only sign in from the office is
         * worth nothing if asking the site to email you a link is a way around it.
         *
         * Both refusals below say "your password is correct" only once per block window.
         * Said every time, an address that is refused anyway could test passwords without
         * limit.
         */
        if (IpRules::deniesSignIn($user)) {
            if (Helper::isTokenVerifiedLogin() || !$this->recentBlockedRow()) {
                $this->logBlockedAuth($user, $username, 'web', 'Blocked: role restricted to the allow list');

                return new \WP_Error('login_error', $this->restrictedLocationMessage($user));
            }

            // Refused here before: answer exactly as a wrong password would.
            $user = new \WP_Error('incorrect_password', '');
        }

        /*
         * Also outside the exemption, and for the same reason as the rule above it.
         *
         * The block list lived inside checkLoginAttempt(), which the emailed-token path
         * skips wholesale - so an address the site's owner had explicitly blocked could
         * still sign in by asking for a magic link, as long as whoever held it could read
         * the mailbox. That is the one list in this plugin with no conditions attached to
         * it: allow-listing only relaxes the rate limit, but a block is meant to mean no.
         *
         * The rate limit is genuinely different, and stays exempt below. It exists to stop
         * guessing, and somebody reading their own inbox is not guessing.
         */
        $blockRule = IpRules::blockingRule(Helper::getIp());

        if ($blockRule) {
            $refusedBefore = (bool)$this->recentBlockedRow();
            $this->logBlockedAuth($user, $username, 'web', 'Blocked by IP rule ' . $blockRule);

            return $this->blockedAddressError($refusedBefore ? null : $user, $blockRule);
        }

        /*
         * Redeeming an emailed token is not a password guess, so the limit does not
         * apply - but everything below it still does, or a magic link would become a
         * way to skip two factor authentication.
         */
        if (!Helper::isTokenVerifiedLogin()) {
            $isLimitExceeded = $this->checkLoginAttempt($user, $username);

            if (is_wp_error($isLimitExceeded)) {
                $this->logBlockedAuth($user, $username, 'web', $this->blockReason($isLimitExceeded));
                return $isLimitExceeded;
            }
        }

        if (is_wp_error($user)) {
            $errorCode = $user->get_error_code();
            if (in_array($errorCode, ['invalid_username', 'invalid_email', 'incorrect_password'], true)) {
                return new \WP_Error(
                    $errorCode,
                    __('<strong>Error</strong>: That username and password do not match. Please try again.', 'fluent-security')
                );
            }
            return $user;
        }

        do_action('fluent_auth/login_attempts_checked', $user);

        return $user;
    }

    /**
     * @param $errors \WP_Error
     * @param $userData \WP_User || false
     * @return mixed|\WP_Error
     */
    public function maybeBlockPasswordReset($errors, $userData)
    {
        // Counted by limitLoginPageReset() already.
        if (Helper::isLoginPageReset()) {
            return $errors;
        }

        return $this->countPasswordReset($errors, $userData);
    }

    /**
     * The same limit for wp-login.php, applied before another plugin can answer for an unknown
     * account. Applied later, only real accounts were counted and only they saw the refusal.
     *
     * The user is optional: Tutor LMS, and WordPress before 5.4, fire the action without it.
     *
     * @param \WP_Error $errors
     * @param \WP_User|false $userData
     * @return void
     */
    public function limitLoginPageReset($errors, $userData = false)
    {
        if (Helper::isLoginPageReset() && $this->countPasswordReset(new \WP_Error(), $userData)->has_errors()) {
            Helper::refuseLoginPageReset('limited');
        }
    }

    /**
     * @param \WP_Error $errors
     * @return void
     */
    public function explainLimitedReset($errors)
    {
        if (Helper::wasLoginPageResetRefused('limited') && $errors instanceof \WP_Error) {
            $errors->add('blocked', $this->resetLimitMessage());
        }
    }

    private function resetLimitMessage()
    {
        /* translators: %d: minutes */
        return sprintf(__('Too many attempts from your network. Please wait %d minutes and try again.', 'fluent-security'), (int)Helper::getSetting('login_try_timing'));
    }

    /**
     * @param \WP_Error $errors
     * @param \WP_User|false $userData
     * @return \WP_Error
     */
    private function countPasswordReset($errors, $userData)
    {
        if (!Helper::isLoginSecurityEnabled()) {
            return $errors;
        }

        $minutes = Helper::getSetting('login_try_timing');
        $limit = Helper::getSetting('login_try_limit');

        if (!$minutes || !$limit) {
            return $errors;
        }

        global $wpdb;
        $ip = Helper::getIp();
        $dateTime = date('Y-m-d H:i:s', current_time('timestamp') - $minutes * 60);

        $count = $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->prefix}fls_auth_logs WHERE `ip` = %s AND `created_at` > %s AND `status` IN ('failed','blocked', 'password_reset')" . self::attemptPathSql('web'), $ip, $dateTime));

        // An office or venue sharing one allowed address. Still bounded: every request sends an email.
        if (IpRules::isAllowed($ip)) {
            $limit = max($limit, 50);
        }

        // An administrator sending links from the Users screen is not guessing.
        if (current_user_can('edit_users') || !$count || $count < $limit) {

            $browserDetection = new \FluentAuth\App\Helpers\BrowserDetection();

            $userAgent = $this->getUserAgent();

            $logData = [
                'username'   => ($userData) ? $userData->user_login : '',
                'agent'      => $userAgent,
                'ip'         => Helper::getIp(),
                'browser'    => $browserDetection->getBrowser($userAgent)['browser_name'],
                'device_os'  => $browserDetection->getOS($userAgent)['os_family'],
                'status'     => 'password_reset',
                /*
                 * What happened, not which form it came through. These rows read in the
                 * same Event column as plugin updates and file quarantines, where "Login
                 * form" described the door rather than the event and no reader could tell
                 * a reset request from a sign-in.
                 */
                'media'      => 'password_reset_request',
                'created_at' => current_time('mysql'),
                'updated_at' => current_time('mysql'),
            ];

            /*
             * Reset requests for an account that does not exist have no user_id. The
             * column has to be left out entirely rather than set to '' or null - the
             * query builder sends both as an empty string, which a BIGINT column
             * rejects outright under MySQL strict mode.
             */
            if ($userData) {
                $logData['user_id'] = $userData->ID;
            }

            // Just log here
            $this->insertLog($logData);

            return $errors;
        }

        return new \WP_Error('blocked', $this->resetLimitMessage());
    }

    /**
     * @param $username string
     * @param $error \WP_Error
     * @param $media string
     * @return void
     */
    public function logFailedAuth($username, $error, $media = '')
    {
        if (!$media) {
            // `wp_login_failed` passes no media, so honour whatever the flow set.
            $media = Helper::getLoginMedia();
        }

        if (!Helper::isLoginSecurityEnabled()) {
            return;
        }

        // A wrong login code always gets its row: another form's failure in the same request is not it.
        $isWrongCode = $error->get_error_code() === TwoFaHandler::WRONG_CODE_ERROR;

        if (!$isWrongCode && !empty($this->failedLogged[self::attemptPath($media)])) {
            return;
        }

        /*
         * The password was right; the request just had nowhere to show the second step
         * (see TwoFaHandler::maybeDenyHeadlessLogin). Counting that as a guess would let
         * an honest user lock their own address out by retrying a popup login form.
         *
         * Core still fires `wp_login_failed` for it - the ignore list there is not
         * filterable - so another plugin's attempt counter will see each retry. Nothing
         * to be done about that from here beyond handing the user the link to finish.
         */
        if ($error->get_error_code() === 'fls_2fa_required') {
            return;
        }

        /*
         * The password was never checked against a widget that could not run - a browser
         * blocking Cloudflare, or a submit before the token arrived. Counting it would let
         * the owner lock out their own address on top of the refusal. Bots are already
         * stopped by the refusal itself.
         */
        if ($error->get_error_code() === 'fls_turnstile_failed') {
            return;
        }

        $byField = 'login';
        if (is_email($username)) {
            $byField = 'email';
        }

        $browserDetection = new \FluentAuth\App\Helpers\BrowserDetection();

        $user = get_user_by($byField, $username);

        $userAgent = $this->getUserAgent();

        $data = [
            'username'    => $username,
            'created_at'  => current_time('mysql'),
            'updated_at'  => current_time('mysql'),
            'agent'       => $userAgent,
            'ip'          => Helper::getIp(),
            'error_code'  => $error->get_error_code(),
            'description' => $error->get_error_message(),
            'browser'     => $browserDetection->getBrowser($userAgent)['browser_name'],
            'device_os'   => $browserDetection->getOS($userAgent)['os_family'],
            'status'      => 'failed',
            'media'       => $media,
            'count'       => 1
        ];

        if ($user) {
            $data['user_id'] = $user->ID;
        }

        $this->insertLog($data);

        $this->failedLogged[self::attemptPath($media)] = true;
    }

    /**
     * @param $user \WP_User
     * @return void
     */
    public function logAuthSuccess($userName, $user = null)
    {
        if (!Helper::isLoginSecurityEnabled()) {
            return;
        }

        /*
         * `wp_login` is documented as passing the user, and core always does - but a
         * plugin firing it by hand may pass the login alone (MainWP does, on the branch
         * that opens wp-admin), and a required second argument made that a fatal error
         * in somebody else's request.
         */
        if (!$user instanceof \WP_User) {
            $user = get_user_by('login', $userName);
        }

        if (!$user) {
            return;
        }

        /*
         * A cookie minted by code that nothing accounted for, and `wp_login` fired by
         * hand afterwards. MainWP does exactly this, and taking the row here would
         * record it as a login form nobody filled in. Left to logDirectLogins(), which
         * names it for what it is, collapses the repeats and sends no mail - a dashboard
         * signing in on a timer is the noise that whole path exists to keep out of the
         * log.
         */
        if (isset(self::$directLogins[$user->ID]) && !isset(self::$accountedLogins[$user->ID])) {
            return;
        }

        /*
         * Writing the row is itself an account of the sign in. Said here as well as at
         * the chain and at our own flows, because `wp_login` and `set_auth_cookie` do not
         * arrive in a fixed order - a caller that announces the login before it mints the
         * cookie would otherwise be written down twice.
         */
        self::$accountedLogins[$user->ID] = true;

        $media = Helper::getLoginMedia();

        // Check if HTTP_USER_AGENT exists before accessing it
        $agent = !empty($_SERVER['HTTP_USER_AGENT']) ? sanitize_text_field($_SERVER['HTTP_USER_AGENT']) : 'Unknown User Agent';

        $browserDetection = new \FluentAuth\App\Helpers\BrowserDetection();

        $data = [
            'username'    => $user->user_login,
            'created_at'  => current_time('mysql'),
            'updated_at'  => current_time('mysql'),
            'agent'       => sanitize_text_field($agent),
            'ip'          => Helper::getIp(),
            'browser'     => $browserDetection->getBrowser($agent)['browser_name'],
            'device_os'   => $browserDetection->getOS($agent)['os_family'],
            'description' => '',
            'media'       => $media,
            'status'      => 'success',
            'user_id'     => $user->ID
        ];

        $this->insertLog($data);

        do_action('fluent_auth/user_login_success', $user);

        $this->maybeSendSuccessEmail($user, $media);
    }

    /**
     * Notes an auth cookie minted for somebody who never filled in a login form.
     *
     * A management dashboard, a community invitation, a checkout that signs the customer
     * in: all of them call wp_set_auth_cookie() directly and none of them reaches the
     * `authenticate` chain, so until now none of them appeared in the log at all. The
     * owner of the site could see the plugin updates a dashboard performed but not the
     * sign in that performed them, which is precisely the question asked when something
     * looks wrong.
     *
     * Whether it counts as somebody else's is settled here, where the two things that
     * would account for it have both already happened: the `authenticate` chain runs
     * before core mints a cookie, and our own passwordless flows call noteOwnLogin()
     * before they mint theirs. The writing is deferred to shutdown so that a request
     * minting the cookie more than once - which callers routinely do - still leaves one
     * row, and so the log write stays off the path of the sign in itself.
     *
     * @param $cookie string
     * @param $expire int
     * @param $expiration int
     * @param $userId int
     * @return void
     */
    public function noteDirectLogin($cookie, $expire = 0, $expiration = 0, $userId = 0)
    {
        $userId = (int)$userId;

        if (!$userId || !Helper::isLoginSecurityEnabled()) {
            return;
        }

        /*
         * A cookie re-issued to whoever is already here - after a password change, or
         * the recovery sweep - is not a sign in and must not read as one.
         */
        if (TwoFaHandler::arrivedSignedInAs($userId)) {
            return;
        }

        /*
         * A sign in with an account of itself: the `authenticate` chain passed it, or one
         * of our own passwordless flows owned up to it. Either way it is not somebody
         * else's code, and logAuthSuccess() records it under the route it came in by.
         */
        if (isset(self::$accountedLogins[$userId])) {
            return;
        }

        if (empty(self::$directLogins)) {
            add_action('shutdown', [$this, 'logDirectLogins'], 1);
        }

        self::$directLogins[$userId] = true;
    }

    /**
     * Records the verdict of the `authenticate` chain.
     *
     * Every login that comes through the front door - the form, the shortcode, a magic
     * link, an answered second factor - ends here holding a WP_User. A login that does
     * not is one that minted its own cookie, which is the whole distinction
     * noteDirectLogin() is drawing.
     *
     * @param $user \WP_User|\WP_Error|null
     * @return \WP_User|\WP_Error|null the same thing, unchanged
     */
    public function noteChainAuthenticated($user)
    {
        if ($user instanceof \WP_User) {
            self::$accountedLogins[$user->ID] = true;
        }

        return $user;
    }

    /**
     * Declares a sign in this plugin is performing itself.
     *
     * Our own passwordless flows - social, passkey, the auto login after signup - mint
     * the cookie directly and so look exactly like somebody else's plugin doing it.
     * They say so here, before the cookie exists, and are then logged under the route
     * they actually came in by rather than as an anonymous "programmatic login".
     *
     * @param $userId int
     * @return void
     */
    public static function noteOwnLogin($userId)
    {
        self::$accountedLogins[(int)$userId] = true;
    }

    /**
     * Forgets what this request has already recorded. For tests.
     *
     * @return void
     */
    public static function resetRequestState()
    {
        self::$accountedLogins = [];
        self::$directLogins = [];
    }

    /**
     * Writes the sign ins from noteDirectLogin() that nothing else accounted for.
     *
     * Repeats collapse into one row. A dashboard that syncs every few minutes would
     * otherwise bury everything else in the log the owner actually reads, and one row
     * carrying a count says the same thing.
     *
     * No mail, whatever the success-email setting says: these arrive on a timer, and a
     * notification per sync is the noise this whole change exists to remove.
     *
     * @return void
     */
    public function logDirectLogins()
    {
        /*
         * Asked again at the end rather than trusted from noteDirectLogin(), because what
         * accounts for a sign in can arrive after its cookie: a plugin that mints one and
         * only then runs the login through wp_signon(), say. Settling it here is what
         * makes the answer the same whichever order the two hooks fired in.
         */
        $userIds = array_diff_key(self::$directLogins, self::$accountedLogins);

        self::$directLogins = [];

        if (!$userIds) {
            return;
        }

        global $wpdb;

        $ip = Helper::getIp();
        $agent = $this->getUserAgent();
        $browserDetection = new \FluentAuth\App\Helpers\BrowserDetection();

        foreach (array_keys($userIds) as $userId) {
            $user = get_user_by('ID', $userId);

            if (!$user) {
                continue;
            }

            $recent = flsDb()->table('fls_auth_logs')
                ->where('user_id', $userId)
                ->where('media', 'direct_login')
                ->where('ip', $ip)
                ->where('created_at', '>', date('Y-m-d H:i:s', current_time('timestamp') - HOUR_IN_SECONDS))
                ->orderBy('id', 'DESC')
                ->first();

            if ($recent) {
                $wpdb->update(
                    "{$wpdb->prefix}fls_auth_logs",
                    [
                        'count'      => (int)$recent->count + 1,
                        'updated_at' => current_time('mysql')
                    ],
                    ['id' => $recent->id]
                );

                continue;
            }

            $this->insertLog([
                'username'    => $user->user_login,
                'created_at'  => current_time('mysql'),
                'updated_at'  => current_time('mysql'),
                'agent'       => $agent,
                'ip'          => $ip,
                'browser'     => $browserDetection->getBrowser($agent)['browser_name'],
                'device_os'   => $browserDetection->getOS($agent)['os_family'],
                'description' => __('Signed in by another plugin or script, without a password or a login form.', 'fluent-security'),
                'media'       => 'direct_login',
                'status'      => 'success',
                'user_id'     => $user->ID,
                'count'       => 1
            ]);
        }
    }

    /**
     * The log line a refusal carried with it, if it carried one.
     *
     * checkLoginAttempt() knows which rule refused the login; the caller is the one that
     * writes the log row. Rather than have the two agree out of band, the error carries the
     * sentence and the caller hands it on.
     *
     * @param $error \WP_Error|mixed
     * @return string
     */
    private function blockReason($error)
    {
        if (!is_wp_error($error)) {
            return '';
        }

        $data = $error->get_error_data();

        return is_array($data) ? (string)Arr::get($data, 'reason', '') : '';
    }

    /**
     * @param $media string
     * @return object|null this IP's blocked row within the block window
     */
    private function recentBlockedRow($media = 'web')
    {
        global $wpdb;

        /*
         * Look back over the same window checkLoginAttempt() uses. With a fixed window
         * the two lookups can disagree when login_try_timing is longer than it, and we
         * would insert a second blocked row for an IP that is already blocked.
         */
        $minutes = (int)Helper::getSetting('login_try_timing');
        if (!$minutes) {
            $minutes = 60;
        }

        $dateTime = date('Y-m-d H:i:s', current_time('timestamp') - $minutes * 60);

        return $wpdb->get_row($wpdb->prepare("SELECT * FROM {$wpdb->prefix}fls_auth_logs WHERE `ip` = %s AND `created_at` > %s AND `status` = 'blocked'" . self::attemptPathSql($media) . " LIMIT 1", Helper::getIp(), $dateTime));
    }

    /**
     * @param $user \WP_User | \WP_Error
     * @param $username string
     * @param $media string
     * @param $reason string What the log row should say, when the refusal knows something
     *                       more useful than "blocked" - which rule matched, above all.
     * @return void
     */
    private function logBlockedAuth($user, $username, $media = 'web', $reason = '')
    {
        global $wpdb;

        $ipAddress = Helper::getIp();

        $prev = $this->recentBlockedRow($media);

        if ($prev) {
            $wpdb->update($wpdb->prefix . 'fls_auth_logs', [
                'updated_at' => current_time('mysql'),
                'count'      => $prev->count + 1
            ], [
                'id' => $prev->id
            ]);
            $this->failedLogged[self::attemptPath($media)] = true;

            // The attempt that started the lockout may have been a made-up name, with no email sent.
            if ($prev->error_code !== self::BLOCKED_EMAILED) {
                $this->maybeSendBlockedEmail($user, $username, $prev->id);
            }

            return;
        }

        $agent = $this->getUserAgent();
        $browserDetection = new \FluentAuth\App\Helpers\BrowserDetection();
        $browserData = $browserDetection->getBrowser($agent);

        $data = [
            'username'    => $username,
            'created_at'  => current_time('mysql'),
            'updated_at'  => current_time('mysql'),
            'agent'       => $agent,
            'ip'          => $ipAddress,
            'error_code'  => 'blocked',
            'browser'     => Arr::get($browserData, 'browser_name'),
            'device_os'   => $browserDetection->getOS($agent)['os_family'],
            'description' => $reason ?: 'Blocked by Fluent Auth',
            'status'      => 'blocked',
            'media'       => $media,
            'count'       => 1
        ];

        if (!is_wp_error($user)) {
            $data['user_id'] = $user->ID;
        }

        $rowId = $this->insertLog($data);

        $this->failedLogged[self::attemptPath($media)] = true;

        /**
         * Fires when a blocked login gets a new log row: once per lockout, and at most once per
         * login window for an address on the block list.
         *
         * @param array $data The log row: ip, username, media, description (the reason), agent.
         */
        do_action('fluent_auth/login_blocked', $data);

        $this->maybeSendBlockedEmail($user, $username, $rowId);
    }

    /**
     * Why a login was refused by the block list, in as much detail as the visitor has
     * earned by getting this far.
     *
     * A wrong password is told nothing it could not have learned by trying from another
     * address - naming the rule to somebody guessing usernames only tells them which
     * network to move to. A *right* password is a different visitor: at that point the
     * likeliest person reading this is the site's own owner, who has blocked a range their
     * home address turned out to be in and has no idea why the password they know is
     * correct is being refused.
     *
     * @param $user \WP_User|\WP_Error|null
     * @param $rule string The list entry that matched - an address or a CIDR range.
     * @return \WP_Error
     */
    private function blockedAddressError($user, $rule)
    {
        // Not shown to the visitor; it is what the site's own log records about the refusal.
        $data = ['reason' => 'Blocked by IP rule ' . $rule];

        if (!$user instanceof \WP_User) {
            return new \WP_Error(
                'login_error',
                __('Logins from your network are not permitted on this site.', 'fluent-security'),
                $data
            );
        }

        /* translators: %s: the IP address the visitor is connecting from */
        $lead = __('Your username and password are correct, but this site does not allow sign-ins from the IP address you are connecting from (%s).', 'fluent-security');

        return new \WP_Error(
            'login_error',
            $this->lockedOutMessage(sprintf($lead, Helper::getIp()), $user),
            $data
        );
    }

    /**
     * Application passwords sent over REST Basic auth are counted apart from every other
     * sign-in. That path accepts only application passwords (24 random characters), so they
     * cannot be guessed, and one shared counter let an app retrying an old password lock its
     * owner out of wp-admin. Anything inside wp_authenticate() also tests the account
     * password and stays on the ordinary count - see logFailedAppPasswordAuth().
     *
     * @param string $media
     * @return string a fixed SQL condition, no user input
     */
    private static function attemptPathSql($media)
    {
        return self::attemptPath($media) === 'app_password'
            ? " AND `media` = 'app_password'"
            : " AND (`media` IS NULL OR `media` != 'app_password')";
    }

    /**
     * @param string $media
     * @return string 'app_password' or 'web'
     */
    private static function attemptPath($media)
    {
        return $media === 'app_password' ? 'app_password' : 'web';
    }

    private function checkLoginAttempt($user, $userName, $media = 'web')
    {
        if (!Helper::isLoginSecurityEnabled()) {
            return true;
        }

        $ip = Helper::getIp();

        /*
         * The lists are consulted before the attempt limit, and before the limit's own
         * settings are read, because neither list is part of it: a blocked address stays
         * blocked on a site that has turned the limit off, and an allowed one is exempt
         * from counting however the limit is configured.
         *
         * Both callers log the outcome after this returns, so a refusal here is still
         * recorded - see IpRules, which is deliberate about not suppressing that.
         */
        $blockRule = IpRules::blockingRule($ip);

        if ($blockRule) {
            return $this->blockedAddressError($user, $blockRule);
        }

        if (IpRules::isAllowed($ip)) {
            return true;
        }

        $minutes = Helper::getSetting('login_try_timing');
        $limit = Helper::getSetting('login_try_limit');

        if (!$minutes || !$limit) {
            return true;
        }

        global $wpdb;
        $dateTime = date('Y-m-d H:i:s', current_time('timestamp') - $minutes * 60);

        // check if already blocked then no need to create a new row
        $blocked = $wpdb->get_row($wpdb->prepare("SELECT * FROM {$wpdb->prefix}fls_auth_logs WHERE `ip` = %s AND `created_at` > %s AND `status` = 'blocked'" . self::attemptPathSql($media) . " LIMIT 1", $ip, $dateTime));

        if ($blocked) {
            /*
             * Refresh `created_at` so the lockout keeps sliding for as long as the
             * attempts keep coming. The attempt itself is counted by logBlockedAuth(),
             * which every caller runs right after we return the error - counting it
             * here as well would record each blocked attempt twice.
             */
            $wpdb->update($wpdb->prefix . 'fls_auth_logs', [
                'created_at' => current_time('mysql')
            ], [
                'id' => $blocked->id
            ]);
        } else {
            $count = $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->prefix}fls_auth_logs WHERE `ip` = %s AND `created_at` > %s AND `status` IN ('failed','blocked')" . self::attemptPathSql($media), $ip, $dateTime));

            if (!$count || $count < $limit) {
                return true;
            }
        }

        /* translators: %d: munites */
        return new \WP_Error('login_error', sprintf(__('Too many tries. Please wait %d minutes and try again.', 'fluent-security'), $minutes));
    }

    /**
     * The Browser line for the alert emails, plus the raw client name when the detector
     * does not know it - an API client says what it is in its own user agent.
     *
     * @param string $agent
     * @return string
     */
    private function browserLinesHtml($agent)
    {
        $detection = new \FluentAuth\App\Helpers\BrowserDetection();
        $browser = $detection->getBrowser($agent)['browser_name'];

        $html = '<li><b>' . esc_html__('Browser', 'fluent-security') . ':</b> ' . esc_html($detection->getOS($agent)['os_family'] . ' / ' . $browser) . '</li>';

        if ($agent && strtolower($browser) === 'unknown') {
            $html .= '<li><b>' . esc_html__('Client', 'fluent-security') . ':</b> ' . esc_html($agent) . '</li>';
        }

        return $html;
    }

    /**
     * @param $user \WP_User
     * @return bool
     */
    private function maybeSendSuccessEmail($user, $media = '')
    {
        $notificationUserRoles = Helper::getSetting('notification_user_roles');
        if (!$notificationUserRoles || !array_intersect($notificationUserRoles, (array)$user->roles)) {
            return false;
        }

        $adminEmail = Helper::getSetting('notification_email');
        if (!$adminEmail) {
            return false;
        }

        $adminEmail = str_replace('{admin_email}', get_bloginfo('admin_email'), $adminEmail);
        if (!$adminEmail) {
            return false;
        }

        $userEditLInk = add_query_arg('user_id', $user->ID, self_admin_url('user-edit.php'));

        $agent = $this->getUserAgent();

        $roleNames = [];
        $wpRoles = wp_roles();

        foreach ((array)$user->roles as $userRole) {
            if (isset($wpRoles->role_names[$userRole])) {
                $roleNames[] = translate_user_role($wpRoles->role_names[$userRole]);
            } else {
                $roleNames[] = ucwords(str_replace('_', ' ', $userRole));
            }
        }

        $roleNames = implode(', ', $roleNames);

        $ip = Helper::getIp();
        $infoHtml = '<ul style="padding-left:20px;line-height:25px;font-size: 14px;background: #f9f9f9;padding-top: 20px;padding-bottom: 20px;font-family: monospace;">';
        $infoHtml .= '<li><b>' . esc_html__('Site URL', 'fluent-security') . ':</b> <a href="' . esc_url(site_url()) . '">' . esc_html(site_url()) . '</a></li>';
        $infoHtml .= '<li><b>' . esc_html__('Username', 'fluent-security') . ':</b> <a href="' . esc_url($userEditLInk) . '">' . esc_html($user->user_login) . '</a></li>';
        $infoHtml .= '<li><b>' . esc_html__('User Role', 'fluent-security') . ':</b> ' . esc_html($roleNames) . '</li>';
        if ($media && $media != 'web') {
            $infoHtml .= '<li><b>' . esc_html__('Login method', 'fluent-security') . ':</b> ' . esc_html(Helper::getLoginMediaLabel($media)) . '</li>';
        }
        $infoHtml .= '<li><b>' . esc_html__('Email', 'fluent-security') . ':</b> ' . esc_html($user->user_email) . '</li>';
        $infoHtml .= '<li><b>' . esc_html__('Name', 'fluent-security') . ':</b> ' . esc_html(trim($user->first_name . ' ' . $user->last_name)) . '</li>';
        $infoHtml .= '<li><b>' . esc_html__('Login IP Address', 'fluent-security') . ':</b> <a href="' . esc_url('https://ipinfo.io/' . $ip) . '">' . esc_html($ip) . '</a></li>';
        $infoHtml .= $this->browserLinesHtml($agent);
        $infoHtml .= '</ul>';

        $lines = [
            '<p style="font-size: 16px; line-height: 25px;">' . esc_html__('Hello there,', 'fluent-security') . '<br />' . esc_html__('The following user has logged in to your site. Here are the details:', 'fluent-security') . '</p>',
            $infoHtml
        ];

        // Stored with & already encoded; a mail subject is plain text.
        $siteName = wp_specialchars_decode(get_bloginfo('name'), ENT_QUOTES);
        $data = [
            'body'        => implode('', $lines),
            /* translators: %s: site name */
            'pre_header'  => sprintf(__('Login success at %s', 'fluent-security'), $siteName),
            'show_footer' => true
        ];

        $body = Helper::loadView('notification', $data);
        /* translators: %1$s: site name, %2$s: username */
        $subject = sprintf(__('[%1$s] Login success for %2$s', 'fluent-security'), $siteName, $user->user_login);

        $headers = SystemEmailService::getEmailHeaders();

        return \wp_mail($adminEmail, $subject, $body, $headers);
    }

    /**
     * @param $user \WP_User | \WP_Error
     * @param $userName string
     * @param $rowId int The log row of this lockout.
     * @return bool
     */
    private function maybeSendBlockedEmail($user, $userName, $rowId)
    {
        if (Helper::getSetting('notify_on_blocked') !== 'yes') {
            return false;
        }

        // Bots mostly guess names that do not exist here.
        if (!get_user_by('login', $userName) && !get_user_by('email', $userName)) {
            return false;
        }

        $adminEmail = Helper::getSetting('notification_email');
        if (!$adminEmail) {
            return false;
        }

        $adminEmail = str_replace('{admin_email}', get_bloginfo('admin_email'), $adminEmail);
        if (!$adminEmail) {
            return false;
        }

        // get last send email time
        $lastSendTime = get_option('fls_last_blocked_email_send_time', 0);
        if ($lastSendTime && (time() - $lastSendTime) < 60) {
            return false;
        }

        update_option('fls_last_blocked_email_send_time', time(), false);

        $agent = $this->getUserAgent();

        $ip = Helper::getIp();
        $infoHtml = '<ul style="padding-left:20px;line-height:25px;font-size: 14px;background: #f9f9f9;padding-top: 20px;padding-bottom: 20px;font-family: monospace;">';
        $infoHtml .= '<li><b>' . esc_html__('Site URL', 'fluent-security') . ':</b> <a href="' . esc_url(site_url()) . '">' . esc_html(site_url()) . '</a></li>';
        /* Typed by whoever was refused, and printed into an email to the site's owner. */
        $infoHtml .= '<li><b>' . esc_html__('Username', 'fluent-security') . ':</b> ' . esc_html($userName) . '</li>';
        $infoHtml .= '<li><b>' . esc_html__('Login IP Address', 'fluent-security') . ':</b> <a href="' . esc_url('https://ipinfo.io/' . $ip) . '">' . esc_html($ip) . '</a></li>';
        $infoHtml .= $this->browserLinesHtml($agent);

        // The path only: a query string can carry tokens.
        $requestPath = wp_parse_url((string)Arr::get($_SERVER, 'REQUEST_URI'), PHP_URL_PATH);
        if ($requestPath) {
            $infoHtml .= '<li><b>' . esc_html__('Requested URL', 'fluent-security') . ':</b> ' . esc_html($requestPath) . '</li>';
        }

        if (is_wp_error($user)) {
            $infoHtml .= '<li>' . wp_kses_post($user->get_error_message()) . '</li>';
        } else if ($user instanceof \WP_User) {
            $userEditLInk = add_query_arg('user_id', $user->ID, self_admin_url('user-edit.php'));
            $infoHtml .= '<li><b>' . esc_html__('Username', 'fluent-security') . ':</b> <a href="' . esc_url($userEditLInk) . '">' . esc_html($user->user_login) . '</a></li>';
            $infoHtml .= '<li><b>' . esc_html__('Email', 'fluent-security') . ':</b> ' . esc_html($user->user_email) . '</li>';
            $infoHtml .= '<li><b>' . esc_html__('Name', 'fluent-security') . ':</b> ' . esc_html(trim($user->first_name . ' ' . $user->last_name)) . '</li>';
        }
        $infoHtml .= '</ul>';

        $lines = [
            '<p style="font-size: 16px; line-height: 25px;">' . esc_html__('Hello there,', 'fluent-security') . '<br />' . esc_html__('The following user was blocked from logging in to your site. Here are the details:', 'fluent-security') . '</p>',
            $infoHtml
        ];

        // Stored with & already encoded; a mail subject is plain text.
        $siteName = wp_specialchars_decode(get_bloginfo('name'), ENT_QUOTES);
        $data = [
            'body'        => implode('', $lines),
            /* translators: %s: site name */
            'pre_header'  => sprintf(__('Blocked from login at %s', 'fluent-security'), $siteName),
            'show_footer' => true
        ];

        $body = Helper::loadView('notification', $data);
        /* translators: %1$s: site name, %2$s: username */
        $subject = sprintf(__('[%1$s] Blocked from login - %2$s', 'fluent-security'), $siteName, $userName);

        $headers = SystemEmailService::getEmailHeaders();

        $sent = \wp_mail($adminEmail, $subject, $body, $headers);

        if ($sent) {
            global $wpdb;
            $wpdb->update($wpdb->prefix . 'fls_auth_logs', ['error_code' => self::BLOCKED_EMAILED], ['id' => $rowId]);
        }

        return $sent;
    }
}
