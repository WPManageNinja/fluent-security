<?php

namespace FluentAuth\App\Hooks\Handlers;

use FluentAuth\App\Helpers\Arr;
use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Services\IpRules;
use FluentAuth\App\Services\LoginAssets;
use FluentAuth\App\Services\SmartCodeParser;
use FluentAuth\App\Services\BuiltInEmails;
use FluentAuth\App\Services\SystemEmailService;
use FluentAuth\App\Services\TwoFa\AuthFactor;

class MagicLoginHandler
{
    /** End of a stored link's hash: what the person chose. No hash format uses a hyphen followed by these. */
    const REMEMBER = '-auth';
    const DO_NOT_REMEMBER = '-session';

    private $assetLoaded = false;

    public function register()
    {
        add_action('login_form', array($this, 'maybePushMagicForm'));
        add_action('login_enqueue_scripts', array($this, 'pushAssets'));
        add_action('wp_ajax_nopriv_fls_magic_send_magic_email', array($this, 'handleMagicLoginAjax'));

        add_action('init', function () {
            $this->handleLinkRequest();
            $this->rememberRedirect();
        }, 1);

        add_filter('login_form_bottom', [$this, 'maybeMagicFormOnLoginFunc']);

        /*
         * Programmatic Generation of the login token
         */
        add_filter('fluent_auth/login_token_by_user_id', function ($hash, $userId, $minutes) {

            if (!$this->isEnabled()) {
                return '';
            }

            $user = get_user_by('ID', $userId);
            if (!$user) {
                return '';
            }

            return $this->generateHash($user, $minutes);

        }, 10, 3);
        add_filter('fluent_auth/login_token_by_user_email', function ($hash, $emailId, $minutes) {
            if (!$this->isEnabled()) {
                return '';
            }

            $user = get_user_by('email', $emailId);
            if (!$user) {
                return '';
            }

            return $this->generateHash($user, $minutes);
        }, 10, 3);
    }

    public function maybePushMagicForm()
    {
        if (!$this->isEnabled()) {
            return '';
        }

        if (apply_filters('fluent_auth/will_disable_magic_form', false)) {
            return '';
        }

        $this->pushAssets();
        ?>
        <div style="display: none;" id="fls_magic_login">
            <div class="fls_magic_initial">
                <div class="fls_or_wrap">
                    <div class="fls_magic-or">
                        <span><?php esc_html_e('Or', 'fluent-security') ?></span>
                    </div>
                </div>

                <div class="fls_magic_login_btn">
                    <button class="fls_magic_show_btn magic_btn_secondary button button-primary button-large">
                        <?php esc_html_e('Email me a login link', 'fluent-security'); ?>
                    </button>
                </div>
            </div>
            <div style="display: none" class="fls_magic_login_form">
                <p class="fls_magic_text">
                    <?php esc_html_e('Enter the email address or username associated with your account, and we\'ll send a magic link to your inbox.', 'fluent-security'); ?>
                </p>
                <label for="fls_magic_logon">
                    <?php esc_html_e('Your Email/Username', 'fluent-security'); ?>
                </label>
                <input placeholder="<?php esc_html_e('Your Email/Username', 'fluent-security'); ?>" id="fls_magic_logon"
                       class="fls_magic_input" type="text" name="fls_magic_logon_email"/>
                <input id="fls_magic_logon_nonce" type="hidden" name="fls_magic_logon_nonce"
                       value="<?php echo esc_attr(wp_create_nonce('fls_magic_logon_nonce')); ?>"/>
                <div class="fls_magic_submit_wrapper">
                    <button class="button button-primary button-large" id="fls_magic_submit">
                        <?php esc_html_e('Continue', 'fluent-security'); ?>
                    </button>
                </div>

                <div class="magic_back_regular">
                    <div class="fls_or_wrap">
                        <div class="fls_magic-or">
                            <span><?php esc_html_e('Or', 'fluent-security') ?></span>
                        </div>
                    </div>
                    <div class="fls_magic_login_back">
                        <button class="fls_magic_show_regular magic_btn_secondary">
                            <?php esc_html_e('Use Regular Login form', 'fluent-security'); ?>
                        </button>
                    </div>
                </div>
            </div>
        </div>
        <?php
    }

    public function maybeMagicFormOnLoginFunc($html)
    {
        if (!$this->isEnabled()) {
            return $html;
        }

        ob_start();
        $this->maybePushMagicForm();
        $newHtml = ob_get_clean();

        return $html . $newHtml;
    }

    public function pushAssets()
    {
        if ($this->assetLoaded || !$this->isEnabled()) {
            return;
        }

        /*
         * The magic form's behaviour moved into login_helper.js, so that it and the
         * passkey button - which both move themselves into the login form - run in a
         * known order rather than in whichever order the browser parsed two files.
         * LoginAssets carries the settings this used to localise of its own.
         */
        LoginAssets::enqueue();

        $this->assetLoaded = true;
    }

    public function isEnabled()
    {
        return Helper::getSetting('magic_login') === 'yes';
    }

    public function handleMagicLoginAjax()
    {
        if (!$this->isEnabled()) {
            wp_send_json([
                'message' => __('Sign-in links are switched off on this site.', 'fluent-security')
            ], 422);
        }

        /*
         * Zero means the site turned the login attempt limit off, not that no link may ever
         * be sent. Read literally - which is what `>= $loginLimit` did with a zero - it
         * refused every request on such a site, so magic login simply stopped working the
         * moment somebody relaxed an unrelated setting.
         *
         * A bound of this endpoint's own stands in, because the thing being limited here is
         * not guessing: every request that gets through sends an email to somebody else's
         * address, and that has to have a ceiling whatever the attempt limit says.
         */
        $loginLimit = (int)Helper::getSetting('login_try_limit', 5);
        $timingMinutes = (int)Helper::getSetting('login_try_timing', 30);

        if ($loginLimit < 1 || $timingMinutes < 1) {
            $loginLimit = (int)apply_filters('fluent_auth/magic_login_floor_limit', 10);
            $timingMinutes = (int)apply_filters('fluent_auth/magic_login_floor_timing', 30);
        }

        // An office or venue sharing one allowed address. Still bounded: every request sends an email.
        if (IpRules::isAllowed(Helper::getIp())) {
            $loginLimit = max($loginLimit, 50);
        }

        $dateTime = date('Y-m-d H:i:s', Helper::currentTime('timestamp') - $timingMinutes * 60);

        $existingCount = flsDb()->table('fls_login_hashes')
            ->where('ip_address', Helper::getIp())
            // Scoped to magic links: 2FA and signup codes live in this table too, and
            // counting those meant an ordinary 2FA login ate into this allowance.
            ->where('use_type', 'magic_login')
            ->where('created_at', '>', $dateTime)
            ->count();

        if ($existingCount >= $loginLimit) {
            wp_send_json([
                /* translators: %d: Minite  */
                'message' => sprintf(__('Too many tries. Please wait %d minutes and try again.', 'fluent-security'), $timingMinutes)
            ], 422);
        }

        $username = sanitize_text_field($_REQUEST['email']);
        $nonce = sanitize_text_field($_REQUEST['_nonce']);

        // Verify the nonce now
        if (!wp_verify_nonce($nonce, 'fls_magic_logon_nonce')) {
            wp_send_json(array(
                'message' => __('That form had been open too long. Please reload the page and try again.', 'fluent-security')
            ), 422);
        }

        // Let's prepare
        if (strpos($username, '@')) {
            $user = get_user_by('email', $username);
            if (!$user) {
                $user = get_user_by('login', $username);
            }
        } else {
            $user = get_user_by('login', $username);
        }

        $canUseMagicLogin = apply_filters('fluent_auth/magic_login_can_use', $this->canUseMagic($user) && Helper::mayEmailSignInLink($user), $user);

        if (!$canUseMagicLogin) {
            /*
             * An account that exists and an account that does not have to answer the same,
             * or this form is a way to ask the site whether a given address has an account -
             * which is the question the login form was hardened against answering, a few
             * files away, by replacing core's "invalid username" with a message that does
             * not say which half was wrong.
             *
             * It was also the cheaper question to ask. The allowance counted above is
             * measured in rows, and a row is only written once a user has been found, so
             * probing for addresses that do not exist cost nothing and was unlimited. The
             * attempt is recorded first, so a probe is spent from the same budget as a real
             * request.
             *
             * A site that would rather say no out loud can still do it through the filter;
             * what changed is the default, and that it no longer says no by accident.
             */
            $this->recordMagicProbe();

            // Silent by default for a restricted account too: saying no names it, and names its role.
            $error_message = $user ? (string)apply_filters('fluent_auth/magic_login_error_message', '', $user) : '';

            if ($error_message) {
                wp_send_json(array(
                    'message' => $error_message
                ), 422);
            }

            wp_send_json($this->sentConfirmation($username), 200);
        }

        // Now we have a valid user and let's send the email
        $validity = apply_filters('fluent_auth/default_token_validity', 10, $user);

        if ($this->hasEnoughOpenLinks($user, $validity)) {
            $this->recordMagicProbe();

            wp_send_json($this->sentConfirmation($username), 200);
        }

        if (!empty($_REQUEST['redirect_to']) && filter_var($_REQUEST['redirect_to'], FILTER_VALIDATE_URL)) {
            $redirect_to = sanitize_url($_REQUEST['redirect_to']);
        } else if (!empty($_COOKIE['_fls_redirect_to']) && is_string($_COOKIE['_fls_redirect_to'])) {
            // Remembered by rememberRedirect(). Stored so it travels with the link to whichever device opens it.
            $redirect_to = sanitize_url(wp_unslash($_COOKIE['_fls_redirect_to']));
        } else {
            // Nothing asked for; login_redirect decides when the link is redeemed.
            $redirect_to = '';
        }

        // Null when the page has no password form: the setting decides then.
        $remember = isset($_REQUEST['remember']) ? $_REQUEST['remember'] === 'yes' : null;

        $loginUrl = esc_url($this->getMagicLoginUrl($user, $validity, false, $redirect_to, $remember));


        $emailData = $this->getCustomizedEmailSubjectBody($user, $loginUrl);
        if (empty($emailData['subject']) || empty($emailData['body'])) {
            $emailData = BuiltInEmails::magicLink($user, $loginUrl, $validity);
        }

        \wp_mail(
            $user->user_email,
            $emailData['subject'],
            $emailData['body'],
            SystemEmailService::getEmailHeaders()
        );

        // Whether the mail went out is not said: only a request for a real account can fail there.
        wp_send_json($this->sentConfirmation($username), 200);
    }

    /**
     * Whether this account was just sent ten links that nobody has used.
     *
     * The allowance above is per address, so several addresses together could fill one
     * inbox. Only links that still work count, so whoever is refused another has one.
     * Tokens other plugins made to last longer are not what this form sends, so they don't.
     *
     * @param $user \WP_User
     * @param $validity int minutes
     * @return bool
     */
    private function hasEnoughOpenLinks($user, $validity)
    {
        $now = Helper::currentTime('timestamp');

        return flsDb()->table('fls_login_hashes')
            ->where('user_id', $user->ID)
            ->where('use_type', 'magic_login')
            ->where('status', 'issued')
            ->where('valid_till', '>', date('Y-m-d H:i:s', $now))
            ->where('valid_till', '<=', date('Y-m-d H:i:s', $now + $validity * 60))
            ->count() >= 10;
    }

    /**
     * What this form says once it has finished, whoever was typed into it.
     *
     * The address is echoed back as it was typed rather than read off the account. In the
     * ordinary case they are the same string; where they are not - somebody whose username
     * happens to look like an email address, signing in with it - reading it off the account
     * would print an address the person at the keyboard had not supplied.
     *
     * @param string $username whatever was typed
     * @return array
     */
    private function sentConfirmation($username)
    {
        $message = __('We just emailed a login link to your registered email. Click the link to sign in.', 'fluent-security');

        if (is_email($username)) {
            /* translators: %s: User Email  */
            $message = sprintf(__('We just emailed a magic link to %s. Click the link to sign in.', 'fluent-security'), $username);
        }

        return [
            'heading' => __('Check your inbox', 'fluent-security'),
            'result'  => true,
            'message' => $message
        ];
    }

    /**
     * Spend one from the address's allowance without sending anything.
     *
     * The allowance is counted in rows of this table, so a request that never reaches the
     * point of writing one is a request that never counted. This writes the row that a
     * refused attempt would otherwise not leave behind.
     *
     * Deliberately not redeemable: no user, a status nothing looks for, and a validity that
     * has already passed. It exists to be counted.
     *
     * @return void
     */
    private function recordMagicProbe()
    {
        $now = date('Y-m-d H:i:s', Helper::currentTime('timestamp'));

        flsDb()->table('fls_login_hashes')->insert([
            'login_hash'  => 'probe-' . wp_generate_password(32, false),
            'user_id'     => 0,
            'use_limit'   => 0,
            'used_count'  => 0,
            'status'      => 'probe',
            'use_type'    => 'magic_login',
            'ip_address'  => Helper::getIp(),
            'valid_till'  => $now,
            'created_at'  => $now,
            'updated_at'  => $now
        ]);
    }

    private function getCustomizedEmailSubjectBody($user, $autoLoginUrl = '')
    {
        $customSetting = SystemEmailService::getEmailSettingsByType('magic_email_to_user');

        if (Arr::get($customSetting, 'status', '') !== 'active' || !$autoLoginUrl) {
            return [
                'subject' => '',
                'body'    => ''
            ];
        }

        $subject = Arr::get($customSetting, 'email.subject', '');
        $body = Arr::get($customSetting, 'email.body', '');

        $replaces = [
            '##user.secure_signin_url##' => $autoLoginUrl,
            '{{user.secure_signin_url}}' => $autoLoginUrl,
        ];

        $subject = strtr($subject, $replaces);
        $body = strtr($body, $replaces);

        $body = SystemEmailService::withHtmlTemplate($body, null, $user);

        $body = (new SmartCodeParser())->parse($body, $user);
        $subject = (new SmartCodeParser())->parseSubject($subject, $user);

        return [
            'subject' => $subject,
            'body'    => $body
        ];
    }


    /**
     * Keeps a logged-out visitor's `?redirect_to=` for ten minutes, so whichever way
     * they sign in - see CustomAuthHandler::alterLoginRedirectUrl() - they land there.
     *
     * Only a destination on a host this site trusts is kept: anybody can send a link.
     *
     * @return void
     */
    public function rememberRedirect()
    {
        if (!isset($_GET['redirect_to']) || !is_string($_GET['redirect_to']) || wp_doing_ajax() || get_current_user_id()) {
            return;
        }

        $redirectTo = Helper::getValidatedRedirectUrl(esc_url_raw(wp_unslash($_GET['redirect_to'])), '');

        if (!$redirectTo || headers_sent()) {
            return;
        }

        setcookie('_fls_redirect_to', $redirectTo, [
            'expires'  => time() + 600,
            'path'     => COOKIEPATH,
            'domain'   => COOKIE_DOMAIN,
            'secure'   => is_ssl(),
            'httponly' => true,
            'samesite' => 'Lax'
        ]);
    }

    private function getMagicLoginUrl($user, $validity = 5, $baseUrl = false, $redirectIntend = '', $remember = null)
    {
        if (!$baseUrl) {
            $baseUrl = site_url('/');
        }

        if (!$redirectIntend && isset($_GET['redirect_to']) && is_string($_GET['redirect_to'])) {
            $redirectIntend = esc_url_raw(wp_unslash($_GET['redirect_to']));
        }

        // Stored now and followed later, so it has to be somewhere this site trusts.
        $redirectIntend = $redirectIntend ? Helper::getValidatedRedirectUrl($redirectIntend, '') : '';

        $args = [
            'fls_al'         => $this->generateHash($user, $validity, $redirectIntend, $remember),
            'force_redirect' => 'yes'
        ];

        return add_query_arg($args, $baseUrl);
    }

    private function generateHash($user, $validity = 5, $redirectIntend = '', $remember = null) // $validity in minutes
    {
        if (!$user || !$this->isEnabled()) {
            return false;
        }

        /*
         * Straight from the CSPRNG rather than md5 over a uuid and mt_rand().
         *
         * On a current WordPress the old line was fine - wp_generate_uuid4() routes through
         * random_int() there - but this plugin supports back to 5.0, where it was plain
         * mt_rand(), and mt_rand() supplied the rest of the input too. That makes the
         * strength of a sign-in token depend on which WordPress the site happens to run,
         * which is not a thing anybody should have to know to answer "is this safe".
         */
        $string = bin2hex(random_bytes(32));
        $hash = wp_hash_password(Helper::emailBoundSecret($string, $user->user_email));

        // Kept with the link, because it can be opened on another device.
        if ($remember !== null) {
            $hash .= $remember ? self::REMEMBER : self::DO_NOT_REMEMBER;
        }

        $data = array(
            'login_hash'      => $hash,
            'user_id'         => $user->ID,
            'status'          => 'issued',
            'ip_address'      => Helper::getIp(),
            'created_by'      => get_current_user_id(),
            'redirect_intend' => $redirectIntend,
            'valid_till'      => date('Y-m-d H:i:s', Helper::currentTime('timestamp') + $validity * 60),
            'created_at'      => Helper::currentTime('mysql'),
            'updated_at'      => Helper::currentTime('mysql')
        );

        $insertId = flsDb()->table('fls_login_hashes')
            ->insert($data);

        return $string . ':' . $insertId;
    }

    /**
     * Opening the link only shows a page. The page posts the link back, and the POST signs in.
     *
     * Mail scanners - Microsoft Safe Links above all - fetch every URL in an email before the
     * person sees it. When the GET itself signed in, the scanner spent the one-time link and
     * took the session, and the person who clicked landed logged out. A scanner fetches; it
     * does not submit forms, so the page submits itself in a real browser and nowhere else.
     *
     * @return void
     */
    public function handleLinkRequest()
    {
        if (!isset($_GET['fls_al']) || !is_string($_GET['fls_al']) || !$this->isEnabled()) {
            return;
        }

        $hash = sanitize_text_field(wp_unslash($_GET['fls_al']));

        if (is_user_logged_in()) {
            $this->makeLogin($hash);
            return;
        }

        if (isset($_SERVER['REQUEST_METHOD']) && $_SERVER['REQUEST_METHOD'] === 'POST') {
            if ($this->makeLogin($hash)) {
                // No force_redirect: land on the page the link pointed at, as a GET.
                wp_safe_redirect(remove_query_arg(['fls_al', 'force_redirect']));
                exit();
            }

            $this->renderLinkPage(false);
            exit();
        }

        $this->renderLinkPage($this->isRedeemable($hash));
        exit();
    }

    /**
     * Whether the link would sign in if it were posted now. Reads only: a GET must not spend it.
     *
     * @param string $hash the `<secret>:<rowId>` pair from the URL
     * @return bool
     */
    public function isRedeemable($hash)
    {
        $hashes = explode(':', $hash);

        if (count($hashes) != 2) {
            return false;
        }

        $row = flsDb()->table('fls_login_hashes')
            ->where('id', $hashes[1])
            ->where('use_type', 'magic_login')
            ->where('status', 'issued')
            ->first();

        $user = $row ? get_user_by('ID', $row->user_id) : false;

        if (!$user || !$this->isPasswordEqual(Helper::emailBoundSecret($hashes[0], $user->user_email), $row->login_hash)) {
            return false;
        }

        return strtotime($row->valid_till, Helper::currentTime('timestamp')) >= Helper::currentTime('timestamp');
    }

    private function renderLinkPage($isValid)
    {
        if (!headers_sent()) {
            nocache_headers();
            header('Content-Type: text/html; charset=' . get_option('blog_charset'));
            header('X-Robots-Tag: noindex, nofollow');
        }

        echo Helper::loadView('magic_login.redeem', [ // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
            'is_valid'  => $isValid,
            'site_name' => get_bloginfo('name'),
            'login_url' => wp_login_url()
        ]);
    }

    public function makeLogin($hash)
    {
        if (!$this->isEnabled()) {
            return false;
        }

        $hashes = explode(':', $hash);

        if (count($hashes) != 2) {
            return false;
        }

        $rowId = $hashes[1];
        $hash = $hashes[0];

        // Check if user logged in
        if (is_user_logged_in()) {
            $userId = get_current_user_id();
            flsDb()->table('fls_login_hashes')
                ->where('user_id', $userId)
                ->where('id', $rowId)
                ->update([
                    'status'             => 'already_logged_in',
                    'success_ip_address' => Helper::getIp(),
                    'updated_at'         => Helper::currentTime('mysql')
                ]);
            return true;
        }

        $row = flsDb()->table('fls_login_hashes')
            ->where('id', $rowId)
            ->where('use_type', 'magic_login')
            ->where('status', 'issued')
            ->first();

        if (!$row) {
            return false;
        }

        $user = get_user_by('ID', $row->user_id);

        if (!$user || !$this->isPasswordEqual(Helper::emailBoundSecret($hash, $user->user_email), $row->login_hash)) {
            return false;
        }

        $currentTimeStamp = Helper::currentTime('timestamp');
        $validityTimestamp = strtotime($row->valid_till, $currentTimeStamp);

        if ($validityTimestamp < $currentTimeStamp) {
            // this is an invalid timestamp
            flsDb()->table('fls_login_hashes')
                ->where('id', $row->id)
                ->update([
                    'status'     => 'expired',
                    'updated_at' => Helper::currentTime('mysql')
                ]);
            return false;
        }

        if (!apply_filters('fluent_auth/magic_login_can_use', $this->canUseMagic($user), $user)) {
            return false;
        }

        /*
         * Claimed before it is used, not after.
         *
         * The row was read as `issued` here and only written back as `used` once the sign-in
         * had finished, which leaves a window: two requests carrying the same link both read
         * it as unspent and both go on to sign in. "Can only be used once" is what the email
         * promises and what the row's status is for, so the claim has to be the thing that
         * decides, and it has to be one statement.
         *
         * Written through $wpdb rather than the query builder because this needs the number
         * of rows the UPDATE actually matched, and the builder's update() returns nothing.
         * Nobody wins the race twice: whoever matched the row proceeds, everyone else is
         * told the link is spent.
         */
        global $wpdb;

        $claimed = $wpdb->query($wpdb->prepare(
            "UPDATE " . Helper::tablePrefix() . "fls_login_hashes
             SET status = 'used', success_ip_address = %s, updated_at = %s
             WHERE id = %d AND status = 'issued'",
            Helper::getIp(),
            Helper::currentTime('mysql'),
            $row->id
        ));

        if (!$claimed) {
            return false;
        }

        Helper::setLoginMedia('magic_login');

        // The link came from their inbox, so the attempt limit must not block it.
        Helper::setTokenVerifiedLogin(true);

        /*
         * Redeeming the link is proof of the mailbox, so a second factor that proves the
         * same mailbox is not asked for again - it would be one factor twice. Anything
         * proving something else, an authenticator app or a passkey, still is: skipping
         * those would leave the mailbox as the only thing guarding an account that
         * explicitly asked for a stronger factor.
         */
        $factors = [AuthFactor::EMAIL];

        /*
         * Filter to let a magic link sign this person in without their second factor.
         *
         * Whoever can open the inbox can then open the account.
         *
         * @param bool $skip
         * @param \WP_User $user
         */
        if (apply_filters('fluent_auth/magic_login_skip_2fa', false, $user)) {
            $factors[] = AuthFactor::DEVICE;
        }

        Helper::setSatisfiedFactors($factors);

        /*
         * Wordfence Login Security asks for a reCAPTCHA token on every sign-in that passes
         * through `authenticate`, and a link opened from an inbox never loaded the page that
         * would have produced one. Waived for this one call only, after the link has been
         * claimed: keyed on the request instead, `?fls_al=anything` on wp-login.php would
         * turn the CAPTCHA off for ordinary password guessing.
         */
        $noCaptcha = function () {
            return false;
        };

        add_filter('wordfence_ls_require_captcha', $noCaptcha);
        add_filter('authenticate', array($this, 'allowProgrammaticLogin'), 10, 3);    // hook in earlier than other callbacks to short-circuit them

        $remember = $this->isRemembered($row->login_hash);

        // A 2FA challenge raised inside wp_signon() reads the choice from the request.
        $hadRemember = array_key_exists('rememberme', $_REQUEST);
        $previousRemember = $hadRemember ? $_REQUEST['rememberme'] : null;
        unset($_REQUEST['rememberme']);
        if ($remember) {
            $_REQUEST['rememberme'] = '1';
        }

        try {
            $user = wp_signon(array(
                    'user_login'    => $user->user_login,
                    'user_password' => '',
                    'remember'      => $remember
                )
            );
        } finally {
            remove_filter('authenticate', array($this, 'allowProgrammaticLogin'), 10);
            remove_filter('wordfence_ls_require_captcha', $noCaptcha);

            if ($hadRemember) {
                $_REQUEST['rememberme'] = $previousRemember;
            } else {
                unset($_REQUEST['rememberme']);
            }
        }

        Helper::setTokenVerifiedLogin(false);

        if ($user instanceof \WP_User) {
            wp_set_current_user($user->ID, $user->user_login);

            $user = wp_get_current_user();

            if ($user && $user->exists()) {
                flsDb()->table('fls_login_hashes')
                    ->where('id', $row->id)
                    ->update([
                        'status'             => 'used',
                        'success_ip_address' => Helper::getIp(),
                        'updated_at'         => Helper::currentTime('mysql')
                    ]);

                Helper::setLoginMedia('magic_login');

                /*
                 * The link was bound to this address, so redeeming it proves the inbox.
                 *
                 * @param \WP_User $user
                 */
                do_action('fluent_auth/email_verified', $user);

                if (!wp_doing_ajax()) {
                    if (isset($_GET['force_redirect']) && $_GET['force_redirect'] == 'yes') {
                        if ($row->redirect_intend) {
                            // The same filter a password sign-in gets, applied to where they asked to go.
                            $redirectTo = apply_filters('login_redirect', $row->redirect_intend, $row->redirect_intend, $user);
                        } else {
                            $redirectTo = $this->getLoginRedirect($user);
                        }

                        wp_safe_redirect($redirectTo);
                        exit();
                    }
                }

                return true;
            }
        }

        return false;
    }

    private function isPasswordEqual($password, $stored_hash)
    {
        return wp_check_password($password, str_replace([self::REMEMBER, self::DO_NOT_REMEMBER], '', $stored_hash));
    }

    /**
     * @param string $storedHash
     * @return bool
     */
    private function isRemembered($storedHash)
    {
        if (strpos($storedHash, self::DO_NOT_REMEMBER)) {
            return false;
        }

        return strpos($storedHash, self::REMEMBER) || SessionLengthHandler::rememberByDefault();
    }

    public function allowProgrammaticLogin($user, $username, $password)
    {
        return get_user_by('login', $username);
    }

    private function getLoginRedirect($user)
    {
        $requested_redirect_to = isset($_REQUEST['redirect_to']) && is_string($_REQUEST['redirect_to']) ? esc_url_raw(wp_unslash($_REQUEST['redirect_to'])) : '';
        if (!$requested_redirect_to) {
            $requested_redirect_to = (new CustomAuthHandler())->getDefaultLoginRedirectUrl($user) ?: site_url();
        }
        return apply_filters('login_redirect', $requested_redirect_to, $requested_redirect_to, $user);
    }

    /**
     * @param $user \WP_User
     * @return bool|mixed
     */
    private function canUseMagic($user)
    {
        if (!$user) {
            return false;
        }

        $restrictedRoles = Helper::getSetting('magic_restricted_roles');

        if (!$restrictedRoles) {
            return true;
        }

        return !array_intersect($restrictedRoles, Helper::rolesOf($user));
    }

}
