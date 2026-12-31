<?php

namespace FluentAuth\App\Services;

use FluentAuth\App\Helpers\Arr;
use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Hooks\Handlers\LoginSecurityHandler;
use FluentAuth\App\Hooks\Handlers\TwoFaHandler;
use FluentAuth\App\Modules\Network\NetworkMode;
use FluentAuth\App\Modules\Network\NetworkUsers;
use FluentAuth\App\Services\TwoFa\AuthFactor;

class AuthService
{
    public static function doUserAuth($userData, $provider = '')
    {
        if (get_current_user_id()) {
            return new \WP_Error('already_logged_in', 'You are already logged in. Please refresh the page');
        }

        if (empty($userData['email']) || !is_email($userData['email'])) {
            return new \WP_Error('invalid_email', 'Valid Email address is required');
        }

        Helper::setLoginMedia($provider);

        /*
         * Said here as well as in getSocialTwoFaRedirect(), because a brand new account
         * never passes through that - and makeLogin() weighs the factor it still owes
         * against what this login has already proved.
         */
        if ($provider) {
            Helper::setSatisfiedFactors([AuthFactor::IDP, AuthFactor::EMAIL]);
        }

        $email = $userData['email'];

        $userExist = get_user_by('email', $email);

        if ($userExist) {
            if (!self::mayVouchFor($userExist)) {
                return new \WP_Error('social_login_refused', __('Social login is not available for this account here. Please sign in with your password.', 'fluent-security'));
            }

            self::maybeUpdateUser($userExist, $userData);
            return self::makeLogin($userExist, $provider);
        }

        $signupEnabled = apply_filters('fluent_auth/signup_enabled', get_option('users_can_register'));
        if (!$signupEnabled) {
            return new \WP_Error('signup_disabled', __('User registration is disabled', 'fluent-security'));
        }

        // let's create the user here
        $createUserData = [
            'email'    => $userData['email'],
            'password' => wp_generate_password(8),
            'username' => self::generateUsername($userData)
        ];

        $displayName = trim((string)Arr::get($userData, 'full_name'));
        if (!$displayName) {
            $displayName = trim(Arr::get($userData, 'first_name') . ' ' . Arr::get($userData, 'last_name'));
        }

        // registerNewUser() turns an administrator, or a role that does not exist, into a subscriber.
        $setRole = apply_filters('fluent_auth/user_role', get_option('default_role'));

        $userId = self::registerNewUser($createUserData['username'], $createUserData['email'], $createUserData['password'], [
            'role'        => $setRole,
            'first_name'  => Arr::get($userData, 'first_name'),
            'last_name'   => Arr::get($userData, 'last_name'),
            'user_url'    => Arr::get($userData, 'user_url'),
            'full_name'   => Arr::get($userData, 'full_name'),
            'description' => Arr::get($userData, 'description'),
            'display_name' => $displayName,
            '__validated' => true
        ]);

        if (is_wp_error($userId)) {
            return $userId;
        }

        $user = get_user_by('ID', $userId);

        return self::makeLogin($user, $provider);
    }

    /**
     * Whether the providers set up on this site may sign this account in.
     *
     * Where every site of a network has its own setup, its administrator chooses the app the
     * providers answer to, and that app can collect answers on any other website too. The
     * account it opens belongs to the whole network, so it has to be a member of this site
     * who runs no other one.
     *
     * @param $user \WP_User
     * @return bool
     */
    private static function mayVouchFor($user)
    {
        return !is_multisite() || is_main_site() || Helper::isNetworkMode()
            || (is_user_member_of_blog($user->ID) && !NetworkUsers::canChangeAnotherSite($user));
    }

    private static function maybeUpdateUser($user, $userData)
    {
        $updateData = [];

        if (!empty($userData['user_url']) && !$user->user_url) {
            $updateData['user_url'] = $userData['user_url'];
        }

        if (!empty($userData['description']) && !$user->description) {
            $updateData['description'] = $userData['description'];
        }

        if (!$user->first_name || !$user->last_name) {
            if (!empty($userData['full_name'])) {
                // extract the names
                $fullNameArray = explode(' ', $userData['full_name']);
                $updateData['first_name'] = array_shift($fullNameArray);
                if ($fullNameArray) {
                    $updateData['last_name'] = implode(' ', $fullNameArray);
                } else {
                    $updateData['last_name'] = '';
                }
            }

            if (!empty($userData['first_name'])) {
                $updateData['first_name'] = $userData['first_name'];
            }

            if (!empty($userData['last_name'])) {
                $updateData['last_name'] = $userData['last_name'];
            }
        }

        if (!empty($updateData)) {
            $updateData['ID'] = $user->ID;
            wp_update_user($updateData);
        }
    }

    /**
     * The second factor a social login still owes, as a URL to send the browser to.
     *
     * Signing in through a provider proves the provider account and, because the WP
     * account is matched on an address the provider has already verified, the mailbox
     * behind it. An emailed code would be asking again for something just proven, so it
     * is skipped. A device factor - an authenticator app, a passkey - proves something
     * the provider never did, so it is still required here: otherwise the provider
     * account quietly becomes a way around the factor the user turned on.
     *
     * @param $user \WP_User
     * @return string|false
     */
    public static function getSocialTwoFaRedirect($user)
    {
        // doUserAuth() refuses this account next.
        if (!self::mayVouchFor($user)) {
            return false;
        }

        Helper::setSatisfiedFactors([AuthFactor::IDP, AuthFactor::EMAIL]);

        $handler = new TwoFaHandler();

        // Null rather than the '' this returns when there is no intent cookie: '' is an
        // answer, and it would stop the challenge reading the request for itself.
        return $handler->sendAndGet2FaConfirmFormUrl($user, 'url', self::getIntentRedirect() ?: null, null, true);
    }

    /**
     * The redirect the social flow stashed before handing off to the provider.
     *
     * Social login carries its intent in a cookie rather than $_REQUEST, so it has to
     * be passed to the 2FA challenge explicitly or it is lost across the redirect. The
     * provider callbacks and One Tap read it here too, so there is one place that
     * decides whether it is somewhere this site will send a browser.
     *
     * @return string a URL on a trusted host, or '' when there is none
     */
    public static function getIntentRedirect()
    {
        if (empty($_COOKIE['fs_intent_redirect']) || !is_string($_COOKIE['fs_intent_redirect'])) {
            return '';
        }

        // PHP has already decoded the cookie; decoding again would mangle encoded query values.
        $redirect = sanitize_url(wp_unslash($_COOKIE['fs_intent_redirect']));

        if (!$redirect || !filter_var($redirect, FILTER_VALIDATE_URL)) {
            return '';
        }

        // Must be a URL on this site, or the challenge becomes an open redirect.
        return Helper::getValidatedRedirectUrl($redirect, '');
    }

    /**
     * Signs a user in without a password, for the flows that own the decision themselves.
     *
     * @param $user \WP_User|int
     * @param $provider string
     * @return \WP_User|\WP_Error a `fls_2fa_required` error carries `challenge_url`
     */
    public static function makeLogin($user, $provider = '')
    {
        if (is_numeric($user)) {
            $user = get_user_by('ID', $user);
        }

        if (!$user) {
            return new \WP_Error('user_not_found', __('User not found', 'fluent-security'));
        }

        $canLogin = apply_filters('fluent_auth/can_user_login', true, $user, $provider);

        if ($provider && is_wp_error($canLogin)) {
            return $canLogin;
        }

        if (!$canLogin) {
            return new \WP_Error('login_denied', __('You are not allowed to login.', 'fluent-security'));
        }

        /*
         * The factor this account still owes, asked before the session exists.
         *
         * This path mints its own cookie and so never meets the `authenticate` chain,
         * where every other login is weighed. Nothing else will ask on its behalf: what
         * a plugin does with wp_set_auth_cookie() is its own business - see
         * TwoFaHandler::raiseChallengeForDirectLogin() - and this is our own.
         *
         * It is handed where to put the visitor back afterwards, because social login
         * carries that in a cookie rather than in $_REQUEST and it is otherwise lost
         * across the redirect - answering the challenge would land a new member on the
         * dashboard rather than the page they pressed the button on.
         *
         * Only on the provider path. The cookie outlives the flow that set it - an hour,
         * and nothing clears it - so reading it for a passkey or a signup an hour later
         * would send that person to wherever a social login they abandoned had been
         * heading. Empty leaves the challenge to read the request, as for every other
         * caller.
         */
        $intendedRedirect = $provider ? self::getIntentRedirect() : '';

        $challengeUrl = (new TwoFaHandler())->raiseChallengeForDirectLogin($user, $intendedRedirect ?: null, true);

        if ($challengeUrl) {
            return new \WP_Error(
                'fls_2fa_required',
                __('Please complete the second step to finish signing in.', 'fluent-security'),
                ['challenge_url' => $challengeUrl]
            );
        }

        /*
         * Said before the cookie exists, because from the outside this is indistinguishable
         * from a management plugin signing somebody in - see
         * LoginSecurityHandler::noteDirectLogin(). The log should name the provider that
         * vouched for them, not shrug and call it programmatic.
         */
        LoginSecurityHandler::noteOwnLogin($user->ID);

        wp_clear_auth_cookie();
        wp_set_current_user($user->ID, $user->user_login);
        wp_set_auth_cookie($user->ID, true, is_ssl());

        $user = get_user_by('ID', $user->ID);

        if ($user) {
            do_action('wp_login', $user->user_login, $user);
        }

        return $user;
    }

    /**
     * The address the social providers send people back to.
     *
     * A network with one setup has one, on the main site: every address has to be entered at
     * the provider, and GitHub takes a single one. The main site passes the visitor on.
     *
     * @return string
     */
    public static function getSocialCallbackUrl()
    {
        return Helper::isNetworkMode() ? NetworkMode::loginUrl(get_main_site_id()) : wp_login_url();
    }

    /**
     * The site that started the sign-in a provider is answering, when it was not this one.
     *
     * It finishes the sign-in itself. It holds the cookie the state is checked against, and a
     * new account becomes a member of the site that creates it.
     *
     * @param array $query the callback's own query
     * @return string that site's login page with the answer on it, or ''
     */
    public static function getStartingSiteUrl($query)
    {
        $state = Arr::get($query, 'state');

        if (!Helper::isNetworkMode() || !is_main_site() || !is_string($state)
            || !preg_match('/^[A-Za-z0-9]{32}-([0-9]+)$/', $state, $match)) {
            return '';
        }

        $site = get_site((int)$match[1]);

        // The state is not proof of anything here: anybody can write one that names a site.
        if (!$site || is_main_site($site->id) || !NetworkMode::sharesMainDomain($site->id)) {
            return '';
        }

        // A plugin can move the login page, to another domain as well.
        $loginUrl = NetworkMode::loginUrl($site->id);

        if (!NetworkMode::isOnMainDomain($loginUrl)) {
            return '';
        }

        $answer = array_filter(Arr::only($query, ['fs_auth', 'code', 'state', 'error']), 'is_string');

        return add_query_arg(array_map('rawurlencode', $answer), $loginUrl);
    }

    public static function setStateToken()
    {
        $state = wp_generate_password(32, false);

        // Names the site for getStartingSiteUrl().
        if (Helper::isNetworkMode()) {
            $state .= '-' . get_current_blog_id();
        }

        /*
         * HttpOnly: this is a CSRF token, no script has any reason to read it.
         * SameSite=Lax: the provider returns the user by top level navigation, which Lax
         * still sends the cookie on, while cross site POSTs do not get it.
         */
        if (!headers_sent()) {
            setcookie('fs_auth_state', $state, [
                'expires'  => time() + 900, // 15 minutes is ample for a round trip
                'path'     => COOKIEPATH,
                'domain'   => COOKIE_DOMAIN,
                'secure'   => is_ssl(),
                'httponly' => true,
                'samesite' => 'Lax'
            ]);
        }

        $_COOKIE['fs_auth_state'] = $state;

        return $state;
    }

    public static function getStateToken()
    {
        return Arr::get($_COOKIE, 'fs_auth_state');
    }

    /**
     * Confirms the provider sent us back to a flow this browser actually started.
     *
     * @param $state string
     * @return bool
     */
    public static function verifyStateToken($state)
    {
        $expected = self::getStateToken();

        if (!$state || !$expected || !is_string($state)) {
            return false;
        }

        return hash_equals($expected, $state);
    }

    /**
     * A state token is good for exactly one callback. Leaving it in place kept it
     * replayable for as long as the cookie lived.
     *
     * @return void
     */
    public static function clearStateToken()
    {
        unset($_COOKIE['fs_auth_state']);

        if (headers_sent()) {
            return;
        }

        setcookie('fs_auth_state', '', [
            'expires'  => time() - 3600,
            'path'     => COOKIEPATH,
            'domain'   => COOKIE_DOMAIN,
            'secure'   => is_ssl(),
            'httponly' => true,
            'samesite' => 'Lax'
        ]);
    }

    /**
     * Handles registering a new user.
     *
     * @param string $user_login User's username for logging in
     * @param string $user_email User's email address to send password and add
     * @return int|\WP_Error Either user's ID or error on failure.
     * @since 2.5.0
     *
     */
    public static function registerNewUser($user_login, $user_email, $user_pass = '', $extraData = [])
    {
        $user_email = apply_filters('user_registration_email', $user_email);

        $errors = new \WP_Error();
        if (empty($extraData['__validated'])) {
            $errors = self::checkUserRegDataErrors($user_login, $user_email);
            if ($errors->has_errors()) {
                return $errors;
            }
        } else {
            unset($extraData['__validated']);
        }

        // Asked here too: a social sign-in never runs the checks above.
        if (!self::isEmailAllowedByNetwork($user_email)) {
            $errors->add('email_not_allowed', __('<strong>Error</strong>: That email address cannot be used to register here.', 'fluent-security'));
            return $errors;
        }

        $sanitized_user_login = sanitize_user($user_login);

        if (!$user_pass) {
            $user_pass = wp_generate_password(8, false);
        }

        $data = [
            'user_login' => wp_slash($sanitized_user_login),
            'user_email' => wp_slash($user_email),
            'user_pass'  => $user_pass
        ];

        if (!empty($extraData['first_name'])) {
            $data['first_name'] = sanitize_text_field($extraData['first_name']);
        }

        if (!empty($extraData['last_name'])) {
            $data['last_name'] = sanitize_text_field($extraData['last_name']);
        }

        if (!empty($extraData['full_name']) && empty($extraData['first_name']) && empty($extraData['last_name'])) {
            $extraData['full_name'] = sanitize_text_field($extraData['full_name']);
            // extract the names
            $fullNameArray = explode(' ', $extraData['full_name']);
            $data['first_name'] = array_shift($fullNameArray);
            if ($fullNameArray) {
                $data['last_name'] = implode(' ', $fullNameArray);
            } else {
                $data['last_name'] = '';
            }
        }

        // Without this WordPress shows the username wherever the name is displayed
        if (!empty($extraData['display_name'])) {
            $data['display_name'] = sanitize_text_field($extraData['display_name']);
            $data['nickname'] = $data['display_name'];
        }

        if (!empty($extraData['description'])) {
            $data['description'] = sanitize_textarea_field($extraData['description']);
        }

        if (!empty($extraData['user_url']) && filter_var($extraData['user_url'], FILTER_VALIDATE_URL)) {
            $data['user_url'] = sanitize_url($extraData['user_url']);
        }

        /*
         * Every self-service signup ends here - the signup form, the customized login
         * page, a social login - so this is the one place that refuses to make an
         * administrator, whatever the default_role option or a filter says. A role is
         * always set: left out, wp_insert_user() falls back to default_role by itself.
         */
        $role = !empty($extraData['role']) ? $extraData['role'] : get_option('default_role');
        if (!is_string($role) || $role === 'administrator' || !get_role($role)) {
            $role = 'subscriber';
        }
        $data['role'] = $role;

        do_action('fluent_auth/before_creating_user', $data);

        $user_id = wp_insert_user($data);
        if (!$user_id || is_wp_error($user_id)) {
            $errors->add('registerfail', __('<strong>Error</strong>: We could not create your account. Please contact the site owner.', 'fluent-security'));
            return $errors;
        }

        if (!empty($_COOKIE['wp_lang'])) {
            $wp_lang = sanitize_text_field($_COOKIE['wp_lang']);
            if (in_array($wp_lang, get_available_languages(), true)) {
                update_user_meta($user_id, 'locale', $wp_lang); // Set user locale if defined on registration.
            }
        }

        /*
         * Action After creating WP user from sign up form
         *
         * @since v1.0.0
         * @param int $user_id User ID of the created user
         * @param array $data User data array that was used to create the user
         */
        do_action('fluent_auth/after_creating_user', $user_id, $data);

        do_action('register_new_user', $user_id);

        return $user_id;
    }


    /**
     * A username for an account created from a social login, never the email address.
     *
     * The login leaks into the author URL (user_nicename) and, until a display name is
     * set, everywhere WordPress prints the user's name. So it is built from the provider's
     * own handle, then the part of the email before the @, then the person's name, and
     * numbered only when all of those are taken.
     */
    public static function generateUsername($userData)
    {
        $emailName = self::toUsername(Arr::get($userData, 'email'));

        $candidates = array_values(array_unique(array_filter([
            self::toUsername(Arr::get($userData, 'username')),
            $emailName,
            self::toUsername(Arr::get($userData, 'first_name') . Arr::get($userData, 'last_name')),
            self::toUsername(Arr::get($userData, 'full_name')),
        ])));

        foreach ($candidates as $candidate) {
            if (self::isUsernameAvailable($candidate)) {
                return $candidate;
            }
        }

        // An address written entirely in a non-Latin script cleans down to nothing
        $base = $emailName ?: ($candidates ? $candidates[0] : 'member');

        $counter = 2;
        while (!self::isUsernameAvailable($base . $counter)) {
            $counter++;
        }

        return $base . $counter;
    }

    private static function toUsername($value)
    {
        $value = strtolower(trim((string)$value));

        if (strpos($value, '@') !== false) {
            $value = explode('@', $value)[0];
        }

        $value = preg_replace('/[^a-z0-9_]/', '', sanitize_user($value, true));

        // user_nicename is capped at 50, and the counter needs room
        return substr($value, 0, 40);
    }

    private static function isUsernameAvailable($username)
    {
        if (strlen($username) < 3) {
            return false;
        }

        $reserved = [
            'admin', 'administrator', 'root', 'system', 'sysadmin', 'superuser', 'webmaster',
            'owner', 'staff', 'moderator', 'mod', 'support', 'help', 'helpdesk', 'info', 'contact',
            'billing', 'sales', 'security', 'noreply', 'postmaster', 'hostmaster', 'abuse',
            'wordpress', 'user', 'guest', 'test', 'demo', 'null', 'undefined'
        ];

        $illegal = array_map('strtolower', (array)apply_filters('illegal_user_logins', []));

        if (in_array($username, $reserved, true) || in_array($username, $illegal, true)) {
            return false;
        }

        return !username_exists($username);
    }

    public static function checkUserRegDataErrors($user_login, $user_email, $extraArgs = [])
    {
        $errors = new \WP_Error();
        $sanitized_user_login = sanitize_user($user_login);
        // Check the username.
        if ('' === $sanitized_user_login) {
            $errors->add('empty_username', __('<strong>Error</strong>: Please enter a username.', 'fluent-security'));
        } elseif (!validate_username($user_login)) {
            $errors->add('invalid_username', __('<strong>Error</strong>: That username uses characters that are not allowed. Please try another one.', 'fluent-security'));
            $sanitized_user_login = '';
        } elseif (username_exists($sanitized_user_login)) {
            $errors->add('username_exists', __('<strong>Error</strong>: That username is already taken. Please choose another one.', 'fluent-security'));
        } else {
            /** This filter is documented in wp-includes/user.php */
            $illegal_user_logins = (array)apply_filters('illegal_user_logins', array());
            if (in_array(strtolower($sanitized_user_login), array_map('strtolower', $illegal_user_logins), true)) {
                $errors->add('invalid_username', __('<strong>Error</strong>: That username is not available. Please choose another one.', 'fluent-security'));
            }
        }

        // Check the email address.
        if ('' === $user_email) {
            $errors->add('empty_email', __('<strong>Error</strong>: Please enter your email address.', 'fluent-security'));
        } elseif (!is_email($user_email)) {
            $errors->add('invalid_email', __('<strong>Error</strong>: That email address does not look right.', 'fluent-security'));
            $user_email = '';
        } elseif (!self::isEmailAllowedByNetwork($user_email)) {
            $errors->add('email_not_allowed', __('<strong>Error</strong>: That email address cannot be used to register here.', 'fluent-security'));
        } elseif (email_exists($user_email)) {
            $errors->add(
                'email_exists',
                __('<strong>Error:</strong> That email address already has an account. Please sign in, or reset your password.', 'fluent-security')
            );
        }

        if (empty($extraArgs['__validated'])) {
            do_action('register_post', $sanitized_user_login, $user_email, $errors);
            $errors = apply_filters('registration_errors', $errors, $sanitized_user_login, $user_email);
        }

        return $errors;
    }

    /**
     * The email domains a network admin limits or bans, as wpmu_validate_user_signup() reads them.
     *
     * @param $email string
     * @return bool
     */
    private static function isEmailAllowedByNetwork($email)
    {
        if (!is_multisite()) {
            return true;
        }

        if (is_email_address_unsafe($email)) {
            return false;
        }

        $limited = get_site_option('limited_email_domains');
        $domain = strtolower(substr($email, strpos($email, '@') + 1));

        return !is_array($limited) || !array_filter($limited) || in_array($domain, array_map('strtolower', $limited), true);
    }

    public static function verifyTokenHash($verificationHash, $token, $email = '')
    {
        $logHash = flsDb()->table('fls_login_hashes')
            ->where('login_hash', $verificationHash)
            ->where('status', 'issued')
            ->where('use_type', 'signup_verification')
            ->first();

        if (!$logHash) {
            return new \WP_Error('invalid_verification_code', __('That code does not match the one we emailed you. Please check and try again.', 'fluent-security'));
        }

        if (strtotime($logHash->valid_till) < Helper::currentTime('timestamp')) {
            return new \WP_Error('verification_code_expired', __('That code has expired. Please ask for a new one.', 'fluent-security'));
        }

        global $wpdb;

        // Claimed in one statement before the code is compared, so parallel guesses each
        // spend an attempt - see TwoFaHandler for the same claim on login codes.
        $claimed = $wpdb->query($wpdb->prepare(
            "UPDATE " . Helper::tablePrefix() . "fls_login_hashes
             SET used_count = used_count + 1, updated_at = %s
             WHERE id = %d AND status = 'issued' AND used_count < %d",
            Helper::currentTime('mysql'),
            $logHash->id,
            5
        ));

        if (!$claimed) {
            return new \WP_Error('verification_code_expired', __('That code has expired. Please ask for a new one.', 'fluent-security'));
        }

        // Bind verification to the email the code was sent to. The hash commits
        // to (code, email), so submitting a different email at signup fails here.
        $checkValue = $email ? $token . '|' . strtolower(trim($email)) : $token;

        if (!wp_check_password($checkValue, $logHash->two_fa_code_hash)) {
            return new \WP_Error('invalid_verification_code', __('That code does not match the one we emailed you. Please check and try again.', 'fluent-security'));
        }

        // One winner per code, or two parallel signups could both pass with it.
        $won = $wpdb->query($wpdb->prepare(
            "UPDATE " . Helper::tablePrefix() . "fls_login_hashes SET status = 'used' WHERE id = %d AND status = 'issued'",
            $logHash->id
        ));

        if (!$won) {
            return new \WP_Error('verification_code_expired', __('That code has expired. Please ask for a new one.', 'fluent-security'));
        }

        return true;
    }
}
