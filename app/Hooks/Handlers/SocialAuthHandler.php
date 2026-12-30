<?php

namespace FluentAuth\App\Hooks\Handlers;

use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Modules\Network\NetworkMode;
use FluentAuth\App\Services\AuthService;
use FluentAuth\App\Services\FacebookAuthService;
use FluentAuth\App\Services\GithubAuthService;
use FluentAuth\App\Services\GoogleAuthService;
use FluentAuth\App\Services\LinkedInAuthService;
use FluentAuth\App\Helpers\Arr;

class SocialAuthHandler
{
    private $cssLoaded = false;
    private $redirectIntent = '';

    public function register()
    {
        add_action('login_init', [$this, 'maybeSocialAuth'], 1);
        add_action('login_form', [$this, 'pushLoginWithButtons']);
        add_action('register_form', [$this, 'pushRegisterWithButtons']);
        add_shortcode('fs_auth_buttons', [$this, 'socialAuthShortcode']);

        add_filter('login_form_bottom', [$this, 'maybePushToCustomForm']);

        add_filter('fluent_support/before_registration_form_close', [$this, 'maybePushRegistrationField'], 10, 3);
        add_filter('fluent_auth/after_registration_form_close', [$this, 'maybePushRegistrationField'], 10, 3);
    }

    public function maybeSocialAuth()
    {
        $startingSite = AuthService::getStartingSiteUrl(wp_unslash($_GET));

        if ($startingSite) {
            // Another site of this network, which can be on a subdomain.
            wp_redirect($startingSite); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect
            exit();
        }

        $provider = false;
        if (!empty($_GET['fs_auth'])) {
            $provider = sanitize_text_field($_GET['fs_auth']);
        } elseif (!empty($_GET['state']) && !empty($_GET['code'])) {
            $provider = 'google';
            $referrer = wp_get_referer();
            if ($referrer && strpos($referrer, 'facebook.com') !== false) {
                $provider = 'facebook';
            }
        }


        if (!$provider) {
            return false;
        }

        if (!$this->isEnabled()) {
            return false;
        }

        if (isset($_GET['intent_redirect_to']) && is_string($_GET['intent_redirect_to'])) {
            $redirect = sanitize_url($_GET['intent_redirect_to']);
            // check if the url is valid
            if (filter_var($redirect, FILTER_VALIDATE_URL)) {
                /*
                 * Options array rather than the positional form, which cannot express
                 * httponly without also naming every argument before it - and so left this
                 * cookie readable from JavaScript while the state token beside it was not.
                 * Nothing needs to read it in the browser.
                 */
                \setcookie('fs_intent_redirect', $redirect, [
                    'expires'  => time() + 3600,
                    'path'     => COOKIEPATH,
                    'domain'   => COOKIE_DOMAIN,
                    'secure'   => is_ssl(),
                    'httponly' => true,
                    'samesite' => 'Lax'
                ]);
            }
        }

        $provider = Arr::get($_GET, 'fs_auth', $provider);

        switch ($provider) {
            case 'github':
                if (!$this->isEnabled('github')) {
                    return false;
                }
                return $this->handleGitHubActions($_REQUEST);

            case 'google':
                if (!$this->isEnabled('google')) {
                    return false;
                }
                return $this->handleGoogleActions($_REQUEST);

            case 'facebook':
                if (!$this->isEnabled('facebook')) {
                    return false;
                }
                return $this->handleFacebookActions($_REQUEST);

            case 'linkedin':
                if (!$this->isEnabled('linkedin')) {
                    return false;
                }
                return $this->handleLinkedInActions($_REQUEST);
        }
        return false;

    }

    private function handleGitHubActions($data)
    {
        $actionType = Arr::get($data, 'fs_type');

        if ($actionType === 'redirect') {
            return $this->redirectToGithub();
        }

        // A cancelled consent comes back with error= and no code: show the login page.
        if (!empty($data['code'])) {
            $redirectUrl = $this->handleGithubConfirm($data);
            if ($redirectUrl && !is_wp_error($redirectUrl)) {
                wp_safe_redirect($redirectUrl);
                exit();
            }

            add_filter('wp_login_errors', function ($errors) use ($redirectUrl) {
                return $redirectUrl;
            });
        }
    }

    private function handleGoogleActions($data)
    {
        $actionType = Arr::get($data, 'fs_type');

        if ($actionType === 'redirect') {
            return $this->redirectToGoogle();
        }

        if (!empty($data['code'])) {
            $redirectUrl = $this->handleGoogleConfirm($data);
            if ($redirectUrl && !is_wp_error($redirectUrl)) {
                wp_safe_redirect($redirectUrl);
                exit();
            }

            // Handle the error here
            add_filter('wp_login_errors', function ($errors) use ($redirectUrl) {
                return $redirectUrl;
            });
        }
    }

    private function handleFacebookActions($data)
    {
        $actionType = Arr::get($data, 'fs_type');

        if ($actionType === 'redirect') {
            return $this->redirectToFacebook();
        }

        // A cancelled consent comes back with error= and no code: show the login page.
        if (!empty($data['code'])) {
            $redirectUrl = $this->handleFacebookConfirm($data);
            if ($redirectUrl && !is_wp_error($redirectUrl)) {
                wp_safe_redirect($redirectUrl);
                exit();
            }

            add_filter('wp_login_errors', function ($errors) use ($redirectUrl) {
                return $redirectUrl;
            });
        }
    }

    private function handleLinkedInActions($data)
    {
        $actionType = Arr::get($data, 'fs_type');

        if ($actionType === 'redirect') {
            return $this->redirectToLinkedIn();
        }

        // A cancelled consent comes back with error= and no code: show the login page.
        if (!empty($data['code'])) {
            $redirectUrl = $this->handleLinkedInConfirm($data);
            if ($redirectUrl && !is_wp_error($redirectUrl)) {
                wp_safe_redirect($redirectUrl);
                exit();
            }

            add_filter('wp_login_errors', function ($errors) use ($redirectUrl) {
                return $redirectUrl;
            });
        }
    }

    private function redirectToGithub()
    {
        $url = GithubAuthService::getAuthRedirect(AuthService::setStateToken());
        wp_redirect($url);
        exit();
    }

    private function redirectToGoogle()
    {
        $url = GoogleAuthService::getAuthRedirect(AuthService::setStateToken());
        wp_redirect($url);
        exit();
    }

    private function redirectToFacebook()
    {
        $url = FacebookAuthService::getAuthRedirect(AuthService::setStateToken());
        wp_redirect($url);
        exit();
    }

    private function redirectToLinkedIn()
    {
        $url = LinkedInAuthService::getAuthRedirect(AuthService::setStateToken());
        wp_redirect($url);
        exit();
    }

    private function handleGithubConfirm($data)
    {
        $state = Arr::get($data, 'state');

        // Timing safe, and spent immediately so the callback cannot be replayed.
        $stateValid = AuthService::verifyStateToken($state);
        AuthService::clearStateToken();

        if (!$stateValid) {
            return new \WP_Error('state_mismatch', __('Sorry! we could not authenticate you via github', 'fluent-security'));
        }

        $token = GithubAuthService::getTokenByCode(Arr::get($data, 'code'));
        $userData = GithubAuthService::getDataByAccessToken($token);

        if (is_wp_error($userData)) {
            return $userData;
        }

        if (is_user_logged_in()) {
            $existingUser = get_user_by('ID', get_current_user_id());
            if ($existingUser->user_email !== $userData['email']) {
                return new \WP_Error('email_mismatch', __('Your Github email address does not match with your current account email address. Please use the same email address', 'fluent-security'));
            }
        }

        if (empty($userData['email']) || !is_email($userData['email'])) {
            return new \WP_Error('email_error', __('Sorry! we could not find your valid email via github', 'fluent-security'));
        }

        $existingUser = get_user_by('email', $userData['email']);
        if ($existingUser) {
            if ($redirectUrl = AuthService::getSocialTwoFaRedirect($existingUser)) {
                wp_redirect($redirectUrl);
                exit();
            }
        }

        $user = AuthService::doUserAuth($userData, 'github');

        if (is_wp_error($user)) {
            return $user;
        }

        $intentRedirectTo = AuthService::getIntentRedirect();
        if ($intentRedirectTo) {
            $redirect_to = $intentRedirectTo;
        } else {
            if (is_multisite() && !get_active_blog_for_user($user->ID) && !is_super_admin($user->ID)) {
                $redirect_to = user_admin_url();
            } elseif (is_multisite() && !$user->has_cap('read')) {
                $redirect_to = get_dashboard_url($user->ID);
            } elseif (!$user->has_cap('edit_posts')) {
                $redirect_to = $user->has_cap('read') ? admin_url('profile.php') : home_url();
            } else {
                $redirect_to = admin_url();
            }
        }

        update_user_meta($user->ID, '_fls_login_github', $userData['username']);

        return apply_filters('login_redirect', $redirect_to, $intentRedirectTo, $user);
    }

    private function handleGoogleConfirm($data)
    {
        $state = Arr::get($data, 'state');

        // Timing safe, and spent immediately so the callback cannot be replayed.
        $stateValid = AuthService::verifyStateToken($state);
        AuthService::clearStateToken();

        if (!$stateValid) {
            return new \WP_Error('state_mismatch', __('Sorry! we could not authenticate you via google', 'fluent-security'));
        }

        $token = GoogleAuthService::getTokenByCode(Arr::get($data, 'code'));

        if (is_wp_error($token)) {
            return $token;
        }

        $userData = GoogleAuthService::getDataByIdToken($token);

        if (is_wp_error($userData)) {
            return $userData;
        }

        if (is_user_logged_in()) {
            $existingUser = get_user_by('ID', get_current_user_id());
            if ($existingUser->user_email !== $userData['email']) {
                return new \WP_Error('email_mismatch', __('Your Google email address does not match with your current account email address. Please use the same email address', 'fluent-security'));
            }
        }

        if (empty($userData['email']) || !is_email($userData['email'])) {
            return new \WP_Error('email_error', __('Sorry! we could not find your valid email from Google API', 'fluent-security'));
        }

        $existingUser = get_user_by('email', $userData['email']);
        if ($existingUser) {
            if ($redirectUrl = AuthService::getSocialTwoFaRedirect($existingUser)) {
                wp_redirect($redirectUrl);
                exit();
            }
        }

        $user = AuthService::doUserAuth($userData, 'google');

        if (is_wp_error($user)) {
            return $user;
        }

        $intentRedirectTo = AuthService::getIntentRedirect();
        if ($intentRedirectTo) {
            $redirect_to = $intentRedirectTo;
        } else {
            if (is_multisite() && !get_active_blog_for_user($user->ID) && !is_super_admin($user->ID)) {
                $redirect_to = user_admin_url();
            } elseif (is_multisite() && !$user->has_cap('read')) {
                $redirect_to = get_dashboard_url($user->ID);
            } elseif (!$user->has_cap('edit_posts')) {
                $redirect_to = $user->has_cap('read') ? admin_url('profile.php') : home_url();
            } else {
                $redirect_to = admin_url();
            }
        }

        update_user_meta($user->ID, '_fls_login_google', $userData['email']);

        return apply_filters('login_redirect', $redirect_to, $intentRedirectTo, $user);
    }

    private function handleFacebookConfirm($data)
    {
        $state = Arr::get($data, 'state');

        // Timing safe, and spent immediately so the callback cannot be replayed.
        $stateValid = AuthService::verifyStateToken($state);
        AuthService::clearStateToken();

        if (!$stateValid) {
            return new \WP_Error('state_mismatch', __('Sorry! we could not authenticate you via Facebook', 'fluent-security'));
        }

        $token = FacebookAuthService::getTokenByCode(Arr::get($data, 'code'));

        if (is_wp_error($token)) {
            return $token;
        }

        $userData = FacebookAuthService::getDataByAccessToken($token);

        if (is_wp_error($userData)) {
            return $userData;
        }

        if (is_user_logged_in()) {
            $existingUser = get_user_by('ID', get_current_user_id());
            if ($existingUser->user_email !== $userData['email']) {
                return new \WP_Error('email_mismatch', __('Your Facebook email address does not match with your current account email address. Please use the same email address', 'fluent-security'));
            }
        }

        if (empty($userData['email']) || !is_email($userData['email'])) {
            return new \WP_Error('email_error', __('Sorry! we could not find your valid email from Facebook API', 'fluent-security'));
        }

        $existingUser = get_user_by('email', $userData['email']);
        if ($existingUser) {
            if ($redirectUrl = AuthService::getSocialTwoFaRedirect($existingUser)) {
                wp_redirect($redirectUrl);
                exit();
            }
        }

        $user = AuthService::doUserAuth($userData, 'facebook');

        if (is_wp_error($user)) {
            return $user;
        }

        $intentRedirectTo = AuthService::getIntentRedirect();
        if ($intentRedirectTo) {
            $redirect_to = $intentRedirectTo;
        } else {
            if (is_multisite() && !get_active_blog_for_user($user->ID) && !is_super_admin($user->ID)) {
                $redirect_to = user_admin_url();
            } elseif (is_multisite() && !$user->has_cap('read')) {
                $redirect_to = get_dashboard_url($user->ID);
            } elseif (!$user->has_cap('edit_posts')) {
                $redirect_to = $user->has_cap('read') ? admin_url('profile.php') : home_url();
            } else {
                $redirect_to = admin_url();
            }
        }

        update_user_meta($user->ID, '_fls_login_facebook', $userData['email']);

        return apply_filters('login_redirect', $redirect_to, $intentRedirectTo, $user);
    }

    private function handleLinkedInConfirm($data)
    {
        $state = Arr::get($data, 'state');

        // Timing safe, and spent immediately so the callback cannot be replayed.
        $stateValid = AuthService::verifyStateToken($state);
        AuthService::clearStateToken();

        if (!$stateValid) {
            return new \WP_Error('state_mismatch', __('Sorry! we could not authenticate you via LinkedIn', 'fluent-security'));
        }

        $token = LinkedInAuthService::getTokenByCode(Arr::get($data, 'code'));

        if (is_wp_error($token)) {
            return $token;
        }

        $userData = LinkedInAuthService::getDataByAccessToken($token);

        if (is_wp_error($userData)) {
            return $userData;
        }

        if (is_user_logged_in()) {
            $existingUser = get_user_by('ID', get_current_user_id());
            if ($existingUser->user_email !== $userData['email']) {
                return new \WP_Error('email_mismatch', __('Your LinkedIn email address does not match with your current account email address. Please use the same email address', 'fluent-security'));
            }
        }

        if (empty($userData['email']) || !is_email($userData['email'])) {
            return new \WP_Error('email_error', __('Sorry! we could not find your valid email from LinkedIn API', 'fluent-security'));
        }

        $existingUser = get_user_by('email', $userData['email']);
        if ($existingUser) {
            if ($redirectUrl = AuthService::getSocialTwoFaRedirect($existingUser)) {
                wp_redirect($redirectUrl);
                exit();
            }
        }

        $user = AuthService::doUserAuth($userData, 'linkedin');

        if (is_wp_error($user)) {
            return $user;
        }

        $intentRedirectTo = AuthService::getIntentRedirect();
        if ($intentRedirectTo) {
            $redirect_to = $intentRedirectTo;
        } else {
            if (is_multisite() && !get_active_blog_for_user($user->ID) && !is_super_admin($user->ID)) {
                $redirect_to = user_admin_url();
            } elseif (is_multisite() && !$user->has_cap('read')) {
                $redirect_to = get_dashboard_url($user->ID);
            } elseif (!$user->has_cap('edit_posts')) {
                $redirect_to = $user->has_cap('read') ? admin_url('profile.php') : home_url();
            } else {
                $redirect_to = admin_url();
            }
        }

        update_user_meta($user->ID, '_fls_login_linkedin', $userData['email']);

        return apply_filters('login_redirect', $redirect_to, $intentRedirectTo, $user);
    }

    public function pushLoginWithButtons()
    {
        if (!$this->isEnabled()) {
            return '';
        }

        if ($this->redirectIntent) {
            $redirect_to = $this->redirectIntent;
        } else if (isset($_REQUEST['redirect_to']) && is_string($_REQUEST['redirect_to'])) {
            $redirect_to = $_REQUEST['redirect_to'];
        } else {
            $redirect_to = admin_url();
        }

        $redirect_to = apply_filters('fluent_auth/social_redirect_to', $redirect_to);


        $buttons = $this->getSocialAuthButtons($redirect_to, __('Login with', 'fluent-security'));

        if (!$this->isEnabled('google')) {
            unset($buttons['google']);
        }

        if (!$this->isEnabled('github')) {
            unset($buttons['github']);
        }
        if (!$this->isEnabled('facebook')) {
            unset($buttons['facebook']);
        }
        if (!$this->isEnabled('linkedin')) {
            unset($buttons['linkedin']);
        }

        $this->loadButtons($buttons);
        $this->loadJs('loginform');
        $this->loadCss();
    }

    public function getSocialAuthButtons($redirect_to, $buttonText)
    {
        return [
            'google'   => [
                'link_class'    => 'fs_auth_btn fs_auth_google',
                'icon'          => '<svg xmlns="http://www.w3.org/2000/svg"  viewBox="0 0 48 48" width="24px" height="24px"><path fill="#FFC107" d="M43.611,20.083H42V20H24v8h11.303c-1.649,4.657-6.08,8-11.303,8c-6.627,0-12-5.373-12-12c0-6.627,5.373-12,12-12c3.059,0,5.842,1.154,7.961,3.039l5.657-5.657C34.046,6.053,29.268,4,24,4C12.955,4,4,12.955,4,24c0,11.045,8.955,20,20,20c11.045,0,20-8.955,20-20C44,22.659,43.862,21.35,43.611,20.083z"/><path fill="#FF3D00" d="M6.306,14.691l6.571,4.819C14.655,15.108,18.961,12,24,12c3.059,0,5.842,1.154,7.961,3.039l5.657-5.657C34.046,6.053,29.268,4,24,4C16.318,4,9.656,8.337,6.306,14.691z"/><path fill="#4CAF50" d="M24,44c5.166,0,9.86-1.977,13.409-5.192l-6.19-5.238C29.211,35.091,26.715,36,24,36c-5.202,0-9.619-3.317-11.283-7.946l-6.522,5.025C9.505,39.556,16.227,44,24,44z"/><path fill="#1976D2" d="M43.611,20.083H42V20H24v8h11.303c-0.792,2.237-2.231,4.166-4.087,5.571c0.001-0.001,0.002-0.001,0.003-0.002l6.19,5.238C36.971,39.205,44,34,44,24C44,22.659,43.862,21.35,43.611,20.083z"/></svg>',
                // @translators: %s is replaced with Login with or Signup with
                'title'         => \sprintf(__('%s Google', 'fluent-security'), $buttonText),
                'url'           => add_query_arg([
                    'fs_auth'            => 'google',
                    'fs_type'            => 'redirect',
                    'intent_redirect_to' => urlencode($redirect_to)
                ], wp_login_url()),
                'wrapper_class' => 'fs_auth_google_wrapper'
            ],
            'github'   => [
                'link_class' => 'fs_auth_btn fs_auth_github',
                'icon'       => '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" role="img" aria-labelledby="ahu5wq2nrtsicu3szbxaract8as7mhww" aria-hidden="true" class="crayons-icon"><title id="ahu5wq2nrtsicu3szbxaract8as7mhww">github</title><path d="M12 2C6.475 2 2 6.475 2 12a9.994 9.994 0 006.838 9.488c.5.087.687-.213.687-.476 0-.237-.013-1.024-.013-1.862-2.512.463-3.162-.612-3.362-1.175-.113-.288-.6-1.175-1.025-1.413-.35-.187-.85-.65-.013-.662.788-.013 1.35.725 1.538 1.025.9 1.512 2.338 1.087 2.912.825.088-.65.35-1.087.638-1.337-2.225-.25-4.55-1.113-4.55-4.938 0-1.088.387-1.987 1.025-2.688-.1-.25-.45-1.275.1-2.65 0 0 .837-.262 2.75 1.026a9.28 9.28 0 012.5-.338c.85 0 1.7.112 2.5.337 1.912-1.3 2.75-1.024 2.75-1.024.55 1.375.2 2.4.1 2.65.637.7 1.025 1.587 1.025 2.687 0 3.838-2.337 4.688-4.562 4.938.362.312.675.912.675 1.85 0 1.337-.013 2.412-.013 2.75 0 .262.188.574.688.474A10.016 10.016 0 0022 12c0-5.525-4.475-10-10-10z"></path></svg>',
                // @translators: %s is replaced with Login with or Signup with
                'title'      => \sprintf(__('%s Github', 'fluent-security'), $buttonText),
                'url'        => add_query_arg([
                    'fs_auth'            => 'github',
                    'fs_type'            => 'redirect',
                    'intent_redirect_to' => urlencode($redirect_to)
                ], wp_login_url())
            ],
            'facebook' => [
                'link_class' => 'fs_auth_btn fs_auth_facebook',
                'icon'       => '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="#4267B2"><path d="M22.675 0h-21.35c-.732 0-1.325.593-1.325 1.325v21.351c0 .731.593 1.324 1.325 1.324h11.495v-9.294h-3.128v-3.622h3.128v-2.671c0-3.1 1.893-4.788 4.659-4.788 1.325 0 2.463.099 2.795.143v3.24l-1.918.001c-1.504 0-1.795.715-1.795 1.763v2.313h3.587l-.467 3.622h-3.12v9.293h6.116c.73 0 1.323-.593 1.323-1.325v-21.35c0-.732-.593-1.325-1.325-1.325z"/></svg>',
                // @translators: %s is replaced with Login with or Signup with
                'title'      => \sprintf(__('%s Facebook', 'fluent-security'), $buttonText),
                'url'        => add_query_arg([
                    'fs_auth'            => 'facebook',
                    'fs_type'            => 'redirect',
                    'intent_redirect_to' => urlencode($redirect_to)
                ], wp_login_url())
            ],
            'linkedin' => [
                'link_class' => 'fs_auth_btn fs_auth_linkedin',
                'icon'       => '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="#ffffff"><path d="M20.447 20.452h-3.554v-5.569c0-1.328-.027-3.037-1.852-3.037-1.853 0-2.137 1.445-2.137 2.939v5.667H9.351V9h3.414v1.561h.046c.477-.9 1.637-1.85 3.37-1.85 3.601 0 4.267 2.37 4.267 5.455v6.286zM5.337 7.433c-1.144 0-2.063-.926-2.063-2.065 0-1.138.92-2.063 2.063-2.063 1.14 0 2.064.925 2.064 2.063 0 1.139-.925 2.065-2.064 2.065zm1.782 13.019H3.555V9h3.564v11.452zM22.225 0H1.771C.792 0 0 .774 0 1.729v20.542C0 23.227.792 24 1.771 24h20.451C23.2 24 24 23.227 24 22.271V1.729C24 .774 23.2 0 22.222 0h.003z"/></svg>',
                // @translators: %s is replaced with Login with or Signup with
                'title'      => \sprintf(__('%s LinkedIn', 'fluent-security'), $buttonText),
                'url'        => add_query_arg([
                    'fs_auth'            => 'linkedin',
                    'fs_type'            => 'redirect',
                    'intent_redirect_to' => urlencode($redirect_to)
                ], wp_login_url())
            ]
        ];
    }

    public function maybePushToCustomForm($html)
    {
        if (!$this->isEnabled()) {
            return $html;
        }

        ob_start();
        $this->pushLoginWithButtons();
        $newHtml = ob_get_clean();

        return $html . $newHtml;
    }

    public function pushRegisterWithButtons()
    {
        if (!$this->isEnabled()) {
            return '';
        }

        $this->initSignupButtonLoads('fm_login_with_wrap', 'none');

        $this->loadJs('registerform');
        $this->loadCss();
    }

    public function maybePushRegistrationField($html, $registrationFields = [], $attributes = [])
    {
        if (!$this->isEnabled()) {
            return $html;
        }

        $redirect = '';
        if (!empty($attributes['redirect_to']) && filter_var($attributes['redirect_to'], FILTER_VALIDATE_URL)) {
            $redirect = $attributes['redirect_to'];
        }

        ob_start();
        $this->initSignupButtonLoads('fm_signup_with_wrap', 'block', $redirect);
        $content = ob_get_clean();

        return $html . $content;
    }

    private function initSignupButtonLoads($selector = 'fm_signup_with_wrap', $display = 'block', $redirect = '')
    {
        // The filter has the last word, as it does for the login buttons.
        // The filter has the last word, as it does for the login buttons.
        $redirect = apply_filters('fluent_auth/social_redirect_to', $redirect ?: admin_url());

        $buttons = $this->getSocialAuthButtons($redirect, __('Signup with', 'fluent-security'));

        if (!$this->isEnabled('google')) {
            unset($buttons['google']);
        }

        if (!$this->isEnabled('github')) {
            unset($buttons['github']);
        }
        if (!$this->isEnabled('facebook')) {
            unset($buttons['facebook']);
        }
        if (!$this->isEnabled('linkedin')) {
            unset($buttons['linkedin']);
        }

        $this->loadButtons($buttons, $selector, $display);

        $this->loadCss();
    }

    private function loadButtons($buttons, $selector = 'fm_login_with_wrap', $display = 'none')
    {
        ?>
        <div style="display: <?php echo esc_attr($display); ?>;" id="<?php echo esc_attr($selector); ?>"
             class="fm_login_with">
            <?php $this->renderButtons($buttons); ?>
        </div>
        <?php
    }

    private function loadJs($selector)
    {
        ?>
        <script type="text/javascript">
            document.addEventListener("DOMContentLoaded", () => {
                document.getElementById('<?php echo esc_attr($selector); ?>').append(document.getElementById("fm_login_with_wrap"));
                document.getElementById("fm_login_with_wrap").style.display = "";
            });
        </script>
        <?php
    }

    public function loadCss()
    {
        if ($this->cssLoaded) {
            return false;
        }
        $this->cssLoaded = true;
        ?>
        <style>
            #login form p.submit {
                overflow: hidden;
            }

            .fm_login_with {
                display: block;
                width: 100%;
                overflow: hidden;
                border-top: 1px solid #c3c4c7;
                margin-top: 20px;
                padding-top: 20px;
                clear: both;
            }

            .fs_auth_btn {
                white-space: nowrap !important;
                flex-grow: 1 !important;
                background-color: #24292e;
                color: #fff;
                text-decoration: none !important;
                padding: 5px 10px;
                line-height: 1;
                vertical-align: top;
                display: flex;
                align-items: center;
                border-radius: 5px;
                justify-content: center;
                margin-bottom: 10px;
            }

            a.fs_auth_btn.fs_auth_google {
                color: #24292e;
                background: white;
                border: 1px solid #23292f;
            }

            .fs_auth_btn svg {
                margin-right: 5px;
            }

            .fs_auth_btn.fs_auth_github svg {
                fill: white;
            }

            .fs_auth_btn.fs_auth_github:hover {
                background: black;
                color: white;
            }

            .fs_auth_btn.fs_auth_google:hover {
                background: white;
                color: black;
            }

            .fs_auth_btn.fs_auth_facebook {
                background-color: #4267B2;
                color: white;
                border: 1px solid #4267B2;
            }

            .fs_auth_btn.fs_auth_facebook:hover {
                background-color: white;
                color: #365899;
            }

            .fs_auth_btn.fs_auth_facebook svg {
                fill: white !important;
            }

            .fs_auth_btn.fs_auth_facebook:hover svg {
                fill: #4267B2 !important;
            }

            .fs_auth_btn.fs_auth_linkedin {
                background-color: #0A66C2;
                color: white;
                border: 1px solid #0A66C2;
            }

            .fs_auth_btn.fs_auth_linkedin:hover {
                background-color: white;
                color: #0A66C2;
            }

            .fs_auth_btn.fs_auth_linkedin svg {
                fill: white !important;
            }

            .fs_auth_btn.fs_auth_linkedin:hover svg {
                fill: #0A66C2 !important;
            }

        </style>
        <?php
    }

    public function socialAuthShortcode($atts, $content = '')
    {
        if (is_user_logged_in()) {
            return '';
        }

        if (!$this->isEnabled()) {
            return '';
        }

        $data = shortcode_atts(array(
            'title'        => __('Login or Signup', 'fluent-security'),
            'title_prefix' => __('Connect with', 'fluent-security'),
            'redirect'     => ''
        ), $atts);

        if (empty($data['redirect'])) {
            $data['redirect'] = get_permalink();
        }

        $buttons = $this->getSocialAuthButtons($data['redirect'], $data['title_prefix']);

        if (!$this->isEnabled('google')) {
            unset($buttons['google']);
        }
        if (!$this->isEnabled('github')) {
            unset($buttons['github']);
        }
        if (!$this->isEnabled('facebook')) {
            unset($buttons['facebook']);
        }
        if (!$this->isEnabled('linkedin')) {
            unset($buttons['linkedin']);
        }

        if (empty($buttons)) {
            return '';
        }

        ob_start();

        ?>

        <div class="fm_login_wrapper">
            <?php if ($data['title']): ?>
                <h3><?php echo esc_html($data['title']); ?></h3>
            <?php endif; ?>
            <?php echo wp_kses_post($content); ?>
            <?php $this->renderButtons($buttons); ?>
        </div>

        <style>
            .fm_login_wrapper {
                padding: 20px;
                max-width: 600px !important;
                margin: 0 auto;
                text-align: center;
            }

            .fs_auth_btn {
                white-space: nowrap !important;
                flex-grow: 1 !important;
                background-color: #24292e;
                color: #fff;
                text-decoration: none;
                padding: 5px 10px;
                line-height: 1;
                vertical-align: top;
                display: flex;
                align-items: center;
                border-radius: 5px;
                justify-content: center;
                margin-bottom: 10px;
            }

            a.fs_auth_btn.fs_auth_google {
                color: #24292e;
                background: white;
                border: 1px solid #23292f;
            }

            .fs_auth_btn svg {
                margin-right: 5px;
            }

            .fs_auth_btn.fs_auth_github svg {
                fill: white;
            }

            .fs_auth_btn.fs_auth_github:hover {
                background: black;
                color: white;
            }

            .fs_auth_btn.fs_auth_google:hover {
                background: white;
                color: black;
            }

            .fs_buttons_wrap {
                display: flex;
            }

            .fs_buttons_wrap a {
                margin: 10px;
            }

            .fs_auth_btn.fs_auth_facebook {
                background-color: #4267B2;
                color: white;
            }

            .fs_auth_btn.fs_auth_facebook:hover {
                background-color: white;
                color: #365899;
            }

            .fs_auth_btn.fs_auth_facebook svg {
                fill: white !important;
            }

            .fs_auth_btn.fs_auth_facebook:hover svg {
                fill: #365899 !important;
            }

            .fs_auth_btn.fs_auth_linkedin {
                background-color: #0A66C2;
                color: white;
            }

            .fs_auth_btn.fs_auth_linkedin:hover {
                background-color: white;
                color: #0A66C2;
            }

            .fs_auth_btn.fs_auth_linkedin svg {
                fill: white !important;
            }

            .fs_auth_btn.fs_auth_linkedin:hover svg {
                fill: #0A66C2 !important;
            }

            @media only screen and (max-width: 600px) {
                .fs_buttons_wrap {
                    display: flex;
                    flex-wrap: wrap;
                    flex-direction: column;
                }
            }
        </style>

        <?php

        return ob_get_clean();
    }

    private function renderButtons($buttons)
    {
        ?>
        <div class="fm_buttons_wrap">
            <?php foreach ($buttons as $buttonKey => $button): ?>
                <?php
                do_action('fluent_auth/social/rendering_button_' . $buttonKey, $button);
                $wrapperClass = Arr::get($button, 'wrapper_class');
                if ($wrapperClass) {
                    echo '<div class="' . esc_attr($wrapperClass) . '">';
                }
                ?>
                <a class="<?php echo esc_attr($button['link_class']); ?>" href="<?php echo esc_url($button['url']); ?>">
                    <?php echo Arr::get($button, 'icon'); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped  ?>
                    <?php echo esc_html($button['title']); ?>
                </a>
                <?php if ($wrapperClass) {
                    echo '</div>';
                } ?>
            <?php endforeach; ?>
        </div>
        <?php
    }

    public function isEnabled($module = '')
    {
        if (Helper::isNetworkMode() && !NetworkMode::sharesMainDomain(get_current_blog_id())) {
            return false;
        }

        $settings = Helper::getSocialAuthSettings('edit');

        if ($settings['enabled'] !== 'yes') {
            return false;
        }

        if ($module && $settings['enable_' . $module] !== 'yes') {
            return false;
        }

        return true;
    }

}
