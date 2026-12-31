<?php

namespace FluentAuth\App\Hooks\Handlers;

use FluentAuth\App\Helpers\Arr;
use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Modules\Network\NetworkMode;
use FluentAuth\App\Services\AuthService;
use FluentAuth\App\Services\LoginAssets;
use FluentAuth\App\Services\LoginBridge;
use FluentAuth\App\Services\TwoFa\AuthFactor;
use FluentAuth\App\Services\BuiltInEmails;
use FluentAuth\App\Services\SystemEmailService;
use FluentAuth\App\Services\Turnstile;

class CustomAuthHandler
{
    /**
     * The field types the signup form can render. A field of any other type given to
     * `fluent_auth/registration_form_fields` is left out of the form.
     *
     * Public so a plugin adding fields can ask before it relies on one: releases before
     * this constant existed render text, email and password only.
     */
    const SIGNUP_FIELD_TYPES = ['text', 'email', 'password', 'select'];

    public function register()
    {
        add_shortcode('fluent_auth_login', array($this, 'loginForm'));
        add_shortcode('fluent_auth_signup', array($this, 'registrationForm'));
        add_shortcode('fluent_auth', array($this, 'authForm'));
        add_shortcode('fluent_auth_reset_password', array($this, 'restPasswordForm'));
        add_shortcode('fluent_auth_magic_login', array($this, 'magicLoginForm'));

        /*
         * Alter Login And Logout Redirect URLs
         */
        add_filter('login_redirect', array($this, 'alterLoginRedirectUrl'), 999, 3);
        add_filter('logout_redirect', array($this, 'alterLogoutRedirectUrl'), 999, 3);

        add_action('wp_ajax_nopriv_fluent_auth_login', array($this, 'handleLoginAjax'));
        add_action('wp_ajax_nopriv_fluent_auth_signup', array($this, 'handleSignupAjax'));
        add_action('wp_ajax_nopriv_fluent_auth_rp', array($this, 'handlePasswordResentAjax'));
        add_action('fls_load_login_helper', array($this, 'loadAssets'));

        // After social callbacks and pending second factors, which run at priority 1.
        add_action('login_init', array($this, 'maybeRouteToLoginPage'), 5);
    }

    /**
     * For developers and hosts: return a full on-site URL from `fluent_auth/login_page_url`,
     * e.g. home_url('/sign-in/'), and a guest's plain visit to wp-login.php goes there,
     * logouts included. POSTs and requests with an action or other query keys (2FA, magic
     * links, password reset) stay with WordPress.
     *
     * - A safe `redirect_to` is appended to the URL. A `redirect_to` attribute on the
     *   page's shortcode overrides it.
     * - Links that WordPress prints still point at wp-login.php; filter `login_url` for those.
     * - A visitor sent back to wp-login.php within 15 seconds (a force-login plugin) gets
     *   WordPress's own form instead of a redirect loop.
     */
    public function maybeRouteToLoginPage()
    {
        if (is_user_logged_in() || Arr::get($_SERVER, 'REQUEST_METHOD') !== 'GET'
            || array_diff(array_keys($_GET), ['redirect_to', 'reauth', 'loggedout', 'wp_lang'])) {
            return;
        }

        $url = Helper::getValidatedRedirectUrl((string)apply_filters('fluent_auth/login_page_url', ''), '');
        if (!$url) {
            return;
        }

        // Back here within seconds of being sent to the page: something sent them back
        // (a force-login or members-only plugin). Show core's form instead of looping.
        if (!empty($_COOKIE['fls_login_routed'])) {
            return;
        }

        $redirect = Arr::get($_GET, 'redirect_to');
        $redirect = is_string($redirect) ? Helper::getValidatedRedirectUrl(esc_url_raw(wp_unslash($redirect)), '') : '';
        if ($redirect) {
            $url = add_query_arg('redirect_to', rawurlencode($redirect), $url);
        }

        if (!headers_sent()) {
            setcookie('fls_login_routed', '1', time() + 15, SITECOOKIEPATH, COOKIE_DOMAIN, is_ssl(), true);
        }

        nocache_headers();
        wp_safe_redirect($url);
        exit;
    }

    public function alterLoginRedirectUrl($redirect_to, $intentRedirectTo, $user)
    {
        if (is_wp_error($user)) {
            return $redirect_to;
        }

        /*
         * Where a logged-out visitor was headed - see MagicLoginHandler::rememberRedirect().
         * Anybody can put a link in front of them, so it only counts when it stays on a
         * host this site trusts. Otherwise it is dropped and the usual rules decide.
         */
        if (!empty($_COOKIE['_fls_redirect_to']) && is_string($_COOKIE['_fls_redirect_to'])) {
            $cookieRedirect = Helper::getValidatedRedirectUrl(sanitize_url(wp_unslash($_COOKIE['_fls_redirect_to'])), '');
            self::forgetRedirect();

            if ($cookieRedirect) {
                return $cookieRedirect;
            }
        }

        if (apply_filters('fluent_auth/respect_front_login_url', true) && strpos($redirect_to, '/wp-admin') === false) {
            // it's a frontend redirect url
        } else if ($url = $this->getDefaultLoginRedirectUrl($user)) {
            $redirect_to = $url;
        }

        return $redirect_to;
    }

    /**
     * Drops the `_fls_redirect_to` cookie once it has been read.
     *
     * @return void
     */
    private static function forgetRedirect()
    {
        unset($_COOKIE['_fls_redirect_to']);

        if (headers_sent()) {
            return;
        }

        setcookie('_fls_redirect_to', '', [
            'expires'  => time() - 3600,
            'path'     => COOKIEPATH,
            'domain'   => COOKIE_DOMAIN,
            'secure'   => is_ssl(),
            'httponly' => true,
            'samesite' => 'Lax'
        ]);
    }

    public function alterLogoutRedirectUrl($redirect_to, $intentRedirectTo, $user)
    {
        if (is_wp_error($user)) {
            return $redirect_to;
        }

        if ($url = $this->getDefaultLogoutRedirectUrl($user)) {
            return $url;
        }

        return $redirect_to;
    }

    /**
     * loginForm will generate html for login form
     * @param $attributes
     * @return string
     */
    public function loginForm($attributes, $headerContent = '')
    {
        if (!$this->isEnabled()) {
            return '';
        }

        if (get_current_user_id()) {
            $message = apply_filters('fluent_auth/already_logged_in_message',
                /* translators: %s: Site URL */
                sprintf(__('You are already logged in. <a href="%s">Go to Home Page</a>', 'fluent-security'), site_url())
            );

            if (!$message) {
                return '';
            }

            return '<p>' . $message . '</p>';
        }

        $this->loadAssets();
        $attributes = $this->getShortcodes($attributes);
        $this->handleAlreadyLoggedIn($attributes);

        $return = '<div id="fls_login_form" class="fls_login_wrapper">';

        if ($headerContent) {
            $return .= $headerContent;
        }

        $redirect = '';
        $requestedRedirectTo = '';

        if (!empty($attributes['redirect_to']) && filter_var($attributes['redirect_to'], FILTER_VALIDATE_URL)) {
            $redirect = $attributes['redirect_to'];
            $requestedRedirectTo = $redirect;
            add_filter('fluent_auth/social_redirect_to', function ($url) use ($redirect) {
                return $redirect;
            });
        }

        /*
         * Filter login form
         *
         * @since v1.0.0
         *
         * @param array $loginArgs
         */
        $loginArgs = apply_filters('fluent_auth/login_form_args', [
            'echo'              => false,
            'redirect'          => $redirect,
            'force_redirect_to' => $requestedRedirectTo,
            'remember'          => true,
            'value_remember'    => SessionLengthHandler::rememberByDefault(),
            'action_url'        => site_url('/')
        ]);

        $return .= $this->nativeLoginForm($loginArgs);

        if ($attributes['show-signup'] == 'true' && get_option('users_can_register')) {
            $return .= '<p style="text-align: center">'
                . __('Not registered?', 'fluent-security')
                . ' <a href="#" id="fls_show_signup">'
                . __('Create an Account', 'fluent-security')
                . '</a></p>';
        }

        if ($attributes['show-reset-password'] == 'true') {
            $return .= '<p style="text-align: center">'
                . __('Forgot your password?', 'fluent-security')
                . ' <a href="#" id="fls_show_reset_password">'
                . __('Reset Password', 'fluent-security')
                . '</a></p>';
        }

        $return .= '</div>';
        return $return;
    }

    /**
     * registrationForm method will generate html for sign up form
     * @param $attributes
     * @return string
     */
    public function registrationForm($attributes, $headerContent = '')
    {
        if (!$this->isEnabled()) {
            return '';
        }

        if (!get_option('users_can_register')) {
            /* translators: %s: Site URL */
            return '<p>' . sprintf(__('User registration is not enabled. <a href="%s">Go to Home Page</a>', 'fluent-security'), esc_url(site_url())) . '</p>';
        }

        if (get_current_user_id()) {
            $message = apply_filters('fluent_auth/already_logged_in_message',
                /* translators: %s: Site URL */
                sprintf(__('You are already logged in. <a href="%s">Go to Home Page</a>', 'fluent-security'), site_url())
            );
            return '<p>' . $message . '</p>';
        }

        $attributes = $this->getShortcodes($attributes);
        $this->handleAlreadyLoggedIn($attributes);

        $registrationFields = $this->getSignupFields();
        $hide = $attributes['hide'] == 'true' ? 'hide' : '';

        $this->loadAssets($hide);

        return $this->buildRegistrationForm($registrationFields, $hide, $attributes, $headerContent);
    }

    // This method `buildRegistrationForm` will generate html for sign up form
    private function buildRegistrationForm($registrationFields, $hide, $attributes, $headerContent = '')
    {

        $registrationForm = '<div class="fls_registration_wrapper ' . esc_attr($hide) . '">';

        if ($headerContent) {
            $registrationForm .= $headerContent;
        }

        $registrationForm .= '<form id="flsRegistrationForm" class="fls_registration_form" method="post" name="fls_registration_form"><div class="fls_registration_fields">';

        foreach ($registrationFields as $fieldName => $registrationField) {
            $registrationForm .= $this->renderField($fieldName, $registrationField);
        }

        $registrationForm .= '<input type="hidden" name="__redirect_to" value="' . esc_url($attributes['redirect_to']) . '">';
        $registrationForm .= '<input type="hidden" name="_fls_signup_nonce" value="' . wp_create_nonce('fluent_auth_signup_nonce') . '">';
        $registrationForm .= LoginBridge::markerFields();
        $registrationForm .= Turnstile::widget(Turnstile::SIGNUP);
        $registrationForm .= '<button type="submit" id="fls_submit">' . $this->submitBtnLoadingSvg() . '<span>' . __('Signup', 'fluent-security') . '</span></button>';

        $registrationForm .= '</div></form>';

        $registrationForm .= apply_filters('fluent_auth/after_registration_form_close', '', $registrationFields, $attributes);

        if ($hide) {
            $registrationForm .= '<p style="text-align: center">'
                . __('Already have an account?', 'fluent-security')
                . ' <a href="#" id="fls_show_login">'
                . __('Login', 'fluent-security')
                . '</a></p>';
        }

        $registrationForm .= '</div>';

        return $registrationForm;
    }

    public function restPasswordForm($attributes, $headerContent = '')
    {
        if (!$this->isEnabled()) {
            return '';
        }

        if (get_current_user_id()) {
            $message = apply_filters('fluent_auth/already_logged_in_message',
                /* translators: %s: Site URL */
                \sprintf(__('You are already logged in. <a href="%s">Go to Home Page</a>', 'fluent-security'), site_url())
            );
            return '<p>' . $message . '</p>';
        }

        $attributes = $this->getShortcodes($attributes);
        $this->handleAlreadyLoggedIn($attributes);

        $resetPasswordFields = static::resetPasswordFields();
        $hide = $attributes['hide'] == 'true' ? 'hide' : '';

        $this->loadAssets($hide);

        return $this->buildResetPassForm($resetPasswordFields, $hide, $attributes, $headerContent);
    }

    // This method `buildResetPassForm` will generate html for password reset form
    private function buildResetPassForm($resetPasswordFields, $hide, $attributes, $headerContent = '')
    {
        $resetPasswordForm = '<div class="fls_reset_pass_wrapper ' . $hide . '">';

        if ($headerContent) {
            $resetPasswordForm .= $headerContent;
        }

        $resetPasswordForm .= '<form id="flsResetPasswordForm" class="fls_reset_pass_form" method="post" name="fls_reset_pass_form">';

        foreach ($resetPasswordFields as $fieldName => $resetPasswordField) {
            $resetPasswordForm .= $this->renderField($fieldName, $resetPasswordField);
        }

        $resetPasswordForm .= '<input type="hidden" name="__redirect_to" value="' . esc_attr($attributes['redirect_to']) . '">';
        $resetPasswordForm .= '<input type="hidden" name="_fls_reset_pass_nonce" value="' . wp_create_nonce('fluent_auth_reset_pass_nonce') . '">';
        $resetPasswordForm .= LoginBridge::markerFields();
        $resetPasswordForm .= Turnstile::widget(Turnstile::LOGIN);
        $resetPasswordForm .= '<button type="submit" id="fls_reset_pass">' . $this->submitBtnLoadingSvg() . '<span>' . __('Reset Password', 'fluent-security') . '</span></button>';

        $resetPasswordForm .= '</form>';

        $resetPasswordForm .= '</div>';

        return $resetPasswordForm;
    }

    /**
     * authForm will render the login form html
     * @param $attributes
     * @return string
     */
    public function authForm($attributes)
    {
        if (!$this->isEnabled()) {
            return '';
        }

        if (get_current_user_id()) {
            $message = apply_filters('fluent_auth/already_logged_in_message',
                /* translators: %s: Site URL */
                sprintf(__('You are already logged in. <a href="%s">Go to Home Page</a>', 'fluent-security'), site_url())
            );
            return '<p>' . $message . '</p>';
        }
        $atts = $this->getShortcodes($attributes);

        $authForm = '<div class="fls_auth_wrapper">';

        // Never build shortcode text from redirect_to: with "self" it is the visitor's URL,
        // and a ] in it would let them run any shortcode on the site.
        $authForm .= $this->loginForm([
            'redirect_to'         => $atts['redirect_to'],
            'show-signup'         => 'true',
            'show-reset-password' => 'true',
        ]);

        if (get_option('users_can_register')) {
            $authForm .= $this->registrationForm(['redirect_to' => $atts['redirect_to'], 'hide' => 'true']);
        }

        $authForm .= $this->restPasswordForm(['redirect_to' => $atts['redirect_to'], 'hide' => 'true']);

        $authForm .= '</div>';

        return $authForm;
    }

    public function magicLoginForm($attributes, $content = '')
    {
        $magicHandler = new MagicLoginHandler();
        if (!$this->isEnabled() || !$magicHandler->isEnabled()) {
            return '';
        }

        if (get_current_user_id()) {
            $message = apply_filters('fluent_auth/already_logged_in_message',
                /* translators: %s: Site URL */
                sprintf(__('You are already logged in. <a href="%s">Go to Home Page</a>', 'fluent-security'), site_url())
            );
            return '<p>' . $message . '</p>';
        }

        $atts = $this->getShortcodes($attributes);

        $magicHandler->pushAssets();

        ob_start();
        ?>
        <div id="fls_magic_login">
            <div class="fls_magic_login_form fls_magic_login">
                <?php if ($content): ?>
                    <div class="fls_magic_content">
                        <?php echo wp_kses_post($content); ?>
                    </div>
                <?php endif; ?>
                <label for="fls_magic_logon">
                    <?php esc_html_e('Your Email/Username', 'fluent-security'); ?>
                </label>
                <input placeholder="<?php esc_attr_e('Your Email/Username', 'fluent-security'); ?>" id="fls_magic_logon"
                       class="fls_magic_input" type="text"/>
                <input id="fls_magic_logon_nonce" type="hidden"
                       value="<?php echo esc_attr(wp_create_nonce('fls_magic_logon_nonce')); ?>"/>
                <?php if (!empty($atts['redirect_to'])): ?>
                    <input type="hidden" value="<?php echo esc_url($atts['redirect_to']); ?>" name="redirect_to"/>
                <?php endif; ?>
                <div class="fls_magic_submit_wrapper">
                    <button class="button button-primary button-large" id="fls_magic_submit">
                        <?php esc_html_e('Continue', 'fluent-security'); ?>
                    </button>
                </div>
            </div>
        </div>
        <?php

        return ob_get_clean();
    }

    /**
     * renderField method will generate html for a field
     * @param $fieldName
     * @param $field
     * @return string
     */
    private function renderField($fieldName, $field)
    {
        $fieldType = Arr::get($field, 'type');
        $isRequired = Arr::get($field, 'required');
        $isRequired = $isRequired ? 'is-required' : '';

        $textTypes = ['text', 'email', 'password'];

        $html = '<div class="fls_field_group fls_field_' . $fieldName . '">';
        if ($label = Arr::get($field, 'label')) {
            $html .= '<div class="fls_field_label ' . $isRequired . '"><label for="' . Arr::get($field, 'id') . '">' . $label . '</label></div>';
        }

        if (in_array($fieldType, $textTypes)) {

            $inputAtts = array_filter([
                'type'        => esc_attr($fieldType),
                'id'          => esc_attr(Arr::get($field, 'id')),
                'placeholder' => esc_attr(Arr::get($field, 'placeholder')),
                'name'        => esc_attr($fieldName)
            ]);

            $atts = '';

            foreach ($inputAtts as $attKey => $att) {
                $atts .= $attKey . '="' . $att . '" ';
            }

            if (Arr::get($field, 'required')) {
                $atts .= 'required';
            }

            $html .= '<div class="fs_input_wrap"><input ' . $atts . '/></div>';
        } else if ($fieldType === 'select') {
            $html .= '<div class="fs_input_wrap">' . $this->renderSelect($fieldName, $field) . '</div>';
        } else {
            return '';
        }

        return $html . '</div>';
    }

    /**
     * A select takes `options` as value => label. The placeholder, if any, becomes an
     * empty first option, so a required select cannot be submitted untouched.
     *
     * @param $fieldName string
     * @param $field array
     * @return string
     */
    private function renderSelect($fieldName, $field)
    {
        $atts = 'id="' . esc_attr(Arr::get($field, 'id')) . '" name="' . esc_attr($fieldName) . '"';

        if (Arr::get($field, 'required')) {
            $atts .= ' required';
        }

        $options = '';

        if ($placeholder = Arr::get($field, 'placeholder')) {
            $options .= '<option value="" disabled selected>' . esc_html($placeholder) . '</option>';
        }

        foreach ((array)Arr::get($field, 'options', []) as $value => $label) {
            $options .= '<option value="' . esc_attr($value) . '">' . esc_html($label) . '</option>';
        }

        return '<select ' . $atts . '>' . $options . '</select>';
    }

    /**
     * getSignupFields method will return the list of fields that will be used for sign up form
     * @return mixed
     */
    public function getSignupFields()
    {
        /*
         * Filter signup form field
         *
         * @since v1.0.0
         *
         * @param array $fields Form fields
         */
        return apply_filters('fluent_auth/registration_form_fields', [
            'first_name' => [
                'required'    => true,
                'type'        => 'text',
                'label'       => __('First Name', 'fluent-security'),
                'id'          => 'fls_first_name',
                'placeholder' => __('First Name', 'fluent-security')
            ],
            'last_name'  => [
                'type'        => 'text',
                'label'       => __('Last Name', 'fluent-security'),
                'id'          => 'fls_last_name',
                'placeholder' => __('Last Name', 'fluent-security')
            ],
            'username'   => [
                'required'    => true,
                'type'        => 'text',
                'label'       => __('Username', 'fluent-security'),
                'id'          => 'fls_reg_username',
                'placeholder' => __('Username', 'fluent-security')
            ],
            'email'      => [
                'required'    => true,
                'type'        => 'email',
                'label'       => __('Email Address', 'fluent-security'),
                'id'          => 'fls_reg_email',
                'placeholder' => __('Your Email Address', 'fluent-security')
            ],
            'password'   => [
                'required'    => true,
                'type'        => 'password',
                'label'       => __('Password', 'fluent-security'),
                'id'          => 'fls_reg_password',
                'placeholder' => __('Password', 'fluent-security')
            ]
        ]);
    }

    public static function resetPasswordFields()
    {
        /*
         * Filter reset password form field
         *
         * @since v1.5.7
         *
         * @param array $fields Form fields
         */
        return apply_filters('fluent_auth/reset_password_form', [
            'user_login' => [
                'required'    => true,
                'type'        => 'text',
                'label'       => __('Email Address', 'fluent-security'),
                'id'          => 'fls_email',
                'placeholder' => __('Your Email Address', 'fluent-security')
            ]
        ]);
    }

    protected function submitBtnLoadingSvg()
    {
        $loadingIcon = '<svg version="1.1" class="fls_loading_svg" x="0px" y="0px" width="40px" height="20px" viewBox="0 0 50 50" style="enable-background:new 0 0 50 50;" xml:space="preserve">
            <path fill="currentColor" d="M43.935,25.145c0-10.318-8.364-18.683-18.683-18.683c-10.318,0-18.683,8.365-18.683,18.683h4.068c0-8.071,6.543-14.615,14.615-14.615c8.072,0,14.615,6.543,14.615,14.615H43.935z">
              <animateTransform attributeType="xml"
                attributeName="transform"
                type="rotate"
                from="0 25 25"
                to="360 25 25"
                dur="0.6s"
                repeatCount="indefinite"/>
              </path>
        </svg>';

        /*
         * Filter signup form loading icon
         *
         * @since v1.0.0
         *
         * @param string $loadingIcon this accepts html element
         */
        return apply_filters('fluent_auth/signup_loading_icon', $loadingIcon);
    }

    protected function getShortcodes($attributes)
    {
        /*
         * Filter shortcode behavior for agent
         *
         * @since v1.0.0
         *
         * @param array $shortCodeDefaults
         */
        $shortCodeDefaults = apply_filters('fluent_auth/auth_shortcode_defaults', [
            'auto-redirect'       => false,
            'redirect_to'         => '',
            'hide'                => false,
            'show-signup'         => false,
            'show-reset-password' => false,
        ]);

        $redirectTo = Arr::get($attributes, 'redirect_to');

        if ($redirectTo == 'self') {
            // REQUEST_URI already holds any home subdirectory, so it goes on the origin, not on
            // home_url(). A proxy that strips the subdirectory keeps the old home_url() form.
            $requestUri = Helper::encodeBrackets((string)Arr::get($_SERVER, 'REQUEST_URI'));
            $origin = self::siteOrigin();
            $homePath = rtrim((string)wp_parse_url(home_url(), PHP_URL_PATH), '/') . '/';
            $redirectTo = ($origin && strpos($requestUri, $homePath) === 0) ? $origin . $requestUri : home_url($requestUri);
            $attributes['redirect_to'] = $redirectTo;
        } else if ($redirectTo) {
            if (is_string($redirectTo) && strpos($redirectTo, '/') === 0 && strpos($redirectTo, '//') !== 0) {
                // Downstream auth flows expect an absolute URL. Keep root paths at the
                // site's origin, including its port, without prepending a home subdirectory.
                if ($origin = self::siteOrigin()) {
                    $redirectTo = $origin . $redirectTo;
                    $attributes['redirect_to'] = $redirectTo;
                }
            }

            // Validate URL
            if (!filter_var($redirectTo, FILTER_VALIDATE_URL)) {
                $attributes['redirect_to'] = '';
            }
        }

        return shortcode_atts($shortCodeDefaults, $attributes);
    }

    /**
     * The home URL's scheme, host and port, without any subdirectory.
     *
     * @return string
     */
    private static function siteOrigin()
    {
        $home = wp_parse_url(home_url());

        if (empty($home['scheme']) || empty($home['host'])) {
            return '';
        }

        return $home['scheme'] . '://' . $home['host'] . (isset($home['port']) ? ':' . $home['port'] : '');
    }

    protected function handleAlreadyLoggedIn($attributes)
    {
        if (get_current_user_id() && !wp_is_json_request() && is_singular()) {
            if ($attributes['auto-redirect'] === 'true') {
                $redirect = $attributes['redirect_to'];
                if (!$redirect) {
                    return;
                }

                ?>
                <script type="text/javascript">
                    document.addEventListener("DOMContentLoaded", function () {
                        var redirect = "<?php echo esc_url($redirect); ?>";
                        window.location.replace(redirect);
                    });
                </script>
                <?php
            }
            die();
        }
    }

    /**
     * @param $hide string kept for the signature this is hooked with; the wrapper's
     *                     hidden state is a class on the markup, not something the
     *                     script has ever read.
     * @return void
     */
    public function loadAssets($hide = '')
    {
        LoginAssets::enqueue();
    }

    /**
     * Whether the front end auth forms may render and their endpoints answer.
     *
     * Two ways to yes. The setting is the site's own - it governs whether an editor may
     * put `[fluent_auth_login]` on a page. A claim from LoginBridge is a plugin saying
     * this request belongs to an auth screen it has handed us, which is a different
     * question and was never the setting's to answer: read as one, it left
     * FluentCommunity's portal rendering a login form of its own while the rest of
     * FluentAuth went on decorating and gating it.
     *
     * @return bool
     */
    public function isEnabled()
    {
        $settings = Helper::getAuthFormsSettings();

        $enabled = Arr::get($settings, 'enabled') === 'yes' || LoginBridge::claimed();

        return (bool)apply_filters('fluent_auth/auth_forms_enabled', $enabled);
    }

    /**
     * @param $user \WP_User
     * @return false|string
     */
    public function getDefaultLoginRedirectUrl($user)
    {
        $settings = Helper::getAuthFormsSettings();

        if (Arr::get($settings, 'login_redirects') != 'yes') {
            return false;
        }

        $defaultLoginRedirect = Arr::get($settings, 'default_login_redirect', false);

        $rules = Arr::get($settings, 'redirect_rules', []);

        if (!$rules) {
            return $defaultLoginRedirect;
        }

        $caps = (array)$user->allcaps;
        $caps = array_filter(array_keys(array_filter($caps)));

        foreach ($rules as $rule) {
            $result = $this->isConditionsMatched((array)Arr::get($rule, 'conditions', []), $user, $caps);
            if ($result && !empty($rule['login'])) {
                return $rule['login'];
            }
        }

        return $defaultLoginRedirect;
    }

    /**
     * @param $user \WP_User
     * @return false|string
     */
    private function getDefaultLogoutRedirectUrl($user)
    {
        $settings = Helper::getAuthFormsSettings();
        if (Arr::get($settings, 'login_redirects') != 'yes') {
            return false;
        }

        $defaultLogoutRedirect = Arr::get($settings, 'default_logout_redirect');

        $rules = Arr::get($settings, 'redirect_rules', []);

        if (!$rules) {
            return $defaultLogoutRedirect;
        }

        $caps = (array)$user->allcaps;
        $caps = array_filter(array_keys(array_filter($caps)));

        foreach ($rules as $rule) {
            $result = $this->isConditionsMatched((array)Arr::get($rule, 'conditions', []), $user, $caps);
            if ($result && !empty($rule['logout'])) {
                return $rule['logout'];
            }
        }

        return $defaultLogoutRedirect;
    }

    /**
     * @param $conditions array
     * @param $user \WP_User
     * @param $caps array
     * @return boolean
     */
    private function isConditionsMatched($conditions, $user, $caps = [])
    {
        $isMatched = false;

        foreach ($conditions as $condition) {
            // A condition with nothing picked is skipped rather than failing the rule -
            // and rules saved before the screen always sent one have no `values` at all.
            $values = (array)Arr::get($condition, 'values', []);

            if (!$values) {
                continue;
            }

            $key = Arr::get($condition, 'condition');
            if ($key == 'user_role') {
                $isMatched = (bool)array_intersect($values, (array)$user->roles);
            } else if ($key == 'user_capability') {
                $isMatched = (bool)array_intersect($values, (array)$caps);
            }

            if (!$isMatched) {
                return false;
            }
        }

        return $isMatched;
    }

    /**
     * handleLogin method will perform login functionality and redirect
     */
    public function handleLoginAjax()
    {
        if (!$this->isEnabled()) {
            wp_send_json([
                'message' => __('Login is not enabled', 'fluent-security')
            ], 422);
        }

        $nonce = Arr::get($_REQUEST, '_nonce');

        if (!$nonce) {
            wp_send_json([
                'message' => __('This page has expired. Please reload it and try again.', 'fluent-security')
            ], 422);
        }

        if (!wp_verify_nonce(Arr::get($_REQUEST, '_nonce'), 'fsecurity_login_nonce')) {
            wp_send_json([
                'message' => __('This page has expired. Please reload it and try again.', 'fluent-security')
            ], 422);
        }

        $data = $_REQUEST;
        if (empty($_REQUEST['_is_fls_form'])) {
            wp_send_json([
                'message' => __('Invalid request', 'fluent-security')
            ], 422);
        }

        if (empty($data['pwd']) || empty($data['log'])) {
            wp_send_json([
                'message' => __('Please enter your email address and password.', 'fluent-security')
            ], 422);
        }

        $turnstile = Turnstile::check(Turnstile::LOGIN);

        if (is_wp_error($turnstile)) {
            wp_send_json([
                'message' => $turnstile->get_error_message()
            ], 422);
        }

        $redirectUrl = admin_url();
        if (isset($data['redirect_to']) && filter_var($data['redirect_to'], FILTER_VALIDATE_URL)) {
            $userRedirect = sanitize_url($data['redirect_to']);
            $redirectUrl = Helper::getValidatedRedirectUrl($userRedirect, $redirectUrl);
        }

        $isForced = false;
        if (!empty($data['force_redirect_to']) && filter_var($data['force_redirect_to'], FILTER_VALIDATE_URL)) {
            $redirectUrl = Helper::getValidatedRedirectUrl(sanitize_url($data['force_redirect_to']), $redirectUrl);
            $isForced = true;
        }

        if ($currentUserId = get_current_user_id()) { // user already logged in
            $user = get_user_by('ID', $currentUserId);
            if (!$isForced) {
                $redirectUrl = apply_filters('login_redirect', $redirectUrl, false, $user);
            }
            wp_send_json([
                'redirect' => Helper::getValidatedRedirectUrl($redirectUrl, admin_url())
            ], 200);
        }

        /*
         * An unknown account goes through wp_signon() like a real one. Answering it early
         * skipped the attempt limit and the IP rules, so a locked-out or blocked visitor
         * could still tell real accounts from unknown ones by the reply.
         */
        $user = wp_signon();

        // One reply for no such account and a wrong password, or the two tell an account apart.
        if (is_wp_error($user) && in_array($user->get_error_code(), ['invalid_username', 'invalid_email', 'incorrect_password'], true)) {
            wp_send_json([
                'message' => __('That email address and password do not match. Please try again.', 'fluent-security')
            ], 422);
        }

        if (is_wp_error($user)) {
            wp_send_json([
                'message' => $user->get_error_message()
            ], 422);
        }

        if (!$isForced) {
            $filteredRedirectUrl = apply_filters('login_redirect', $redirectUrl, false, $user);
            $filteredRedirectUrl = apply_filters('fluent_auth/login_redirect_url', $filteredRedirectUrl, $user, $_REQUEST);
        } else {
            $filteredRedirectUrl = $redirectUrl;
        }

        /*
         * login_helper.js assigns this straight to window.location, so this is where
         * wp-login.php would have called wp_safe_redirect(): any plugin may have had a say
         * in the filters above.
         */
        wp_send_json([
            'redirect' => Helper::getValidatedRedirectUrl($filteredRedirectUrl, admin_url())
        ], 200);
    }

    public function handleSignupAjax()
    {
        $signupEnabled = $this->isEnabled() && get_option('users_can_register');
        $signupEnabled = apply_filters('fluent_auth/signup_enabled', $signupEnabled);
        if (!$signupEnabled) {
            wp_send_json([
                'message' => __('User registration is not enabled', 'fluent-security')
            ], 422);
        }

        if (!wp_verify_nonce(Arr::get($_REQUEST, '_fls_signup_nonce'), 'fluent_auth_signup_nonce')) {
            wp_send_json([
                'message' => __('That form had been open too long. Please reload the page and try again.', 'fluent-security')
            ], 422);
        }

        /*
         * Filter user signup form data
         *
         * @since v1.0.0
         * @param array $formData
         */
        $formData = apply_filters('fluent_auth/signup_form_data', $_REQUEST);

        /*
         * Action before validate user signup
         *
         * @since v1.0.0
         * @param array $formData
         */
        do_action('fluent_auth/before_signup_validation', $formData);

        /*
         * The post that carries the emailed code is proven by the code, and its widget token
         * was spent on the first post. Only skipped where a code is actually asked for: with
         * verification filtered off, a made-up code field would otherwise create the account.
         */
        $isCodeStep = !empty($formData['_email_verification_token']) && apply_filters('fluent_auth/verify_signup_email', true, $formData);

        if (!$isCodeStep) {
            $turnstile = Turnstile::check(Turnstile::SIGNUP);

            if (is_wp_error($turnstile)) {
                wp_send_json([
                    'message' => $turnstile->get_error_message()
                ], 422);
            }
        }

        $errors = $this->validateSignUpData($formData);

        if ($errors) {
            wp_send_json([
                'message' => __('Some of the details are not right. Please check the form and try again.', 'fluent-security'),
                'errors'  => $errors
            ], 422);
        }

        /*
         * Action After validate user signup validation success
         *
         * @since v1.0.0
         * @param array $formData
         */
        do_action('fluent_auth/after_signup_validation', $formData);

        if (empty($formData['username'])) {
            $formData['username'] = sanitize_user($formData['email']);
        }

        $errors = AuthService::checkUserRegDataErrors($formData['username'], $formData['email'], [
            '__validated' => true
        ]);

        if ($errors->has_errors()) {
            wp_send_json([
                'message' => $errors->get_error_message()
            ], 422);
        }

        /*
         * Names are not policed for characters - O'Brien and Mary-Jane are names, and
         * WordPress itself only runs sanitize_text_field() over them. A link is the one
         * thing refused, because that is what a spam signup puts there.
         */
        $fullName = Arr::get($formData, 'first_name') . ' ' . Arr::get($formData, 'last_name');
        if (stripos($fullName, 'http') !== false) {
            wp_send_json([
                'message' => __('Please provide a valid name', 'fluent-security')
            ], 422);
        }

        if (apply_filters('fluent_auth/verify_signup_email', true, $formData)) {
            // Let's check for email verification token
            if (empty($formData['_email_verification_token'])) {
                $tokenHtml = $this->sendSignupEmailVerificationHtml($formData);
                wp_send_json([
                    'verifcation_html' => $tokenHtml
                ]);
            } else {
                $token = $formData['_email_verification_token'];
                $verificationHash = $formData['_email_verification_hash'];
                $isTokenValidated = AuthService::verifyTokenHash($verificationHash, $token, $formData['email']);

                if (is_wp_error($isTokenValidated)) {
                    wp_send_json([
                        'message' => $isTokenValidated->get_error_message()
                    ], 422);
                }

                // The mailbox has just been proven; the sign in that follows may rely on it.
                Helper::setSatisfiedFactors([AuthFactor::EMAIL]);
            }
        }

        $userRole = apply_filters('fluent_auth/signup_default_role', get_option('default_role'), $formData);
        do_action('fluent_auth/before_creating_user', $formData);

        $userId = AuthService::registerNewUser($formData['username'], $formData['email'], $formData['password'], [
            'role'        => $userRole,
            'first_name'  => Arr::get($formData, 'first_name'),
            'last_name'   => Arr::get($formData, 'last_name'),
            '__validated' => true
        ]);


        if (is_wp_error($userId)) {
            wp_send_json([
                'message' => $userId->get_error_message()
            ], 422);
        }

        $user = get_user_by('ID', $userId);
        $isAutoLogin = apply_filters('fluent_auth/auto_login_after_signup', true, $user)
            && apply_filters('fluent_auth/can_user_login', true, $user, '');
        $message = __('Your account has been created. You can sign in now.', 'fluent-security');

        $redirectUrl = false;
        if ($isAutoLogin) {
            $challengeUrl = $this->login($userId);

            if ($challengeUrl) {
                // Registered and signed in as far as the site allows - one step to go.
                $redirectUrl = $challengeUrl;
                $message = __('Please complete the second step to finish signing in.', 'fluent-security');
            } else {
                $redirectUrl = Arr::get($formData, 'redirect_to', admin_url());
                $redirectUrl = Helper::getValidatedRedirectUrl($redirectUrl, admin_url());
                $redirectUrl = apply_filters('login_redirect', $redirectUrl, false, $user);
                $redirectUrl = apply_filters('fluent_auth/login_redirect_url', $redirectUrl, $user, $formData);
                $message = __('Successfully registered to the site.', 'fluent-security');
            }
        }

        $response = [
            'message' => $message
        ];

        if ($redirectUrl) {
            $response['redirect'] = $redirectUrl;
        }

        /*
         * Filter for user signup complete message and redirect
         *
         * @since v1.0.0
         * @param array $response
         */
        $response = apply_filters('fluent_auth/signup_complete_response', $response, $user);

        // login_helper.js navigates to this by script; it is checked after the last filter.
        if (!empty($response['redirect'])) {
            $response['redirect'] = Helper::getValidatedRedirectUrl($response['redirect'], admin_url());
        }

        wp_send_json($response, 200);
    }

    public function handlePasswordResentAjax()
    {
        if (!$this->isEnabled()) {
            return false;
        }

        $data = $_REQUEST;

        $errors = new \WP_Error();

        if (!wp_verify_nonce(Arr::get($_REQUEST, '_fls_reset_pass_nonce'), 'fluent_auth_reset_pass_nonce')) {

            wp_send_json([
                'message' => __('That form had been open too long. Please reload the page and try again.', 'fluent-security')
            ], 422);

        }

        $turnstile = Turnstile::check(Turnstile::LOGIN);

        if (is_wp_error($turnstile)) {
            wp_send_json([
                'message' => $turnstile->get_error_message()
            ], 422);
        }

        $usernameOrEmail = trim(wp_unslash(Arr::get($data, 'user_login')));

        if (!$usernameOrEmail) {
            wp_send_json([
                'message' => __('Username or email is required', 'fluent-security')
            ], 422);
        }

        $user_data = get_user_by('email', $usernameOrEmail);

        if (!$user_data) {
            $user_data = get_user_by('login', $usernameOrEmail);
        }

        /*
         * Deliberately no early return for an unknown account. Bailing here both told an
         * attacker which usernames are real and skipped `lostpassword_errors`, which is
         * where the attempt limit lives - so probing for accounts was never rate limited.
         */
        $user_data = apply_filters('lostpassword_user_data', $user_data, $errors);

        /*
         * From here every outcome answers identically. Anything that varies with whether
         * the account exists, or is allowed to reset, hands out the same information the
         * early return used to.
         */
        $sentResponse = [
            'message' => __('Please check your email for the reset link', 'fluent-security')
        ];

        /*
         * Wordfence redirects an unknown account to wp-login.php from this action. The form
         * reads JSON, so a redirect would show nothing and give away that there is no account.
         */
        $answerInstead = function ($location) use ($errors, $user_data, $sentResponse) {
            $this->sendResetReply($errors, $user_data, $sentResponse);

            return $location;
        };

        add_filter('wp_redirect', $answerInstead, 1);
        do_action('lostpassword_post', $errors, $user_data);
        remove_filter('wp_redirect', $answerInstead, 1);

        $errors = apply_filters('lostpassword_errors', $errors, $user_data);

        // Being rate limited is about the requester, not the account, so it is safe to say.
        if ($errors->has_errors()) {
            wp_send_json([
                'message' => $errors->get_error_message()
            ], 422);
        }

        if (!$user_data) {
            wp_send_json($sentResponse);
        }

        if (is_multisite() && !is_user_member_of_blog($user_data->ID, get_current_blog_id())) {
            wp_send_json($sentResponse);
        }

        // Redefining user_login ensures we return the right case in the email.
        $user_login = $user_data->user_login;

        do_action('retrieve_password', $user_login);

        $allow = apply_filters('allow_password_reset', true, $user_data->ID);

        // Same reasoning: "not allowed for this user" confirms the user exists.
        if (!$allow || is_wp_error($allow)) {
            wp_send_json($sentResponse);
        }


        /*
         * Filter reset password link text
         *
         * @since v1.5.7
         * @param string $linkText
         */
        /* translators: %s: Site Name */
        $linkText = apply_filters("fluent_auth/reset_password_link", sprintf(__('Reset your password for %s', 'fluent-security'), get_bloginfo('name')));

        $resetKey = get_password_reset_key($user_data);

        /*
         * The key opens the account on every site of the network, so it only goes to the main
         * site's domain. WordPress does the same in its own reset email.
         */
        $loginUrl = wp_login_url();
        if (is_multisite() && !NetworkMode::isOnMainDomain($loginUrl)) {
            $loginUrl = network_site_url('wp-login.php', 'login');
        }

        $resetUrl = add_query_arg([
            'action' => 'rp',
            'key'    => $resetKey,
            'login'  => rawurlencode($user_data->user_login)
        ], $loginUrl);

        $resetLink = '<a href="' . esc_url($resetUrl) . '">' . esc_html($linkText) . '</a>';

        /*
         * Filter reset password email subject
         *
         * @since v1.5.7
         * @param string $mailSubject
         */
        /* translators: %s: Site Name */
        $mailSubject = apply_filters('fluent_auth/reset_password_mail_subject', sprintf(__('Reset your password for %s', 'fluent-security'), wp_specialchars_decode(get_bloginfo('name'), ENT_QUOTES)));

        $greetingName = $user_data->first_name ? $user_data->first_name : $user_data->display_name;

        /* translators: %s: User's first name, or display name when there is none */
        $message = '<p>' . \sprintf(__('Hi %s,', 'fluent-security'), esc_html($greetingName)) . '</p>' .
            '<p>' . __('Someone asked to reset the password for this account:', 'fluent-security') . '</p>' .
            /* translators: %s: User's Login */
            '<p>' . \sprintf(__('Username: %s', 'fluent-security'), $user_login) . '</p>' .
            \sprintf('<p>%s</p>', $resetLink) .
            '<p>' . \sprintf(__('If you did not request to reset your password, please ignore this email.', 'fluent-security')) . '</p>';

        /*
         * Filter reset password email body text
         *
         * @since v1.5.7
         * @param string $message
         * @param object $user
         * @param string $resetLink
         */
        $message = apply_filters('fluent_auth/reset_password_message', $message, $user_data, $resetLink);

        $data = [
            'body'        => $message,
            'pre_header'  => __('Reset your password', 'fluent-security'),
            'show_footer' => false
        ];

        $message = Helper::loadView('notification', $data);

        $defaults = array(
            'to'      => $user_data->user_email,
            'subject' => $mailSubject,
            'message' => $message,
            'headers' => SystemEmailService::getEmailHeaders()
        );

        $notification_email = apply_filters('retrieve_password_notification_email', $defaults, $resetKey, $user_login, $user_data);

        if (is_array($notification_email)) {
            // Force key order and merge defaults in case any value is missing in the filtered array.
            $notification_email = array_merge($defaults, $notification_email);
        } else {
            $notification_email = $defaults;
        }

        \wp_mail($user_data->user_email, $notification_email['subject'], $notification_email['message'], $notification_email['headers']);

        wp_send_json($sentResponse);
    }

    /**
     * Ends a reset request that another plugin tried to redirect.
     *
     * @param \WP_Error $errors
     * @param \WP_User|false $user_data
     * @param array $confirmation
     * @return void
     */
    private function sendResetReply($errors, $user_data, $confirmation)
    {
        $errors = apply_filters('lostpassword_errors', $errors, $user_data);

        if ($errors->has_errors()) {
            wp_send_json([
                'message' => $errors->get_error_message()
            ], 422);
        }

        wp_send_json($confirmation);
    }

    public function validateSignUpData($data)
    {
        $fields = $this->getSignupFields();

        $errors = [];

        foreach ($fields as $fieldName => $field) {
            if (!empty($field['required']) && empty($data[$fieldName])) {
                /* translators: %s: Form Field Label */
                $errors[$fieldName] = sprintf(__('%s is required', 'fluent-security'), esc_html($field['label']));
            }

            if ($field['type'] === 'email') {
                if (!is_email(Arr::get($data, $fieldName))) {
                    /* translators: %s: Form Field Label */
                    $errors[$fieldName] = sprintf(__('Provided %s is not a valid email', 'fluent-security'), esc_html(strtolower($field['label'])));
                }
            }

            if ($field['type'] === 'select' && !empty($data[$fieldName])) {
                $value = $data[$fieldName];
                $options = (array)Arr::get($field, 'options', []);
                if (!is_scalar($value) || !array_key_exists((string)$value, $options)) {
                    /* translators: %s: Form Field Label */
                    $errors[$fieldName] = sprintf(__('Please select a valid %s', 'fluent-security'), esc_html(strtolower($field['label'])));
                }
            }
        }

        if (isset($fields['password']) && apply_filters('fluent_auth/validate_password_length', true)) {
            $givenPassword = (string)Arr::get($data, 'password', '');
            if (empty($givenPassword) || strlen($givenPassword) < 6) {
                $errors['password'] = __('Password must be at least 6 characters long', 'fluent-security');
            }
        }

        return $errors;
    }

    /**
     * @param $userId int
     * @return string|false the URL of a second factor still owed, if there is one
     */
    public function login($userId)
    {
        /*
         * Action before login
         *
         * @since v1.0.0
         * @param integer $userId
         */
        do_action('fluent_auth/before_logging_in_user', $userId);

        /*
         * A brand new account can still owe a factor - the site may require one of every
         * account - and this path mints the cookie itself, so nothing on the
         * `authenticate` chain will ask on its behalf. See
         * TwoFaHandler::raiseChallengeForDirectLogin().
         */
        $user = get_user_by('ID', $userId);

        if ($user) {
            $challengeUrl = (new TwoFaHandler())->raiseChallengeForDirectLogin($user, null, true);

            if ($challengeUrl) {
                return $challengeUrl;
            }
        }

        /*
         * Ours, and said so before the cookie exists. Without this the account the site
         * just created reads in the log as an unexplained programmatic sign in by some
         * other plugin - see LoginSecurityHandler::noteDirectLogin().
         */
        LoginSecurityHandler::noteOwnLogin($userId);

        wp_clear_auth_cookie();
        wp_set_current_user($userId);
        wp_set_auth_cookie($userId, true, is_ssl());

        /*
         * The same announcement AuthService::makeLogin() makes, and for the same reason:
         * this is a completed sign in, and `wp_login` is how WordPress says so. Without
         * it the account the site had just created appeared in nobody's audit log - the
         * one hook that writes the success row never heard about it.
         */
        if ($user) {
            do_action('wp_login', $user->user_login, $user);
        }

        /*
         * Action after login
         *
         * @since v1.0.0
         * @param integer $userId
         */
        do_action('fluent_auth/after_logging_in_user', $userId);

        return false;
    }

    /**
     * The address being viewed, with the host taken from the site rather than the request.
     *
     * @return string
     */
    protected static function currentUrl()
    {
        $host = wp_parse_url(home_url(), PHP_URL_HOST);

        if (!$host) {
            return home_url('/');
        }

        $uri = isset($_SERVER['REQUEST_URI'])
            ? esc_url_raw(wp_unslash($_SERVER['REQUEST_URI']))
            : '/';

        if (strpos($uri, '/') !== 0) {
            $uri = '/' . $uri;
        }

        return set_url_scheme('http://' . $host . $uri);
    }

    protected function nativeLoginForm($args = array())
    {
        $defaults = array(
            'echo'           => true,
            /*
             * The host comes from the site's own address, not from the Host header, which
             * is the client's to set. Core's wp_login_form() reads HTTP_HOST here; on a
             * site that does not pin the header at the web server that puts whatever was
             * sent into the form's redirect_to. wp_safe_redirect() refuses it later, so
             * the visitor lands somewhere harmless either way - but the form should not be
             * quoting a stranger's hostname back at them in the first place.
             *
             * Assembled rather than passed to home_url(), which would prepend the path of
             * an install in a subdirectory to a REQUEST_URI that already carries it.
             */
            'redirect'       => self::currentUrl(),
            'form_id'        => 'loginform',
            'label_username' => __('Username or Email Address', 'fluent-security'),
            'label_password' => __('Password', 'fluent-security'),
            'label_remember' => __('Remember Me', 'fluent-security'),
            'label_log_in'   => __('Log In', 'fluent-security'),
            'id_username'    => 'user_login',
            'id_password'    => 'user_pass',
            'id_remember'    => 'rememberme',
            'id_submit'      => 'wp-submit',
            'remember'       => true,
            'value_username' => '',
            'value_remember' => false,
        );

        $args = wp_parse_args($args, apply_filters('login_form_defaults', $defaults));

        $login_form_top = apply_filters('login_form_top', '', $args) . LoginBridge::markerFields();

        $login_form_middle = apply_filters('login_form_middle', '', $args);

        $login_form_bottom = apply_filters('login_form_bottom', '', $args);

        $actionUrl = esc_url(site_url('wp-login.php', 'login_post'));

        if (isset($args['action_url'])) {
            $actionUrl = esc_url($args['action_url']);
        }

        if (!empty($args['force_redirect_to'])) {
            $login_form_top .= '<input type="hidden" name="force_redirect_to" value="' . esc_url(Helper::encodeBrackets($args['force_redirect_to'])) . '" />';
        }

        $form = \sprintf(
                '<form name="%1$s" id="%1$s" action="%2$s" method="post">',
                esc_attr($args['form_id']),
                $actionUrl
            ) .
            $login_form_top .
            \sprintf(
                '<p class="login-username">
				<label for="%1$s">%2$s</label>
				<input type="text" name="log" id="%1$s" autocomplete="username" class="input" value="%3$s" size="20" />
			</p>',
                esc_attr($args['id_username']),
                esc_html($args['label_username']),
                esc_attr($args['value_username'])
            ) .
            \sprintf(
                '<p class="login-password">
				<label for="%1$s">%2$s</label>
				<input type="password" name="pwd" id="%1$s" autocomplete="current-password" class="input" value="" size="20" />
			</p>',
                esc_attr($args['id_password']),
                esc_html($args['label_password'])
            ) .
            $login_form_middle .
            ($args['remember'] ?
                \sprintf(
                    '<p class="login-remember"><label><input name="rememberme" type="checkbox" id="%1$s" value="forever"%2$s /> %3$s</label></p>',
                    esc_attr($args['id_remember']),
                    ($args['value_remember'] ? ' checked="checked"' : ''),
                    esc_html($args['label_remember'])
                ) : ''
            ) .
            \sprintf(
                '<p class="login-submit">
				<input type="submit" name="wp-submit" id="%1$s" class="button button-primary" value="%2$s" />
				<input type="hidden" name="redirect_to" value="%3$s" />
			</p>',
                esc_attr($args['id_submit']),
                esc_attr($args['label_log_in']),
                esc_url(Helper::encodeBrackets($args['redirect']))
            ) .
            $login_form_bottom .
            '</form>';

        if ($args['echo']) {
            echo $form; // @phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
        } else {
            return $form;
        }
    }

    public function sendSignupEmailVerificationHtml($formData, $echo = false)
    {
        $verifcationCode = (string)random_int(100123, 900987);

        $ipAddress = Helper::getIp();

        $existingCount = flsDb()->table('fls_login_hashes')
            ->where('ip_address', $ipAddress)
            ->where('use_type', 'signup_verification')
            ->where('created_at', '>', date('Y-m-d H:i:s', Helper::currentTime('timestamp') - 60 * 60))
            ->count();

        if ($existingCount >= 5) {
            return __('Too many requests. Please try again later', 'fluent-security');
        }

        $hash = wp_hash_password($formData['email']) . time();
        $data = array(
            'login_hash'       => $hash,
            'status'           => 'issued',
            'ip_address'       => Helper::getIp(),
            'use_type'         => 'signup_verification',
            'two_fa_code_hash' => wp_hash_password($verifcationCode . '|' . strtolower(trim($formData['email']))),
            'valid_till'       => date('Y-m-d H:i:s', Helper::currentTime('timestamp') + 10 * 60),
            'created_at'       => Helper::currentTime('mysql'),
            'updated_at'       => Helper::currentTime('mysql')
        );

        flsDb()->table('fls_login_hashes')
            ->insert($data);

        $builtIn = BuiltInEmails::signupCode($formData, $verifcationCode);
        $mailSubject = $builtIn['subject'];
        $message = $builtIn['body'];

        $customSetting = SystemEmailService::getEmailSettingsByType('signup_verification_to_user');
        $customSubject = Arr::get($customSetting, 'email.subject');
        $customBody = Arr::get($customSetting, 'email.body');
        $useCustom = Arr::get($customSetting, 'status') === 'active'
            && is_string($customSubject) && trim($customSubject) !== ''
            && is_string($customBody)
            && (strpos($customBody, '{{signup.verification_code}}') !== false || strpos($customBody, '##signup.verification_code##') !== false);

        if ($useCustom) {
            $mailSubject = SystemEmailService::parseSignupEmail($customSubject, $formData, $verifcationCode);
            $message = SystemEmailService::parseSignupEmail($customBody, $formData, $verifcationCode, true);
        }

        $mailSubject = apply_filters('fluent_auth/signup_verification_mail_subject', $mailSubject);
        $message = apply_filters('fluent_auth/signup_verification_email_body', $message, $verifcationCode, $formData);

        $message = $useCustom ? SystemEmailService::withHtmlTemplate($message) : BuiltInEmails::signupLayout($message);
        $headers = SystemEmailService::getEmailHeaders();

        \wp_mail($formData['email'], $mailSubject, $message, $headers);

        if (!$echo) {
            ob_start();
        }
        ?>

        <div class="fls_signup_verification">
            <div class="fls_field_group fls_field_verification">
                <?php /* translators: %s: Email */ ?>
                <p class="fls_2fa_instruction"><?php echo esc_html(\sprintf(__('A verification code has been sent to %s. Please provide the code below: ', 'fluent-security'), $formData['email'])) ?></p>
                <input type="hidden" name="_email_verification_hash" value="<?php echo esc_attr($hash); ?>"/>
                <div class="fls_field_label is-required"><label
                        for="fls_field_verification"><?php esc_html_e('Verification Code', 'fluent-security'); ?></label>
                </div>
                <div class="fs_input_wrap">
                    <input type="text" id="fls_field_verification" class="input"
                           placeholder="<?php esc_attr_e('2FA Code', 'fluent-security'); ?>"
                           name="_email_verification_token"
                           required></div>
            </div>
            <p class="submit">
                <button type="submit" class="button button-primary" id="fls_verification_submit">
                    <svg version="1.1" class="fls_loading_svg" x="0px" y="0px" width="40px" height="20px"
                         viewBox="0 0 50 50" style="enable-background:new 0 0 50 50;display: none;"
                         xml:space="preserve">
                    <path fill="currentColor"
                          d="M43.935,25.145c0-10.318-8.364-18.683-18.683-18.683c-10.318,0-18.683,8.365-18.683,18.683h4.068c0-8.071,6.543-14.615,14.615-14.615c8.072,0,14.615,6.543,14.615,14.615H43.935z">
                        <animateTransform attributeType="xml" attributeName="transform" type="rotate" from="0 25 25"
                                          to="360 25 25" dur="0.6s" repeatCount="indefinite"></animateTransform>
                    </path>
                </svg>
                    <span><?php esc_html_e('Complete Signup', 'fluent-security'); ?></span>
                </button>
            </p>
        </div>
        <?php
        if (!$echo) {
            return ob_get_clean();
        }
        return '';
    }

}
