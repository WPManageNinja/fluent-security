<?php

namespace FluentAuth\App\Hooks\Handlers;

use FluentAuth\App\Services\Turnstile;

/**
 * Puts the Turnstile widget on wp-login.php, on `wp_login_form()` and on WooCommerce's
 * My Account forms, and checks the token when those forms come back.
 *
 * FluentAuth's own shortcode forms do the same from CustomAuthHandler, where they are
 * built and answered.
 *
 * Each check runs only for the form it belongs to. `authenticate`, `lostpassword_post`
 * and `register_post` also fire for XML-RPC, Application Passwords, an administrator
 * sending a reset link from the Users screen, and other plugins' code - none of which
 * has a widget to answer.
 */
class TurnstileHandler
{
    public function register()
    {
        add_action('register_form', [$this, 'renderOnLoginPage']);
        add_action('register_post', [$this, 'checkRegistration'], 5, 3);

        // Before the passkey, magic link and social buttons, which start at 9.
        add_action('login_form', [$this, 'renderOnLoginPage'], 5);
        add_filter('login_form_middle', [$this, 'addToLoginForm'], 10, 2);
        add_action('lostpassword_form', [$this, 'renderOnLoginPage']);
        // After core checks the password at 20, so a pass there cannot override this.
        add_filter('authenticate', [$this, 'checkLogin'], 30, 1);
        // Before Wordfence, which redirects unknown accounts from this action at 1.
        add_action('lostpassword_post', [$this, 'checkLostPassword'], 0, 0);
        add_action('lost_password', [$this, 'explainLostPasswordRefusal'], 10, 1);

        add_action('woocommerce_login_form', [$this, 'renderOnWooForm']);
        add_action('woocommerce_register_form', [$this, 'renderOnWooForm']);
        add_action('woocommerce_lostpassword_form', [$this, 'renderOnWooForm']);
        add_action('wp_loaded', [$this, 'checkWooLostPassword'], 19);
        add_filter('woocommerce_process_login_errors', [$this, 'checkWooForm'], 10, 1);
        add_filter('woocommerce_process_registration_errors', [$this, 'checkWooForm'], 10, 1);
    }

    /**
     * The login, lost password and register screens of wp-login.php.
     *
     * @return void
     */
    public function renderOnLoginPage()
    {
        if (!did_action('login_init')) {
            return;
        }

        $place = current_action() === 'register_form' ? Turnstile::SIGNUP : Turnstile::LOGIN;

        $widget = Turnstile::widget($place);

        if (!$widget) {
            return;
        }

        /*
         * Turnstile is never narrower than 300px and this box has 270px inside it, so the
         * widget is drawn at 90%.
         */
        echo '<style>.login form .fls_turnstile { transform: scale(0.9); transform-origin: 0 0; height: 58px; }</style>';
        echo $widget; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
    }

    /**
     * `wp_login_form()`, and the login shortcode, which is built the same way.
     *
     * @param string $html
     * @param array $args
     * @return string
     */
    public function addToLoginForm($html, $args = [])
    {
        return $html . Turnstile::widget(Turnstile::LOGIN);
    }

    /**
     * Any password post to wp-login.php, whatever its `action`. Core sends
     * `entered_recovery_mode`, and any action a plugin registers, to the same login code,
     * so asking for `login_form_login` let a bot post a password past the widget.
     *
     * @param \WP_User|\WP_Error|null $user
     * @return \WP_User|\WP_Error|null
     */
    public function checkLogin($user)
    {
        if (!did_action('login_init') || empty($_POST['log'])) {
            return $user;
        }

        $result = Turnstile::check(Turnstile::LOGIN);

        if (is_wp_error($result)) {
            return new \WP_Error($result->get_error_code(), $this->withErrorPrefix($result));
        }

        return $user;
    }

    /**
     * Sends a refused reset back to the form rather than adding an error to it. WordPress has
     * already added its own for an unknown email, and that would tell which accounts exist.
     *
     * @return void
     */
    public function checkLostPassword()
    {
        if (!did_action('login_form_lostpassword') && !did_action('login_form_retrievepassword')) {
            return;
        }

        if (is_wp_error(Turnstile::check(Turnstile::LOGIN))) {
            wp_safe_redirect(add_query_arg('fls_turnstile', 'failed', network_site_url('wp-login.php?action=lostpassword', 'login')));
            exit;
        }
    }

    /**
     * @param \WP_Error $errors
     * @return void
     */
    public function explainLostPasswordRefusal($errors)
    {
        if (isset($_GET['fls_turnstile']) && $errors instanceof \WP_Error) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            $refusal = Turnstile::refusal();
            $errors->add($refusal->get_error_code(), $this->withErrorPrefix($refusal));
        }
    }

    /**
     * Before WooCommerce handles the form at 20, not on `lostpassword_post`: Wordfence
     * redirects unknown accounts from there, so only a real account would see the refusal.
     *
     * @return void
     */
    public function checkWooLostPassword()
    {
        // WooCommerce's new password form sends the first field without the second.
        if (!isset($_POST['wc_reset_password'], $_POST['user_login']) || !function_exists('wc_add_notice')) { // phpcs:ignore WordPress.Security.NonceVerification.Missing
            return;
        }

        $result = Turnstile::check(Turnstile::WOO);

        if (is_wp_error($result)) {
            wc_add_notice($result->get_error_message(), 'error');
            unset($_POST['wc_reset_password']);
        }
    }

    /**
     * wp-login.php registration, with or without the secure signup form.
     *
     * The secure form's second post carries the emailed code instead, and the code is
     * what proves that one. Skipped only while that form is on: without it a bot could
     * post a made-up hash and WordPress would create the account.
     *
     * @param string $login
     * @param string $email
     * @param \WP_Error $errors
     * @return void
     */
    public function checkRegistration($login, $email, $errors)
    {
        if (!did_action('login_form_register')) {
            return;
        }

        if (!empty($_POST['_email_verification_hash']) && (new LoginCustomizerHandler())->isSecureSignupForm()) {
            return;
        }

        $result = Turnstile::check(Turnstile::SIGNUP);

        if (is_wp_error($result)) {
            $errors->add($result->get_error_code(), $this->withErrorPrefix($result));
        }
    }

    /**
     * @return void
     */
    public function renderOnWooForm()
    {
        echo Turnstile::widget(Turnstile::WOO); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
    }

    /**
     * WooCommerce adds its own "Error:" in front of the message.
     *
     * @param \WP_Error $errors
     * @return \WP_Error
     */
    public function checkWooForm($errors)
    {
        $result = Turnstile::check(Turnstile::WOO);

        if (is_wp_error($result) && $errors instanceof \WP_Error) {
            $errors->add($result->get_error_code(), $result->get_error_message());
        }

        return $errors;
    }

    /**
     * @param \WP_Error $error
     * @return string
     */
    private function withErrorPrefix($error)
    {
        return '<strong>' . esc_html__('Error:', 'fluent-security') . '</strong> ' . esc_html($error->get_error_message());
    }
}
