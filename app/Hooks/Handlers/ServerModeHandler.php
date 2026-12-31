<?php

namespace FluentAuth\App\Hooks\Handlers;

use FluentAuth\App\Helpers\Arr;
use FluentAuth\App\Helpers\Helper;

class ServerModeHandler
{

    public function register()
    {
        if (!$this->isEnabled()) {
            return;
        }

        add_filter('fluent_security/app_vars', function ($vars) {
            if (Helper::canManageNetwork()) {
                $vars['has_server_mode'] = 'yes';
            }

            return $vars;
        });

        add_filter('fluent_auth/validated_redirect', [$this, 'trustChildSiteHosts'], 99, 2);

        add_action('init', [$this, 'maybeRemoteLoginInit'], 1);

        add_filter('login_redirect', [$this, 'maybeRemoteLoginRedirect'], 9999999, 3);

    }

    /**
     * A connected child site is somewhere this site may send a browser.
     *
     * The callback as well as the site: the sign in replies validate the URL
     * maybeRemoteLoginRedirect() hands them, and the two are entered separately.
     *
     * @param $validated string
     * @param $location string
     * @return string
     */
    public function trustChildSiteHosts($validated, $location)
    {
        $authSites = get_option('__fls_child_sites', []);
        if (empty($authSites) || !is_string($location)) {
            return $validated;
        }

        $locationSiteDomain = parse_url($location, PHP_URL_HOST);
        if (!$locationSiteDomain) {
            return $validated;
        }

        foreach ((array)$authSites as $authSite) {
            foreach (['site_url', 'callback_url'] as $key) {
                $childUrl = isset($authSite[$key]) ? $authSite[$key] : '';
                if ($childUrl && $locationSiteDomain === parse_url($childUrl, PHP_URL_HOST)) {
                    return $location;
                }
            }
        }

        return $validated;
    }

    public function maybeRemoteLoginInit()
    {
        if (isset($_REQUEST['fluent_client_id'])) {
            $clientId = sanitize_text_field($_REQUEST['fluent_client_id']);
            $authSites = get_option('__fls_child_sites', []);
            if (!isset($authSites[$clientId])) {
                return;
            }

            $currentUserId = get_current_user_id();
            if ($currentUserId) {
                $this->redirectToChildSite($authSites[$clientId], $currentUserId);
            } else {
                // set the cookie for 10 minutes
                setcookie('__fls_auth_client_id', $clientId, time() + 10 * 60, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true);
            }
        }
    }

    private function redirectToChildSite($siteConfig, $userId, $redirect = true)
    {
        $token = wp_generate_password(32, false) . '___' . $userId;
        update_user_meta($userId, '__flsc_temp_token', $token);
        /*
         * When it was minted, kept beside it rather than inside it: the child site sends the
         * token back exactly as it received it, so its shape is a protocol both ends agree
         * on and not somewhere to add a field.
         *
         * Without this the token had no expiry at all. It is spent on redemption, so one
         * that is never redeemed - a redirect somebody closed, a callback that failed - sat
         * in user meta indefinitely, still good. See SettingsController::validateChildSiteToken.
         */
        update_user_meta($userId, '__flsc_temp_token_at', time());
        // Only the child it was sent to may redeem it.
        update_user_meta($userId, '__flsc_temp_token_site', (string)Arr::get($siteConfig, 'site_id', ''));
        $tokenData = [
            'fluent_auth_token' => $token
        ];

        $redirectTo = add_query_arg($tokenData, $siteConfig['callback_url']);

        if ($redirect) {
            // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect
            wp_redirect($redirectTo);
            exit();
        }
        return $redirectTo;
    }

    public function maybeRemoteLoginRedirect($redirect_to, $intentRedirectTo, $user)
    {
        // Core runs login_redirect before it checks the result, so this is a WP_Error on a failed login.
        if (!$user instanceof \WP_User) {
            return $redirect_to;
        }

        // check cookie
        if (isset($_COOKIE['__fls_auth_client_id'])) {
            $clientId = sanitize_text_field($_COOKIE['__fls_auth_client_id']);
            $authSites = get_option('__fls_child_sites', []);
            if (!isset($authSites[$clientId])) {
                return $redirect_to;
            }

            // delete the cookie
            setcookie('__fls_auth_client_id', $clientId, time() - 99999, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true);

            $siteConfig = $authSites[$clientId];

            return $this->redirectToChildSite($siteConfig, $user->ID, false);
        }

        return $redirect_to;
    }

    public function isEnabled()
    {
        return defined('FLUENT_AUTH_SERVER_MODE') && FLUENT_AUTH_SERVER_MODE;
    }
}
