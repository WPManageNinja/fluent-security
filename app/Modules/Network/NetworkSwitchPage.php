<?php

namespace FluentAuth\App\Modules\Network;

use FluentAuth\App\Hooks\Handlers\AdminMenuHandler;

/**
 * The FluentAuth screen of Network Admin while every site still has its own setup.
 *
 * Plain WordPress markup: the app's screens all work on one site's data, and here there is
 * no such site yet.
 */
class NetworkSwitchPage
{
    const ACTION = 'fluent_auth_network_mode';

    /**
     * @return void
     */
    public function register()
    {
        add_action('network_admin_menu', [$this, 'addMenu']);
        add_action('network_admin_edit_' . self::ACTION, [$this, 'handle']);
    }

    /**
     * @return void
     */
    public function addMenu()
    {
        add_menu_page(
            __('FluentAuth Settings', 'fluent-security'),
            __('FluentAuth', 'fluent-security'),
            'manage_network_options',
            'fluent-auth',
            [$this, 'render'],
            AdminMenuHandler::getMenuIcon(),
            120
        );
    }

    /**
     * @return void
     */
    public function handle()
    {
        check_admin_referer(self::ACTION);

        if (!current_user_can('manage_network_options')) {
            wp_die(esc_html__('Sorry, you are not allowed to access this page.', 'fluent-security'), '', ['response' => 403]);
        }

        $switched = NetworkSwitch::run();

        if (is_wp_error($switched)) {
            wp_die(esc_html($switched->get_error_message()), '', ['response' => 500, 'back_link' => true]);
        }

        wp_safe_redirect(network_admin_url('admin.php?page=fluent-auth'));
        exit();
    }

    /**
     * @return void
     */
    public function render()
    {
        $ready = NetworkSwitch::check();
        $severalApps = NetworkSwitch::countPeopleWithSeveralApps();
        $settingsUrl = get_admin_url(get_main_site_id(), 'admin.php?page=fluent-auth#/settings');
        ?>
        <div class="wrap">
            <h1><?php esc_html_e('FluentAuth', 'fluent-security'); ?></h1>
            <div class="card" style="max-width: 720px;">
                <h2><?php esc_html_e('Use one login security setup for the whole network', 'fluent-security'); ?></h2>
                <p><?php esc_html_e('Your sites share their user accounts, but each site has its own FluentAuth settings. Somebody can sign in on the site with the weakest rules and then open the others.', 'fluent-security'); ?></p>
                <p><?php esc_html_e('With one setup, you set the rules here and they apply to every site.', 'fluent-security'); ?></p>

                <h3><?php esc_html_e('What changes', 'fluent-security'); ?></h3>
                <ul style="list-style: disc; padding-left: 20px;">
                    <li>
                        <?php esc_html_e('The settings of the main site apply to every site.', 'fluent-security'); ?>
                        <a href="<?php echo esc_url($settingsUrl); ?>"><?php esc_html_e('Check them first', 'fluent-security'); ?></a>
                    </li>
                    <li><?php esc_html_e('Only network admins can change login security. Site admins keep the login forms, the login page design and the login redirects of their site.', 'fluent-security'); ?></li>
                    <li><?php esc_html_e('Passkeys, authenticator apps and recovery codes from every site are kept.', 'fluent-security'); ?></li>
                    <?php if (NetworkSwitch::hasSeveralDomains()) : ?>
                        <li><?php esc_html_e('A passkey made on a site with its own domain or subdomain keeps working as the second step on that site only. On the other sites, its owner is asked for an authenticator app or a recovery code.', 'fluent-security'); ?></li>
                    <?php endif; ?>
                    <?php if (NetworkSwitch::hasForeignDomains()) : ?>
                        <li><?php esc_html_e('Social login works only on the main site\'s domain and its subdomains. Sites with another domain will not show it.', 'fluent-security'); ?></li>
                    <?php endif; ?>
                    <?php if ($severalApps) : ?>
                        <li>
                            <strong>
                                <?php
                                echo esc_html(sprintf(
                                    /* translators: %s: number of people */
                                    _n(
                                        '%s person has an authenticator app on more than one site. Only the one they used last will keep working.',
                                        '%s people have an authenticator app on more than one site. Only the one they used last will keep working.',
                                        $severalApps,
                                        'fluent-security'
                                    ),
                                    number_format_i18n($severalApps)
                                ));
                                ?>
                            </strong>
                        </li>
                    <?php endif; ?>
                    <li><?php esc_html_e('The logs of the other sites stay in the database, but you will not see them here.', 'fluent-security'); ?></li>
                </ul>

                <?php if (is_wp_error($ready)) : ?>
                    <div class="notice notice-error inline"><p><?php echo esc_html($ready->get_error_message()); ?></p></div>
                <?php else : ?>
                    <p><?php esc_html_e('There is no button to go back to separate setups.', 'fluent-security'); ?></p>
                    <form method="post" action="<?php echo esc_url(network_admin_url('edit.php?action=' . self::ACTION)); ?>">
                        <?php
                        wp_nonce_field(self::ACTION);
                        submit_button(__('Use one setup for all sites', 'fluent-security'));
                        ?>
                    </form>
                <?php endif; ?>
            </div>
        </div>
        <?php
    }
}
