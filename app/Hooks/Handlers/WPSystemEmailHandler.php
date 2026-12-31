<?php

namespace FluentAuth\App\Hooks\Handlers;

use FluentAuth\App\Helpers\Arr;
use FluentAuth\App\Helpers\Helper;
use FluentAuth\App\Services\BuiltInEmails;
use FluentAuth\App\Services\Libs\Emogrifier\Emogrifier;
use FluentAuth\App\Services\SmartCodeParser;
use FluentAuth\App\Services\SystemEmailService;

class WPSystemEmailHandler
{

    private $tempEmailSubjectForEmailChange = '';

    public function register()
    {
        add_filter('fluent_auth/parse_smartcode', function ($code, $user) {
            return (new SmartCodeParser())->parse($code, $user);
        }, 10, 2);

        add_filter('wp_new_user_notification_email', [$this, 'maybeAlterUserRegistrationEmail'], 99, 3);
        add_filter('retrieve_password_notification_email', [$this, 'maybeAlterPasswordResetEmail'], 99, 4);
        add_filter('new_user_email_content', [$this, 'maybeAlterEmailChangeNotificationEmailToUser'], 99, 2);

        add_filter('email_change_email', [$this, 'maybeAlterEmailChangedEmailToUser'], 99, 3);

        add_filter('wp_new_user_notification_email_admin', [$this, 'maybeAlterUserRegistrationEmailToAdmin'], 99, 3);
        add_filter('wp_password_change_notification_email', [$this, 'maybeAlterPasswordChangeEmailToAdmin'], 99, 3);

        add_action('fluent_auth/after_creating_user', [$this, 'maybeSendCustomizedEmailOnFluentAuthSignup'], 10, 1);


        /*
         * Core has no wp_send_* filter for the admin's password change notice,
         * so the only way to silence it is to take the action off. WooCommerce's
         * My Account reset calls the function itself and has its own filter for it.
         */
        add_action('init', function () {
            $setting = SystemEmailService::getEmailSettingsByType('password_change_to_admin');
            if ($setting && Arr::get($setting, 'status', '') === 'disabled') {
                remove_action('after_password_reset', 'wp_password_change_notification');
                add_filter('woocommerce_disable_password_change_notification', '__return_true');
            }
        }, 9);

        /*
         * If we want to disable the email to admin when a new user is registered
         */
        add_filter('wp_send_new_user_notification_to_admin', function ($status, $user) {
            $setting = SystemEmailService::getEmailSettingsByType('user_registration_to_admin');
            if ($setting && Arr::get($setting, 'status', '') === 'disabled') {
                return false;
            }

            return $status;
        }, 10, 2);

    }

    public function maybeAlterPasswordResetEmail($defaults, $key, $user_login, $user_data)
    {
        $setting = SystemEmailService::getEmailSettingsByType('password_reset_to_user');

        if (!$setting || Arr::get($setting, 'status', '') !== 'active') {
            return $defaults;
        }

        $user_data->_password_reset_key_ = $key;

        // Let's change these now
        $email = Arr::get($setting, 'email', []);

        $defaults['subject'] = (new SmartCodeParser())->parseSubject(Arr::get($email, 'subject', $defaults['subject']), $user_data);

        $defaults['message'] = $this->withHtmlTemplate($this->parseCode(Arr::get($email, 'body', $defaults['message']), $user_data), null, $user_data);

        $defaults['headers'] = $this->getEmailHeaders($defaults['headers']);

        return $defaults;
    }

    public function maybeAlterUserRegistrationEmail($defaults, $user, $blogname)
    {
        $setting = SystemEmailService::getEmailSettingsByType('user_registration_to_user');

        if (!$setting || Arr::get($setting, 'status', '') !== 'active') {
            return $defaults;
        }

        $welcome = SystemEmailService::getEmailSettingsByType('fluent_auth_welcome_email_to_user');

        if (Arr::get($welcome, 'status', '') === 'active' && $this->choseOwnPassword($user)) {
            $setting = $welcome;
        } else {
            $key = get_password_reset_key($user);
            if (is_wp_error($key)) {
                return $defaults;
            }
            $user->_password_reset_key_ = $key;
        }

        // Let's change these now
        $email = Arr::get($setting, 'email', []);
        $defaults['subject'] = $this->parseSubjectForCore(Arr::get($email, 'subject', $defaults['subject']), $user);
        $defaults['message'] = $this->withHtmlTemplate($this->parseCode(Arr::get($email, 'body', $defaults['message']), $user), null, $user);

        $defaults['headers'] = $this->getEmailHeaders($defaults['headers']);

        return $defaults;
    }

    public function maybeAlterEmailChangeNotificationEmailToUser($emailBody, $newEmail)
    {
        $wpUser = wp_get_current_user();
        $setting = SystemEmailService::getEmailSettingsByType('email_change_notification_to_user');

        if (!$setting || Arr::get($setting, 'status', '') !== 'active') {
            return $emailBody;
        }

        // Let's change these now
        $email = Arr::get($setting, 'email', []);

        // Templates saved from the old picker hold this code without the "user." prefix.
        $email = str_replace('{{new_changing_email_id}}', '{{user.new_changing_email_id}}', $email);

        $emailSubject = (new SmartCodeParser())->parseSubject(Arr::get($email, 'subject', ''), $wpUser);
        $newEmailBody = $this->withHtmlTemplate($this->parseCode(Arr::get($email, 'body', ''), $wpUser), null, $wpUser);

        if (!$emailBody) {
            return $emailBody;
        }

        $this->tempEmailSubjectForEmailChange = $emailSubject;

        // we have to hook into wp_mail and alter the subject and headers and after done, we have to remove the hook
        add_filter('wp_mail', [$this, 'alterEmailChangeNotificationEmailSubjectHeader'], 99, 1);

        return $newEmailBody;
    }

    public function maybeAlterEmailChangedEmailToUser($defaults, $oldUserData, $updatedUserData)
    {
        $setting = SystemEmailService::getEmailSettingsByType('email_change_notification_after_confimation');

        if (!$setting || Arr::get($setting, 'status', '') !== 'active') {
            return $defaults;
        }

        $userObj = new \WP_User($oldUserData['ID']);

        // @phpstan-ignore property.notFound
        $userObj->_previous_email_address_ = $oldUserData['user_email'];

        // Let's change these now
        $email = Arr::get($setting, 'email', []);

        $defaults['subject'] = $this->parseSubjectForCore(Arr::get($email, 'subject', $defaults['subject']), $userObj);

        $defaults['message'] = $this->withHtmlTemplate($this->parseCode(Arr::get($email, 'body', $defaults['message']), $userObj), null, $userObj);

        $defaults['headers'] = $this->getEmailHeaders($defaults['headers']);

        return $defaults;
    }

    public function maybeAlterUserRegistrationEmailToAdmin($defaults, $userObj, $blogname)
    {
        $setting = SystemEmailService::getEmailSettingsByType('user_registration_to_admin');

        if (!$setting || Arr::get($setting, 'status', '') !== 'active') {
            return $defaults;
        }

        // Let's change these now
        $email = Arr::get($setting, 'email', []);
        $defaults['subject'] = $this->parseSubjectForCore(Arr::get($email, 'subject', $defaults['subject']), $userObj);
        $defaults['message'] = $this->withHtmlTemplate($this->parseCode(Arr::get($email, 'body', $defaults['message']), $userObj), null, $userObj);

        $defaults['headers'] = $this->getEmailHeaders($defaults['headers']);

        return $defaults;
    }

    public function maybeAlterPasswordChangeEmailToAdmin($defaults, $userObj, $blogname)
    {
        $setting = SystemEmailService::getEmailSettingsByType('password_change_to_admin');

        if (!$setting || Arr::get($setting, 'status', '') !== 'active') {
            return $defaults;
        }

        // Let's change these now
        $email = Arr::get($setting, 'email', []);

        $defaults['subject'] = $this->parseSubjectForCore(Arr::get($email, 'subject', $defaults['subject']), $userObj);

        $defaults['message'] = $this->withHtmlTemplate($this->parseCode(Arr::get($email, 'body', $defaults['message']), $userObj), null, $userObj);

        $defaults['headers'] = $this->getEmailHeaders($defaults['headers']);

        return $defaults;
    }

    public function alterEmailChangeNotificationEmailSubjectHeader($atts)
    {
        if (!$this->tempEmailSubjectForEmailChange) {
            return $atts;
        }

        $atts['subject'] = $this->tempEmailSubjectForEmailChange;

        $atts['headers'] = $this->getEmailHeaders($atts['headers']);

        $this->tempEmailSubjectForEmailChange = '';
        remove_filter('wp_mail', [$this, 'alterEmailChangeNotificationEmailSubjectHeader'], 99);

        return $atts;

    }

    public function maybeSendCustomizedEmailOnFluentAuthSignup($userId)
    {
        $setting = SystemEmailService::getEmailSettingsByType('fluent_auth_welcome_email_to_user');

        $status = Arr::get($setting, 'status', '');

        $email = Arr::get($setting, 'email', []);

        if ($status === 'system') {
            $registration = SystemEmailService::getEmailSettingsByType('user_registration_to_user');
            if (Arr::get($registration, 'status', '') !== 'active') {
                return; // WordPress sends its own Login Details email.
            }

            /*
             * The customized registration email is a "set your password" email, and this
             * person just chose one, so it is held back. Holding it back used to leave them
             * with no email at all; the default welcome text goes instead.
             */
            $email = BuiltInEmails::welcomeDefault();
        }

        // We will just disable the welcome email by WP
        add_filter('wp_send_new_user_notification_to_user', '__return_false', 99);

        if ($status == 'disabled') {
            return; // it's disabled. We don't have to do anything here.
        }

        $userObj = get_user_by('ID', $userId);
        $subject = (new SmartCodeParser())->parseSubject(Arr::get($email, 'subject', ''), $userObj);
        $emailBody = Arr::get($email, 'body', '');
        if (!$subject || !$emailBody) {
            return;
        }
        $emailBody = $this->withHtmlTemplate($this->parseCode($emailBody, $userObj), null, $userObj);
        $headers = $this->getEmailHeaders([]);

        $to = $userObj->user_email;

        // wp_mail() splits on commas, so these would let a display name add a recipient.
        $name = trim(str_replace([',', ';', '<', '>', '"', "\r", "\n"], '', (string)$userObj->display_name));

        if ($name) {
            $to = $name . ' <' . $userObj->user_email . '>';
        }

        wp_mail($to, $subject, $emailBody, $headers);
    }

    /**
     * Whether the new user picked their own password, so a welcome email fits better
     * than a "set your password" one.
     *
     * WordPress, Woo and FluentCRM mark a generated password with default_password_nag.
     * Users → Add New does not, but there an admin is signed in making someone else's
     * account, and that person never saw the password either.
     */
    protected function choseOwnPassword($user)
    {
        if (get_user_meta($user->ID, 'default_password_nag', true)) {
            return false;
        }

        $creatorId = get_current_user_id();

        return !$creatorId || $creatorId === (int)$user->ID;
    }

    protected function parseCode($code, $wpUser)
    {
        return (new SmartCodeParser())->parse($code, $wpUser);
    }

    /**
     * Core runs these subjects through sprintf() with the site title afterwards, so a
     * percent sign in a name or a site title has to survive as a literal.
     *
     * @param string $subject
     * @param \WP_User $user
     * @return string
     */
    private function parseSubjectForCore($subject, $user)
    {
        return str_replace('%', '%%', (new SmartCodeParser())->parseSubject($subject, $user));
    }

    protected function withHtmlTemplate($body, $footer = null, $wpUser = null)
    {
        return SystemEmailService::withHtmlTemplate($body, $footer, $wpUser);
    }

    protected function getEmailHeaders($defaulHeaders = [])
    {
        return SystemEmailService::getEmailHeaders($defaulHeaders);
    }
}
