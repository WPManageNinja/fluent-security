<?php

namespace FluentAuth\App\Services\TwoFa;

use FluentAuth\App\Helpers\Arr;
use FluentAuth\App\Helpers\Helper;

/**
 * A code from an authenticator app.
 *
 * This proves a device, which neither a mailbox nor an identity provider ever does, so
 * once a user has enrolled it is asked for however they signed in - by password, by
 * magic link or through Google. That is the whole point of registering it: it is the
 * one factor that a compromised inbox does not hand over. See AuthFactor.
 *
 * The secret lives in user meta rather than on the pending login row, so unlike an
 * emailed code there is nothing to issue at login time and nothing to send.
 */
class TotpTwoFaMethod extends BaseTwoFaMethod
{
    /**
     * Recovery codes live on the account rather than here - see RecoveryCodes. They
     * used to be part of this method's own record, which is why a user with only
     * passkeys had nothing to fall back on.
     */
    const RECOVERY_CODE_COUNT = RecoveryCodes::CODE_COUNT;

    public function getKey()
    {
        return 'totp';
    }

    public function getTitle()
    {
        return __('Authenticator App', 'fluent-security');
    }

    public function getSatisfiedFactor()
    {
        return AuthFactor::DEVICE;
    }

    public function getHandoffText()
    {
        return __('Enter the code from your authenticator app to finish signing in.', 'fluent-security');
    }

    public function getLoginMedia()
    {
        return 'two_factor_totp';
    }

    /**
     * Only for users who have actually enrolled.
     *
     * @param $user \WP_User
     * @return bool
     */
    /**
     * Registered, whatever the login flow would currently do with it.
     *
     * @param $user \WP_User|int
     * @return bool
     */
    public function isEnrolledForUser($user)
    {
        return self::isEnrolled($user);
    }

    public function isAvailableForUser($user)
    {
        return self::isAllowedForUser($user) && self::isEnrolled($user);
    }

    /**
     * Whether this user may set up an authenticator app at all.
     *
     * Separate from isAvailableForUser because enrollment has to be offered before
     * there is anything to be available - the profile screen asks this one.
     *
     * @param $user \WP_User|int
     * @return bool
     */
    /**
     * Whether this method is in force for anybody at all.
     *
     * The site-wide half of isAllowedForUser, without a user to measure against. Asked
     * by screens that report on second factors rather than apply them - the enrollment
     * list has nothing to list if no method is live.
     *
     * @return bool
     */
    public function isSwitchedOn()
    {
        return Helper::getSetting('totp_2fa') === 'yes';
    }

    /** Requiring a factor grants the app - see isAllowedForUser(). */
    public function isGrantedByRequirement()
    {
        return true;
    }

    public function isPermittedForUser($user)
    {
        return (bool)apply_filters('fluent_auth/totp_enabled', true, $user);
    }

    public static function isEnabledForAnyRole()
    {
        if (Helper::getSetting('totp_2fa') !== 'yes') {
            return false;
        }

        return (bool)self::getAllowedRoles();
    }

    /**
     * The roles that may set one up: those picked for it, and those that must hold a second
     * factor, because requiring one grants the app - see isAllowedForUser().
     *
     * @return string[]
     */
    public static function getAllowedRoles()
    {
        return array_filter(array_merge((array)Helper::getSetting('totp_2fa_roles'), DeviceRequirement::getRequiredRoles()));
    }

    public static function isAllowedForUser($user)
    {
        $user = self::resolveUser($user);

        if (!$user) {
            return false;
        }

        /*
         * Asked before anything else now, so that it vetoes both routes below. A site
         * that says this user may not have an authenticator app means it whether the app
         * was offered to them or demanded of them.
         */
        if (!apply_filters('fluent_auth/totp_enabled', true, $user)) {
            return false;
        }

        /*
         * The switch first, and that ordering is the whole rule. A method the site has
         * turned off is off for everybody, requirement included - "require a second
         * factor" cannot conjure a method nobody enabled, and a site with all three
         * switches down has no second factor at all rather than a hidden one. That is
         * what DeviceRequirement::isEnforceable() reads, and why a requirement standing
         * over no enabled method stops being a requirement.
         */
        if (Helper::getSetting('totp_2fa') !== 'yes') {
            return false;
        }

        /*
         * Switched on, though, and requiring a second factor grants it. An owner who
         * says "these roles must hold one" has already said those roles may set one up;
         * making them tick the allow list as well is how the requirement ends up
         * standing over a role that has no way to satisfy it - which is a locked out
         * user, and was one, before this line existed.
         */
        if (DeviceRequirement::isRequiredForUser($user)) {
            return true;
        }

        $roles = Helper::getSetting('totp_2fa_roles');

        /*
         * Naming the roles is how the method is turned on, so naming none turns it off.
         *
         * The other reading - that an empty list means every role - makes the switch
         * above enough to hand an authenticator app to every subscriber on the site the
         * moment it is flipped, which is not something to arrive at by leaving a field
         * alone. It is also the same shape as the required list underneath it, which has
         * always meant nobody when empty.
         */
        if (!$roles || !is_array($roles)) {
            return false;
        }

        return (bool)array_intersect($roles, array_values($user->roles));
    }

    /**
     * Whether this user has to have one before they can use the admin area.
     *
     * A role can only be required if it is also allowed, so that a policy can never
     * demand something the same screen refuses to let the user set up.
     *
     * @param $user \WP_User|int
     * @return bool
     */
    public static function isRequiredForUser($user)
    {
        $user = self::resolveUser($user);

        if (!$user || !self::isAllowedForUser($user)) {
            return false;
        }

        $roles = Helper::getSetting('totp_required_roles');

        if (!$roles || !is_array($roles)) {
            return false;
        }

        return (bool)array_intersect($roles, array_values($user->roles));
    }

    /**
     * @param $user \WP_User|int
     * @return \WP_User|false
     */
    private static function resolveUser($user)
    {
        if ($user instanceof \WP_User) {
            return $user;
        }

        if (!is_numeric($user)) {
            return false;
        }

        $user = get_user_by('ID', (int)$user);

        return $user instanceof \WP_User ? $user : false;
    }

    /**
     * Nothing to prepare: the proof is generated on the user's own device, and the
     * secret it comes from was agreed at enrollment.
     *
     * @param $user \WP_User
     * @return array
     */
    public function prepareChallenge($user)
    {
        return [
            'columns' => [],
            'secret'  => null
        ];
    }

    /**
     * @param $user \WP_User
     * @param $logHash object
     * @param $request array
     * @return bool|\WP_Error
     */
    public function verifyProof($user, $logHash, $request)
    {
        $submitted = sanitize_text_field((string)Arr::get($request, 'login_passcode'));
        $normalised = strtoupper(preg_replace('/[^A-Za-z0-9]/', '', $submitted));

        if ($normalised === '') {
            return new \WP_Error(
                'invalid_code',
                __('Please enter the code from your authenticator app.', 'fluent-security')
            );
        }

        $secret = self::getSecret($user);

        if (!$secret) {
            return new \WP_Error(
                'totp_not_enrolled',
                __('That way of signing in is not available for your account.', 'fluent-security')
            );
        }

        // A recovery code is longer than a generated one, which is what tells them apart.
        if (RecoveryCodes::looksLikeCode($normalised)) {
            return RecoveryCodes::consume($user, $normalised);
        }

        $counter = TotpProvider::verify($secret, $normalised, self::getLastCounter($user));

        if ($counter === false) {
            return false;
        }

        /*
         * Spend the step before reporting success. A code stays valid for its whole
         * drift window, so without this the same one works again for up to a minute and
         * a half - long enough for anyone who watched it being typed.
         */
        $row = FactorStore::firstForUser($user, FactorStore::TYPE_TOTP, FactorStore::STATUS_ACTIVE);

        return $row && FactorStore::spendCounter($row->id, $counter);
    }

    public function renderForm($data = [])
    {
        $redirectTo = Arr::get($data, 'redirect_to');

        if ($redirectTo) {
            $redirectTo = esc_url_raw($redirectTo);
        }

        ob_start();
        ?>
        <form
            style="margin-top: 20px;margin-left: 0;padding: 26px 24px 34px;font-weight: 400;overflow: hidden;background: #fff;border: 1px solid #c3c4c7;box-shadow: 0 1px 3px rgb(0 0 0 / 4%);"
            class="fls_2fs" id="fls_2fa_form">
            <input type="hidden" name="login_hash" value="<?php echo esc_attr(Arr::get($data, 'login_hash')); ?>"/>
            <input type="hidden" name="redirect_to" value="<?php echo esc_attr($redirectTo); ?>"/>
            <div class="user-pass-wrap">
                <p style="margin-bottom: 20px;"><?php esc_html_e('Open your authenticator app and enter the current code for this site.', 'fluent-security'); ?></p>
                <label for="login_passcode"><?php esc_html_e('Authentication Code', 'fluent-security'); ?></label>
                <div class="wp-pwd">
                    <input style="font-size: 14px;letter-spacing: 2px;"
                           placeholder="<?php esc_attr_e('Login Code', 'fluent-security'); ?>"
                           type="text"
                           inputmode="numeric"
                           autocomplete="one-time-code"
                           autofocus
                           name="login_passcode" id="login_passcode" class="input" size="20"/>
                </div>
                <p style="margin: 12px 0 20px;font-size: 12px;color: #646970;">
                    <?php esc_html_e('Lost your device? Enter one of your recovery codes instead.', 'fluent-security'); ?>
                </p>
                <div>
                    <button
                        style="display: block; cursor: pointer; width: 100%;border: 1px solid #2271b1;background: #2271b1;color: #fff;text-decoration: none;text-shadow: none;min-height: 32px;line-height: 2.30769231;padding: 4px 12px;font-size: 13px;border-radius: 3px;"
                        id="fls_2fa_confirm" type="submit">
                        <?php esc_html_e('Login', 'fluent-security'); ?>
                    </button>
                </div>
            </div>
        </form>
        <?php

        return ob_get_clean();
    }

    /**
     * @param $user \WP_User|int
     * @return bool
     */
    public static function isEnrolled($user)
    {
        return (bool)self::getSecret($user);
    }

    /**
     * The confirmed secret, or an empty string if setup was never finished.
     *
     * A row that is still `pending` deliberately does not answer here. That distinction
     * is what keeps somebody who opened the setup page once and walked away from
     * counting as enrolled - and it is now a status the database can filter on rather
     * than the absence of a second meta key.
     *
     * @param $user \WP_User|int
     * @return string
     */
    public static function getSecret($user)
    {
        $row = FactorStore::firstForUser($user, FactorStore::TYPE_TOTP, FactorStore::STATUS_ACTIVE);

        /*
         * Nothing in the table, but this user may predate it. Moved on the way past
         * rather than left for the batch, because the alternative is not a lockout - it
         * is this account quietly ceasing to be asked for a second factor, which nobody
         * would report. The check costs one cached meta read and stops entirely once
         * the batch has confirmed there is nothing left to find.
         */
        if (!$row && FactorMigration::isPending()) {
            $userId = self::resolveUserId($user);

            if ($userId && FactorMigration::migrateUser($userId)) {
                $row = FactorStore::firstForUser($userId, FactorStore::TYPE_TOTP, FactorStore::STATUS_ACTIVE);
            }
        }

        if (!$row) {
            return '';
        }

        $secret = (string)$row->secret;

        return TotpProvider::isValidSecret($secret) ? $secret : '';
    }

    /**
     * Turns a proven pending secret into the live one.
     *
     * @param $user \WP_User|int
     * @param $secret string
     * @param $counter int the step the confirming code was generated for, spent so it
     *                     cannot immediately be replayed at the login form
     * @return bool
     */
    public static function activate($user, $secret, $counter = 0)
    {
        $userId = self::resolveUserId($user);

        if (!$userId || !TotpProvider::isValidSecret($secret)) {
            return false;
        }

        if (!FactorStore::ensureTable()) {
            return false;
        }

        /*
         * The live row is replaced rather than added to - an account has one
         * authenticator app, and a second would mean getSecret() answering with
         * whichever happened to be first. The pending row goes too, since this is what
         * it was waiting to become.
         */
        FactorStore::deleteForUser($userId, FactorStore::TYPE_TOTP, FactorStore::STATUS_ACTIVE);
        FactorStore::deleteForUser($userId, FactorStore::TYPE_TOTP, FactorStore::STATUS_PENDING);

        $stored = FactorStore::insert([
            'user_id' => $userId,
            'type'    => FactorStore::TYPE_TOTP,
            'status'  => FactorStore::STATUS_ACTIVE,
            'secret'  => $secret,
            'counter' => (int)$counter,
            'label'   => __('Authenticator app', 'fluent-security')
        ]);

        if (is_wp_error($stored)) {
            return false;
        }

        do_action('fluent_auth/totp_activated', $userId);

        return true;
    }

    /**
     * @param $user \WP_User|int
     * @return void
     */
    public static function disable($user)
    {
        $userId = self::resolveUserId($user);

        if (!$userId) {
            return;
        }

        FactorStore::deleteForUser($userId, FactorStore::TYPE_TOTP);

        /*
         * Recovery codes outlive this method only if something else can still use them.
         * Where the authenticator app was the account\'s only factor, codes left behind
         * would be a way in that nobody is watching and that the user believes they
         * turned off.
         */
        if (!PasskeyTwoFaMethod::isEnrolled($userId)) {
            RecoveryCodes::clear($userId);
        }

        do_action('fluent_auth/totp_disabled', $userId);
    }

    /**
     * The secret this signed-in session is setting up, generating one if it has just
     * started.
     *
     * A secret belongs to whoever was shown it - one session here, one login attempt in
     * createLoginSecret() - and never to the account. Somebody who only knows the
     * password can open a setup screen, read the key and walk away. If the account
     * holder were then handed the same key, both would hold the authenticator and
     * nothing would ever look wrong.
     *
     * @param $user \WP_User|int
     * @return string
     */
    public static function getOrCreatePendingSecret($user)
    {
        $pending = self::getPendingSecret($user);

        return $pending ? $pending : self::startSetup($user, self::sessionKey($user));
    }

    /**
     * @param $user \WP_User|int
     * @return string
     */
    public static function getPendingSecret($user)
    {
        return self::findSetup($user, self::sessionKey($user));
    }

    /**
     * A new secret for one login attempt.
     *
     * @param $user \WP_User|int
     * @param $loginHash string
     * @return string
     */
    public static function createLoginSecret($user, $loginHash)
    {
        return self::startSetup($user, self::loginKey($loginHash));
    }

    /**
     * @param $user \WP_User|int
     * @param $loginHash string
     * @return string empty once an app has been paired
     */
    public static function getLoginSecret($user, $loginHash)
    {
        return self::findSetup($user, self::loginKey($loginHash));
    }

    /**
     * Names one signed-in session of one user, for what only that session may see.
     *
     * @param $user \WP_User|int
     * @param $token string|null the current session when null
     * @return string
     */
    public static function sessionKey($user, $token = null)
    {
        $token = $token === null ? wp_get_session_token() : $token;

        return hash('sha256', 'session|' . self::resolveUserId($user) . '|' . $token);
    }

    private static function loginKey($loginHash)
    {
        return $loginHash ? hash('sha256', 'login|' . $loginHash) : '';
    }

    /**
     * Rows from 3.2.2 and earlier carry no key, so they are never found here. That is on
     * purpose: nobody can say who was shown them.
     *
     * @param $user \WP_User|int
     * @param $key string
     * @return string
     */
    private static function findSetup($user, $key)
    {
        $userId = self::resolveUserId($user);
        $row = $userId ? FactorStore::findByIdentifier(FactorStore::TYPE_TOTP, $key) : null;

        if (!$row || (int)$row->user_id !== $userId || $row->status !== FactorStore::STATUS_PENDING) {
            return '';
        }

        $secret = (string)$row->secret;

        return TotpProvider::isValidSecret($secret) ? $secret : '';
    }

    /**
     * @param $user \WP_User|int
     * @param $key string
     * @return string
     */
    private static function startSetup($user, $key)
    {
        $userId = self::resolveUserId($user);

        if (!$userId || !$key) {
            return '';
        }

        $secret = TotpProvider::generateSecret();

        if (!$secret || !FactorStore::ensureTable()) {
            return '';
        }

        /*
         * Another session's setup is left alone, or opening the profile on a phone would
         * end the one on the desktop. activate() clears them all. So is the active row:
         * an enrolled account can come back here to pair a replacement phone.
         */
        self::pendingRows($userId)->where('identifier', $key)->delete();
        self::pendingRows($userId)
            ->where('created_at', '<', date('Y-m-d H:i:s', current_time('timestamp') - DAY_IN_SECONDS))
            ->delete();

        $stored = FactorStore::insert([
            'user_id'    => $userId,
            'type'       => FactorStore::TYPE_TOTP,
            'status'     => FactorStore::STATUS_PENDING,
            'identifier' => $key,
            'secret'     => $secret
        ]);

        // Refused when the same page loaded twice at once and the other load was first.
        return is_wp_error($stored) ? self::findSetup($userId, $key) : $secret;
    }

    private static function pendingRows($userId)
    {
        return flsDb()->table('fls_auth_factors')
            ->where('user_id', $userId)
            ->where('type', FactorStore::TYPE_TOTP)
            ->where('status', FactorStore::STATUS_PENDING);
    }

    /**
     * When the authenticator app was paired, as a mysql datetime.
     *
     * @param $user \WP_User|int
     * @return string empty if it never was
     */
    public static function getActivatedAt($user)
    {
        $row = FactorStore::firstForUser($user, FactorStore::TYPE_TOTP, FactorStore::STATUS_ACTIVE);

        return $row ? (string)$row->created_at : '';
    }

    /**
     * Issues a fresh set of recovery codes.
     *
     * Kept here as well as on RecoveryCodes because the setup screen calls it by this
     * name, and because generating them is part of finishing an enrollment rather than
     * something a user does on its own.
     *
     * @param $user \WP_User|int
     * @return array the plaintext codes, to display once
     */
    public static function generateRecoveryCodes($user)
    {
        return RecoveryCodes::generate($user);
    }

    /**
     * @param $user \WP_User|int
     * @return int
     */
    public static function getRemainingRecoveryCount($user)
    {
        return RecoveryCodes::countRemaining($user);
    }

    /**
     * @param $user \WP_User|int
     * @return int
     */
    private static function getLastCounter($user)
    {
        $row = FactorStore::firstForUser($user, FactorStore::TYPE_TOTP, FactorStore::STATUS_ACTIVE);

        return $row ? (int)$row->counter : 0;
    }

    /**
     * @param $user \WP_User|int
     * @return int
     */
    private static function resolveUserId($user)
    {
        if ($user instanceof \WP_User) {
            return (int)$user->ID;
        }

        return is_numeric($user) ? (int)$user : 0;
    }
}
