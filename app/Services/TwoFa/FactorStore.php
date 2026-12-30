<?php

namespace FluentAuth\App\Services\TwoFa;

use FluentAuth\App\Helpers\Helper;

/**
 * Every second factor a user holds, in one table.
 *
 * A passkey, an authenticator app and a recovery code are three different proofs, but
 * they are the same kind of record: something a user registered, that a login can ask
 * for, that can be spent or revoked, and that somebody eventually has to list. Keeping
 * them apart meant asking two different storage layers the same question and getting
 * answers that could not be combined - the enrollment screen counted authenticator apps
 * and silently ignored passkeys, because one lived in user meta and the other did not.
 *
 * What is shared gets a column; what belongs to one type goes in `meta` as JSON. The
 * split is not by whether a field is common but by whether it ever changes on its own:
 * `counter`, `status` and `last_used_at` are written during a login and must not be
 * part of a blob that a concurrent request could rewrite whole. Everything in `meta` -
 * a passkey's transports, its aaguid - is written once at registration and never again.
 *
 * How each type uses the columns:
 *
 *   passkey   identifier = credential id, secret = public key PEM, counter = signature
 *             counter, meta = algorithm, transports, aaguid, backup flag
 *   totp      identifier = null, secret = the base32 shared secret, counter = the last
 *             time step spent. A setup that was started but never confirmed is the same
 *             row with status `pending`, which is what keeps an abandoned one from
 *             counting as an enrollment. Its identifier says who was shown the secret:
 *             a hash of the session or the login attempt
 *   recovery  identifier = the code's hash, one row per code, status `used` once spent
 *
 * Only the authenticator app's secret is ever encrypted, and only when the site has a key
 * for it - see SecretCipher. The passkey column named `secret` holds a *public* key, which
 * is public by definition and has nothing to hide, and a recovery code is a one-way hash.
 * So this is the single seam where encryption happens: secrets are protected on the way
 * into insert() and revealed on the way out of every read, and nothing above this class
 * knows whether the row it is holding came back from ciphertext or not.
 *
 * A secret that cannot be decrypted comes back as an empty string with
 * `secret_unreadable` set on the row, rather than as a hard failure. That is deliberate:
 * an unreadable secret makes isEnrolled() false, which sends the user to re-pair their
 * phone instead of to a code prompt that can never be satisfied. A lost key costs
 * everybody an enrollment; it must never cost anybody their account.
 */
class FactorStore
{
    const DB_VERSION = '1.0.0';

    const VERSION_OPTION = '__fls_auth_factors_db_version';

    const NETWORK_VERSION_OPTION = '__fls_network_factors_db_version';

    const TYPE_PASSKEY = 'passkey';

    const TYPE_TOTP = 'totp';

    const TYPE_RECOVERY = 'recovery';

    const STATUS_ACTIVE = 'active';

    const STATUS_PENDING = 'pending';

    const STATUS_USED = 'used';

    /**
     * A network with one setup has a table of its own, so switching to it leaves the table
     * of every site as it was, the main site's included.
     *
     * @return string without the prefix, as flsDb() takes it
     */
    public static function name()
    {
        return Helper::isNetworkMode() ? 'fls_network_factors' : 'fls_auth_factors';
    }

    /**
     * @return string
     */
    public static function table()
    {
        return Helper::tablePrefix() . self::name();
    }

    /**
     * @return string
     */
    private static function versionOption()
    {
        return Helper::isNetworkMode() ? self::NETWORK_VERSION_OPTION : self::VERSION_OPTION;
    }

    /**
     * Whether the option says the table exists and the database agrees.
     *
     * @var bool|null
     */
    private static $confirmed = null;

    /**
     * @return bool
     */
    public static function hasTable()
    {
        if (get_option(self::versionOption()) !== self::DB_VERSION) {
            return false;
        }

        /*
         * The option says the table was made, which is not the same as it being there
         * now - a partial restore or a stray DROP leaves the option behind. Confirmed
         * once, because the alternative is every second factor query failing against a
         * table that is not there while the option insists it is.
         */
        if (self::$confirmed === null) {
            self::$confirmed = self::tableExists();
        }

        return self::$confirmed;
    }

    /**
     * Forgets what was confirmed.
     *
     * Needed because the answer can change within one request in both directions: the
     * table is made partway through by ensureTable(), or dropped under a long running
     * process. A cached "no" surviving its own creation would leave every read after it
     * reporting an empty site while the rows are sitting right there.
     *
     * @return void
     */
    public static function resetTableState()
    {
        self::$confirmed = null;
    }

    /**
     * Created on demand rather than on activation: activation does not run when a site
     * updates the plugin, so a table made there would exist on new installs and be
     * missing on every site that already had it.
     *
     * @return bool
     */
    public static function ensureTable()
    {
        if (self::hasTable()) {
            return true;
        }

        global $wpdb;

        require_once ABSPATH . 'wp-admin/includes/upgrade.php';

        $table = self::table();
        $charsetCollate = $wpdb->get_charset_collate();

        /*
         * `identifier` is unique per type, which is what refuses a passkey credential
         * already registered to somebody else - WebAuthn section 7.1 step 20, enforced
         * by the database rather than by a check that could race. A paired authenticator
         * app has no such identifier and stores null; MySQL does not collide nulls, so any
         * number of them coexist.
         *
         * 180 characters of it are indexed so the key fits the length utf8mb4 allows on
         * older MySQL. PasskeyStore hashes any credential id longer than that, so nothing
         * is ever truncated.
         */
        $sql = "CREATE TABLE $table (
            `id` BIGINT UNSIGNED NOT NULL PRIMARY KEY AUTO_INCREMENT,
            `user_id` BIGINT UNSIGNED NOT NULL DEFAULT 0,
            `type` VARCHAR(20) NOT NULL DEFAULT '',
            `status` VARCHAR(20) NOT NULL DEFAULT 'active',
            `identifier` VARCHAR(255) NULL DEFAULT NULL,
            `secret` TEXT NULL,
            `counter` BIGINT UNSIGNED NOT NULL DEFAULT 0,
            `label` VARCHAR(191) NULL DEFAULT '',
            `meta` TEXT NULL,
            `last_used_at` TIMESTAMP NULL,
            `created_at` TIMESTAMP NULL,
            `updated_at` TIMESTAMP NULL,
            UNIQUE KEY `type_identifier` (`type`(20), `identifier`(180)),
            KEY `user_factor` (`user_id`, `type`(20), `status`(20))
        ) $charsetCollate;";

        dbDelta($sql);

        if (!self::tableExists()) {
            return false;
        }

        update_option(self::versionOption(), self::DB_VERSION, false);

        /*
         * Recorded rather than left for the next hasTable() to rediscover: it has just
         * been proved above, and leaving it null means the very next read asks the
         * database the same question again.
         */
        self::$confirmed = true;

        return true;
    }

    /**
     * Whether the table is really there.
     *
     * Selected from rather than asked for with SHOW TABLES, which does not list
     * temporary tables - and the WordPress test suite rewrites every CREATE TABLE into
     * a temporary one. See BaselineStore, which learned this first.
     *
     * @return bool
     */
    protected static function tableExists()
    {
        global $wpdb;

        $table = self::table();

        $suppress = $wpdb->suppress_errors(true);
        $wpdb->last_error = '';

        $wpdb->get_var("SELECT 1 FROM $table LIMIT 1");

        $exists = empty($wpdb->last_error);

        $wpdb->suppress_errors($suppress);
        $wpdb->last_error = '';

        return $exists;
    }

    /**
     * @param $user \WP_User|int
     * @param $type string|null
     * @param $status string|null null for any
     * @return array
     */
    public static function forUser($user, $type = null, $status = self::STATUS_ACTIVE)
    {
        $userId = self::resolveUserId($user);

        if (!$userId || !self::hasTable()) {
            return [];
        }

        $query = flsDb()->table(self::name())->where('user_id', $userId);

        if ($type !== null) {
            $query = $query->where('type', $type);
        }

        if ($status !== null) {
            $query = $query->where('status', $status);
        }

        return self::hydrate($query->orderBy('id', 'ASC')->get());
    }

    /**
     * Every factor in force, whoever holds it, a page at a time.
     *
     * @param $afterId int
     * @param $limit int
     * @return array
     */
    public static function getActive($afterId, $limit)
    {
        if (!self::hasTable()) {
            return [];
        }

        return self::hydrate(
            flsDb()->table(self::name())
                ->where('status', self::STATUS_ACTIVE)
                ->where('id', '>', (int)$afterId)
                ->orderBy('id', 'ASC')
                ->limit((int)$limit)
                ->get()
        );
    }

    /**
     * Turns stored rows into rows the rest of the plugin can use.
     *
     * One place, called by every read, so that a caller cannot get at an encrypted secret
     * by using a query path somebody forgot to update. A plaintext row passes through
     * untouched, which is what a site that has never switched encryption on always gets.
     *
     * @param $rows array|object|null
     * @return array|object|null whatever shape it was given
     */
    protected static function hydrate($rows)
    {
        if (!$rows) {
            return $rows;
        }

        if (!is_array($rows)) {
            self::hydrateRow($rows);

            return $rows;
        }

        foreach ($rows as $row) {
            self::hydrateRow($row);
        }

        return $rows;
    }

    /**
     * @param $row object
     * @return void
     */
    protected static function hydrateRow($row)
    {
        if (!is_object($row) || !isset($row->secret)) {
            return;
        }

        $row->secret_unreadable = false;

        if (!SecretCipher::isProtected($row->secret)) {
            return;
        }

        $revealed = SecretCipher::revealFromStorage($row->secret);

        if ($revealed === false) {
            $row->secret = '';
            $row->secret_unreadable = true;

            return;
        }

        $row->secret = $revealed;
    }

    /**
     * @param $user \WP_User|int
     * @param $type string
     * @param $status string|null
     * @return int
     */
    public static function countForUser($user, $type, $status = self::STATUS_ACTIVE)
    {
        return count(self::forUser($user, $type, $status));
    }

    /**
     * The single row of a type that only ever has one - an authenticator app.
     *
     * @param $user \WP_User|int
     * @param $type string
     * @param $status string|null
     * @return object|null
     */
    public static function firstForUser($user, $type, $status = self::STATUS_ACTIVE)
    {
        $rows = self::forUser($user, $type, $status);

        return $rows ? $rows[0] : null;
    }

    /**
     * @param $type string
     * @param $identifier string
     * @return object|null
     */
    public static function findByIdentifier($type, $identifier)
    {
        if (!is_string($identifier) || $identifier === '' || !self::hasTable()) {
            return null;
        }

        $row = flsDb()->table(self::name())
            ->where('type', $type)
            ->where('identifier', $identifier)
            ->first();

        return $row ? self::hydrate($row) : null;
    }

    /**
     * @param $id int
     * @param $userId int
     * @return object|null
     */
    public static function findOwned($id, $userId)
    {
        if (!$id || !$userId || !self::hasTable()) {
            return null;
        }

        $row = flsDb()->table(self::name())
            ->where('id', (int)$id)
            ->where('user_id', (int)$userId)
            ->first();

        return $row ? self::hydrate($row) : null;
    }

    /**
     * @param $data array
     * @return int|\WP_Error the new row id
     */
    public static function insert($data)
    {
        if (!self::ensureTable()) {
            return new \WP_Error('no_table', __('The second factor store could not be created', 'fluent-security'));
        }

        global $wpdb;

        $row = array_merge([
            'user_id'    => 0,
            'type'       => '',
            'status'     => self::STATUS_ACTIVE,
            'identifier' => null,
            'secret'     => '',
            'counter'    => 0,
            'label'      => '',
            'meta'       => null,
            'created_at' => Helper::currentTime('mysql'),
            'updated_at' => Helper::currentTime('mysql')
        ], $data);

        if (is_array($row['meta'])) {
            $row['meta'] = $row['meta'] ? wp_json_encode($row['meta']) : null;
        }

        /*
         * The authenticator app's secret is the only reversible one, so it is the only one
         * encrypted. A site with no key stores it as it always did; the prefix on the
         * stored value is what tells the two apart later, so no flag has to be kept in
         * step with the data.
         */
        if ($row['type'] === self::TYPE_TOTP && !empty($row['secret'])) {
            $protected = SecretCipher::protectForStorage((string)$row['secret']);

            /*
             * Encryption is in force and the key is unreachable. Refused rather than
             * written in the clear: a site that asked for its secrets to be encrypted must
             * not silently get one that is not, least of all without being told.
             */
            if ($protected === '') {
                return new \WP_Error(
                    'secret_not_protected',
                    __('The authenticator secret could not be encrypted, so it has not been saved. Check the encryption key in your wp-config.php.', 'fluent-security')
                );
            }

            $row['secret'] = $protected;
        }

        /*
         * Written with $wpdb rather than the query builder, for two reasons that both
         * matter here. The builder turns a null into an empty string, and an empty
         * string is a value - so every authenticator app row, which has no identifier,
         * would collide with every other one on the unique index. And the builder's
         * insert() reports nothing at all, while this returns false, which is the only
         * way to tell a rejected duplicate from a successful write.
         *
         * Errors are silenced because a duplicate identifier is an expected answer -
         * section 7.1 step 20 asking the database to refuse a credential already on
         * file - rather than something worth printing into somebody's login page.
         */
        $suppress = $wpdb->suppress_errors(true);

        $written = $wpdb->insert(self::table(), $row);

        $wpdb->suppress_errors($suppress);
        $wpdb->last_error = '';

        if ($written === false) {
            return new \WP_Error(
                'factor_not_stored',
                __('That second factor is already registered', 'fluent-security')
            );
        }

        return (int)$wpdb->insert_id;
    }

    /**
     * @param $id int
     * @param $changes array
     * @return void
     */
    public static function update($id, $changes)
    {
        if (!$id || !self::hasTable()) {
            return;
        }

        if (isset($changes['meta']) && is_array($changes['meta'])) {
            $changes['meta'] = $changes['meta'] ? wp_json_encode($changes['meta']) : null;
        }

        /*
         * Nothing replaces a live secret today - activate() removes the row and writes a
         * new one - so this costs a query on a path nothing currently takes. It is here so
         * that the day something does, the secret is encrypted by the same rule as every
         * other write rather than by whoever remembers.
         */
        if (isset($changes['secret']) && $changes['secret'] !== '') {
            $existing = flsDb()->table(self::name())->where('id', (int)$id)->first();

            if ($existing && $existing->type === self::TYPE_TOTP) {
                $protected = SecretCipher::protectForStorage((string)$changes['secret']);

                // Same refusal as insert(), and void here, so the write is abandoned whole.
                if ($protected === '') {
                    return;
                }

                $changes['secret'] = $protected;
            }
        }

        $changes['updated_at'] = Helper::currentTime('mysql');

        flsDb()->table(self::name())->where('id', (int)$id)->update($changes);
    }

    /**
     * Spends a row, and says whether this caller is the one that spent it.
     *
     * The status is part of the condition rather than checked beforehand, so two
     * requests arriving together cannot both be told they consumed the same recovery
     * code. Only the one whose update actually matched a row is.
     *
     * @param $id int
     * @param $from string the status it must currently be in
     * @param $to string
     * @return bool
     */
    public static function transition($id, $from, $to)
    {
        global $wpdb;

        if (!$id || !self::hasTable()) {
            return false;
        }

        $table = self::table();

        $updated = $wpdb->query(
            $wpdb->prepare(
                "UPDATE $table SET `status` = %s, `last_used_at` = %s, `updated_at` = %s
                 WHERE `id` = %d AND `status` = %s",
                $to,
                Helper::currentTime('mysql'),
                Helper::currentTime('mysql'),
                (int)$id,
                $from
            )
        );

        return $updated === 1;
    }

    /**
     * Moves a row's counter forward, and says whether this caller is the one that moved it.
     *
     * Conditional for the same reason as transition(): two requests with the same code
     * can both pass the check, and only one of them may spend it.
     *
     * @param $id int
     * @param $counter int
     * @return bool
     */
    public static function spendCounter($id, $counter)
    {
        global $wpdb;

        if (!$id || !self::hasTable()) {
            return false;
        }

        $table = self::table();

        $updated = $wpdb->query(
            $wpdb->prepare(
                "UPDATE $table SET `counter` = %d, `last_used_at` = %s, `updated_at` = %s
                 WHERE `id` = %d AND `counter` < %d",
                (int)$counter,
                Helper::currentTime('mysql'),
                Helper::currentTime('mysql'),
                (int)$id,
                (int)$counter
            )
        );

        return $updated === 1;
    }

    /**
     * @param $id int
     * @param $counter int
     * @return void
     */
    public static function touch($id, $counter = null)
    {
        $changes = ['last_used_at' => Helper::currentTime('mysql')];

        if ($counter !== null) {
            $changes['counter'] = (int)$counter;
        }

        self::update($id, $changes);
    }

    /**
     * @param $id int
     * @param $user \WP_User|int whose factor it must be
     * @return bool
     */
    public static function delete($id, $user)
    {
        $userId = self::resolveUserId($user);

        /*
         * Looked up before it is removed, and both queries carry the owner. The lookup
         * is what makes the answer meaningful - this query builder's delete() reports
         * nothing at all. The delete stays scoped anyway: a check followed by an
         * unscoped delete is one refactor away from removing somebody else's factor.
         */
        if (!self::findOwned($id, $userId)) {
            return false;
        }

        flsDb()->table(self::name())
            ->where('id', (int)$id)
            ->where('user_id', $userId)
            ->delete();

        return true;
    }

    /**
     * @param $user \WP_User|int
     * @param $type string|null null for every type
     * @param $status string|null null for every status - see the warning below
     * @return void
     */
    public static function deleteForUser($user, $type = null, $status = null)
    {
        $userId = self::resolveUserId($user);

        if (!$userId || !self::hasTable()) {
            return;
        }

        $query = flsDb()->table(self::name())->where('user_id', $userId);

        if ($type !== null) {
            $query = $query->where('type', $type);
        }

        /*
         * Name a status unless you really do mean all of them. A half-finished setup and
         * a live enrollment are two rows of the same type, so clearing "the user's totp"
         * without saying which takes the working one away with the abandoned one - which
         * turns opening the setup page a second time into losing your second factor.
         */
        if ($status !== null) {
            $query = $query->where('status', $status);
        }

        $query->delete();
    }

    /**
     * The ids of everybody holding a given factor.
     *
     * Exists because WP_User_Query cannot join a table it does not know about. The
     * enrollment screen and the dashboard tile ask this, then hand the ids back to
     * WP_User_Query as an include or an exclude - which keeps one place responsible for
     * what "enrolled" means rather than spreading the definition across both screens.
     *
     * @param $types array|string
     * @param $status string|null
     * @return array
     */
    public static function getEnrolledUserIds($types, $status = self::STATUS_ACTIVE)
    {
        if (!self::hasTable()) {
            return [];
        }

        $query = flsDb()->table(self::name())
            ->select('user_id')
            ->whereIn('type', (array)$types);

        if ($status !== null) {
            $query = $query->where('status', $status);
        }

        $rows = $query->groupBy('user_id')->get();

        $ids = [];

        foreach ($rows as $row) {
            $ids[] = (int)$row->user_id;
        }

        return $ids;
    }

    /**
     * @param $row object
     * @return array
     */
    public static function readMeta($row)
    {
        if (!$row || empty($row->meta)) {
            return [];
        }

        $meta = json_decode($row->meta, true);

        return is_array($meta) ? $meta : [];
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
