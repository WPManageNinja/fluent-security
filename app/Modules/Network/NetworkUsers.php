<?php

namespace FluentAuth\App\Modules\Network;

use FluentAuth\App\Hooks\Handlers\TwoFaHandler;

/**
 * People, asked about across a whole network.
 *
 * WordPress keeps a role in one usermeta row per site and get_users() reads one site at a
 * time, so "every administrator" has to be asked of all those rows at once. Only used while
 * NetworkMode is on.
 */
class NetworkUsers
{
    /** Sites whose own roles are offered in the role pickers. */
    const ROLE_SITES = 100;

    /**
     * Every role this user holds on any site. A sign-in on one site opens the others, so a
     * rule for administrators has to reach somebody who is one somewhere else.
     *
     * Read from the user's own meta, which is already loaded, so no site is switched to.
     *
     * @param \WP_User $user
     * @return string[]
     */
    public static function rolesOf($user)
    {
        $roles = array_values((array)$user->roles);

        foreach ((array)get_user_meta($user->ID) as $key => $values) {
            // This site's row also holds capabilities given one by one, which WordPress left out above.
            if ($key !== $user->cap_key && preg_match('/' . self::capabilitiesPattern() . '/', $key)) {
                $roles = array_merge($roles, array_keys(array_filter((array)maybe_unserialize($values[0]))));
            }
        }

        if (is_super_admin($user->ID)) {
            $roles[] = 'administrator';
        }

        return array_values(array_unique($roles));
    }

    /**
     * Whether a sign-in here also opens a site this account can change.
     *
     * @param \WP_User $user
     * @return bool
     */
    public static function canChangeAnotherSite($user)
    {
        if (is_super_admin($user->ID)) {
            return true;
        }

        $sites = array_diff(array_keys(get_blogs_of_user($user->ID, true)), [get_current_blog_id()]);

        foreach ($sites as $site) {
            $canChange = NetworkMode::onSite($site, function () use ($user) {
                return TwoFaHandler::canChangeThisSite(new \WP_User($user->ID));
            });

            if ($canChange) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether an email may carry a link that signs this person in on the site being viewed.
     *
     * Anybody can ask for one in somebody else's name. It points at this site's domain, which
     * can belong to somebody else, and it opens the account on every site of the network.
     *
     * @param \WP_User $user
     * @return bool
     */
    public static function mayGetSignInLink($user)
    {
        return NetworkMode::sharesMainDomain(get_current_blog_id())
            || (is_user_member_of_blog($user->ID) && !self::canChangeAnotherSite($user));
    }

    /**
     * get_users() arguments, widened from one site to the network.
     *
     * @param array $args may name one `role`
     * @return array
     */
    public static function args($args)
    {
        $args['blog_id'] = 0;

        if (!empty($args['role'])) {
            // An empty include means everybody; nobody has the id 0.
            $args['include'] = self::idsWithRoles([$args['role']]) ?: [0];
            unset($args['role']);
        }

        return $args;
    }

    /**
     * @param string[] $roles
     * @return int[]
     */
    public static function idsWithRoles($roles)
    {
        global $wpdb;

        return array_map('intval', $wpdb->get_col(self::withRolesSql('DISTINCT u.ID', $roles)));
    }

    /**
     * @param string[] $roles
     * @return int
     */
    public static function countWithRoles($roles)
    {
        global $wpdb;

        return (int)$wpdb->get_var(self::withRolesSql('COUNT(DISTINCT u.ID)', $roles));
    }

    /**
     * The usermeta rows holding a role, on any site.
     *
     * @param string $column
     * @return array the condition, and the values for its placeholders
     */
    public static function capabilitiesCondition($column)
    {
        global $wpdb;

        // The LIKE is what lets MySQL use the index; the pattern is what makes it exact.
        return [
            "{$column} LIKE %s AND {$column} REGEXP %s",
            [$wpdb->esc_like($wpdb->base_prefix) . '%', self::capabilitiesPattern()]
        ];
    }

    /**
     * Network admins, who are administrators everywhere without a role that says so.
     *
     * @param string $column
     * @return array the condition, and the values for its placeholders
     */
    public static function networkAdminCondition($column)
    {
        $logins = array_values((array)get_super_admins()) ?: [''];

        return [
            $column . ' IN (' . implode(', ', array_fill(0, count($logins), '%s')) . ')',
            $logins
        ];
    }

    /**
     * The roles of every site, so a rule can name one only a shop has.
     *
     * @return array as get_editable_roles() returns them
     */
    public static function editableRoles()
    {
        global $wpdb;

        $roles = get_editable_roles();
        $sites = get_sites([
            'fields'     => 'ids',
            'number'     => self::ROLE_SITES,
            'network_id' => get_current_network_id()
        ]);

        foreach ($sites as $site) {
            $roles += (array)get_blog_option($site, $wpdb->get_blog_prefix($site) . 'user_roles', []);
        }

        return $roles;
    }

    /**
     * @return string for preg_match() and for MySQL alike
     */
    private static function capabilitiesPattern()
    {
        global $wpdb;

        return '^' . preg_quote($wpdb->base_prefix, '/') . '([0-9]+_)?capabilities$';
    }

    /**
     * @param string $select
     * @param string[] $roles
     * @return string
     */
    private static function withRolesSql($select, $roles)
    {
        global $wpdb;

        list($key, $values) = self::capabilitiesCondition('m.meta_key');

        $tests = ['0 = 1'];

        foreach ($roles as $role) {
            $tests[] = 'm.meta_value LIKE %s';
            $values[] = '%' . $wpdb->esc_like('"' . $role . '"') . '%';
        }

        if (in_array('administrator', $roles, true)) {
            list($tests[], $logins) = self::networkAdminCondition('u.user_login');
            $values = array_merge($values, $logins);
        }

        return $wpdb->prepare(
            "SELECT {$select} FROM {$wpdb->users} u
             LEFT JOIN {$wpdb->usermeta} m ON m.user_id = u.ID AND {$key}
             WHERE " . implode(' OR ', $tests),
            $values
        );
    }
}
