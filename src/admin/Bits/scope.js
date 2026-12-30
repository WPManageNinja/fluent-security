/*
 * Which screens this page has.
 *
 * A network can share one setup. Its screens are then in Network Admin, and the three below
 * are in the menu of every site, because each site keeps its own answer to them. `scope` is
 * 'network', 'site', or 'all' everywhere else - see NetworkMode::adminScope().
 */
const SITE_SCREENS = ['settings_auth_forms', 'settings_auth_customizer', 'settings_redirects'];

/**
 * @param {String} name a route name
 * @param {Object} appVars
 * @returns {Boolean}
 */
export function inScope(name, appVars) {
    const ofSite = SITE_SCREENS.includes(name);

    if (appVars.scope === 'site') {
        return ofSite;
    }

    return appVars.scope !== 'network' || !ofSite;
}

/**
 * Sends an old link, or one for the other page, to the first screen this page has.
 *
 * @param {Object} appVars
 * @returns {Function} for router.beforeEach()
 */
export const scopeGuard = (appVars) => (to) => {
    if (inScope(to.name, appVars)) {
        return true;
    }

    return {name: appVars.scope === 'site' ? 'settings_auth_forms' : 'settings_general'};
};
