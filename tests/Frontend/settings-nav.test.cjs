// Run with: node --test tests/Frontend/settings-nav.test.cjs
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

/* Runs one of the app's modules with its imports stubbed, and hands back the named exports. */
function load(file, names, window = {}) {
    const source = fs.readFileSync(path.join(__dirname, '../../src/admin', file), 'utf8');
    const context = {window, module: {}};

    if (source.includes("from './scope'")) Object.assign(context, load('Bits/scope.js', ['inScope']));

    for (const [, name] of source.matchAll(/^import\s+(\w+)\s+from .*;$/gm)) context[name] = {};

    const script = source.replace(/^import .*;$/gm, '').replace(/^export default /gm, 'const __default = ').replace(/^export /gm, '');
    vm.runInNewContext(script + '\nmodule.exports = {' + names.join(', ') + '};', context);

    return context.module.exports;
}

const app = (can, scope = 'all') => ({$t: text => text, appVars: {can_manage_network: can, can_list_users: can, scope}});
const emails = ['settings_emails', 'settings_email_template'];

test('the search box offers the email screens only to somebody who can save them', () => {
    const {searchIndex} = load('Bits/searchIndex.js', ['searchIndex']);
    const found = can => searchIndex(app(can)).map(entry => entry.to.name).filter(name => emails.includes(name));

    assert.deepEqual(Array.from(found(true)), emails);
    assert.deepEqual(Array.from(found(false)), []);
});

test('an old link to an email screen opens the general settings instead', () => {
    const window = {fluentAuthAdmin: {can_manage_network: false}};
    const {settingsChildren} = load('routes.js', ['settingsChildren'], window);
    const landing = (name) => {
        let to = 'not asked';
        settingsChildren.find(route => route.name === name).beforeEnter({}, {}, target => { to = target ? target.name : name; });
        return to;
    };

    for (const name of [...emails, 'settings_edit_email']) {
        window.fluentAuthAdmin.can_manage_network = false;
        assert.equal(landing(name), 'settings_general');
        window.fluentAuthAdmin.can_manage_network = true;
        assert.equal(landing(name), name);
    }
});

const siteScreens = ['settings_auth_forms', 'settings_auth_customizer', 'settings_redirects'];

test('a page has the shared screens, the ones each site keeps, or all of them', () => {
    const window = {fluentAuthAdmin: {can_manage_network: true, can_list_users: true}};
    const {routes} = load('routes.js', ['routes'], window);
    const {inScope} = load('Bits/scope.js', ['inScope']);
    const names = Array.from(routes).flatMap(route => [route, ...(route.children || [])]).map(route => route.name).filter(Boolean);
    const has = scope => names.filter(name => inScope(name, {scope}));

    assert.ok(names.length > 20);
    assert.deepEqual(has('all'), names);
    assert.deepEqual(has(undefined), names);
    assert.deepEqual(has('site').sort(), [...siteScreens].sort());
    assert.deepEqual(has('network'), names.filter(name => !siteScreens.includes(name)));
});

test('a link to a screen of the other page opens the first screen of this one', () => {
    const {scopeGuard} = load('Bits/scope.js', ['scopeGuard']);
    const landing = (scope, name) => {
        const to = scopeGuard({scope})({name});
        return to === true ? name : to.name;
    };

    assert.equal(landing('site', 'dashboard'), 'settings_auth_forms');
    assert.equal(landing('site', 'settings_general'), 'settings_auth_forms');
    assert.equal(landing('site', 'settings_redirects'), 'settings_redirects');
    assert.equal(landing('network', 'settings_redirects'), 'settings_general');
    assert.equal(landing('network', 'logs'), 'logs');
    assert.equal(landing('all', 'settings_redirects'), 'settings_redirects');
});

test('the search box finds only the screens this page has', () => {
    const {searchIndex} = load('Bits/searchIndex.js', ['searchIndex']);
    const found = scope => Array.from(searchIndex(app(true, scope)), entry => entry.to.name);

    assert.deepEqual(found('site').sort(), [...siteScreens].sort());
    assert.ok(!found('network').some(name => siteScreens.includes(name)));
    assert.equal(found('network').length + siteScreens.length, found('all').length);
});
