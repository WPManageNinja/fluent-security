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

    for (const [, name] of source.matchAll(/^import\s+(\w+)\s+from .*;$/gm)) context[name] = {};

    const script = source.replace(/^import .*;$/gm, '').replace(/^export default /gm, 'const __default = ').replace(/^export /gm, '');
    vm.runInNewContext(script + '\nmodule.exports = {' + names.join(', ') + '};', context);

    return context.module.exports;
}

const app = can => ({$t: text => text, appVars: {can_manage_network: can}});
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
