// Run with: node --test tests/Frontend/app-passwords-setting.test.cjs
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {parse} = require('@vue/compiler-sfc');

const file = path.resolve(__dirname, '../../src/admin/Components/Settings/Sections/_AppPasswords.vue');
const script = parse(fs.readFileSync(file, 'utf8')).descriptor.script.content
    .replace(/^import .*;\n/gm, '').replace('export default', 'module.exports =');
const context = {module: {exports: {}}, SettingRow: {}};
vm.runInNewContext(script, context);
const component = context.module.exports;

function section(stored) {
    const instance = {
        ...component.data(),
        user_roles: [{id: 'administrator'}, {id: 'editor'}],
        app_password_counts: [{roles: ['administrator'], count: 1}, {roles: ['editor', 'shop'], count: 2}],
        load(settings) {
            instance.settings = {disable_app_login: 'no', app_password_roles: [], ...settings};
            component.watch.settings.handler.call(instance);
        }
    };

    for (const [name, computed] of Object.entries(component.computed)) {
        Object.defineProperty(instance, name, {
            get: () => (computed.get || computed).call(instance),
            set: value => computed.set.call(instance, value)
        });
    }

    instance.load(stored);

    return instance;
}

const roles = instance => [...instance.settings.app_password_roles];

test('it opens on the choice that was saved', () => {
    assert.equal(component.watch.settings.immediate, true);
    assert.equal(section({}).access, 'everyone');
    assert.equal(section({app_password_roles: ['editor']}).access, 'roles');
    assert.equal(section({disable_app_login: 'yes', app_password_roles: ['editor']}).access, 'nobody');
});

test('emptying a saved list to pick other roles keeps the picker open', () => {
    const screen = section({app_password_roles: ['administrator']});

    screen.settings.app_password_roles = [];
    assert.equal(screen.access, 'roles');
    assert.equal(screen.refusedCount, 0);

    screen.load({});
    assert.equal(screen.access, 'everyone', 'saved without a role, everyone can use them');
});

test('choosing roles starts with administrators, and nobody keeps the roles for later', () => {
    const screen = section({});

    screen.access = 'roles';
    assert.deepEqual(roles(screen), ['administrator']);

    screen.settings.app_password_roles = ['editor'];
    screen.access = 'nobody';
    assert.equal(screen.settings.disable_app_login, 'yes');

    screen.load(screen.settings);
    screen.access = 'roles';
    assert.equal(screen.settings.disable_app_login, 'no');
    assert.deepEqual(roles(screen), ['editor']);
});

test('everyone clears the roles, and a saved change is not brought back', () => {
    const screen = section({app_password_roles: ['editor']});

    screen.access = 'everyone';
    assert.deepEqual(roles(screen), []);

    screen.access = 'roles';
    assert.deepEqual(roles(screen), ['editor'], 'undone before saving');

    screen.access = 'everyone';
    screen.load(screen.settings);
    screen.access = 'roles';
    assert.deepEqual(roles(screen), ['administrator']);
});

test('it counts the passwords a choice refuses', () => {
    assert.equal(section({}).refusedCount, 0);
    assert.equal(section({app_password_roles: ['administrator']}).refusedCount, 2);
    assert.equal(section({app_password_roles: ['shop']}).refusedCount, 1);
    assert.equal(section({disable_app_login: 'yes'}).refusedCount, 3);
});
