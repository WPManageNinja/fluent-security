// Run with: node --test tests/Frontend/login-helper-config.test.cjs
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../..');
const source = fs.readFileSync(path.join(root, 'src/public/login_helper.js'), 'utf8');

const SITE = 'https://site.test/wp-admin/admin-ajax.php';
const ATTACKER = 'https://attacker.test/relay';

function element(tag, id, {type = '', text = ''} = {}) {
    return {
        tag, id, type, textContent: text, dataset: {}, style: {}, listeners: {},
        closest: () => null,
        addEventListener(name, fn) { this.listeners[name] = fn; }
    };
}

const passkeyConfig = (ajaxUrl) => JSON.stringify({
    ajaxUrl, nonce: 'n', challenge: 'c', verify: 'v', redirectTo: '', move: false, messages: {}
});

/* Runs login_helper.js with the passkey button on the page, clicks it, and returns the URLs it called. */
function clickPasskey(configs) {
    const button = element('button', 'fls_passkey_login_button');
    const elements = [...configs, element('div', 'fls_passkey_login'), button, element('div', 'fls_passkey_login_status')];
    const called = [];

    const document = {
        readyState: 'complete',
        addEventListener() {},
        getElementById: (id) => elements.find((el) => el.id === id) || null,
        querySelector(selector) {
            const [, tag, type, id] = selector.match(/^(\w+)\[type="([^"]+)"\]#([\w-]+)$/) || [];

            return elements.find((el) => tag && el.tag === tag && el.type === type && el.id === id) || null;
        },
        querySelectorAll: () => []
    };

    const window = {
        document,
        fluentAuthPublic: {},
        PublicKeyCredential: function () {},
        navigator: {credentials: {get() {}, create() {}}},
        FormData: class { append() {} },
        fetch(url) {
            called.push(url);

            return new Promise(() => {});
        }
    };
    window.window = window;
    vm.runInNewContext(source, window);

    if (button.listeners.click) {
        button.listeners.click();
    }

    return called;
}

test('the passkey button talks to the address in the printed config', () => {
    assert.deepEqual(clickPasskey([
        element('script', 'fls_passkey_login_config', {type: 'application/json', text: passkeyConfig(SITE)})
    ]), [SITE]);
});

test('an element in a post with the same id does not replace the config', () => {
    assert.deepEqual(clickPasskey([
        element('pre', 'fls_passkey_login_config', {text: passkeyConfig(ATTACKER)}),
        element('script', 'fls_passkey_login_config', {type: 'application/json', text: passkeyConfig(SITE)})
    ]), [SITE]);
});

test('an element in a post is not a config on its own', () => {
    assert.deepEqual(clickPasskey([
        element('pre', 'fls_passkey_login_config', {text: passkeyConfig(ATTACKER)})
    ]), []);
});
