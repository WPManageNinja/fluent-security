// Run with: node --test tests/Frontend/login-redirect.test.cjs
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../..');
const read = (file) => fs.readFileSync(path.join(root, 'src/public', file), 'utf8');

/* As a browser does it: with a # and the same address before it, only the fragment changes. */
class FakeLocation {
    constructor(href) {
        this.current = href;
        this.loads = [];
    }

    get href() {
        return this.current;
    }

    set href(url) {
        const next = new URL(url, this.current).href;
        const onlyFragment = next.includes('#') && next.split('#')[0] === this.current.split('#')[0];
        this.current = next;

        if (!onlyFragment) {
            this.loads.push(next);
        }
    }

    reload() {
        this.loads.push(this.current);
    }
}

function element(id = '') {
    return {
        id, style: {}, dataset: {}, children: [], listeners: {}, textContent: '',
        appendChild(child) { this.children.push(child); },
        addEventListener(name, fn) { this.listeners[name] = fn; },
        closest: () => null,
        focus() {}
    };
}

function run(file, at, elements = [], extra = {}) {
    const location = new FakeLocation(at);
    const document = {
        readyState: 'complete',
        get baseURI() { return location.href; },
        addEventListener(name, fn) { fn(); },
        createElement: () => element(),
        getElementById: (id) => elements.find((el) => el.id === id) || null,
        querySelector: (selector) => elements.find((el) => selector.endsWith('#' + el.id)) || null,
        querySelectorAll: () => []
    };
    const window = {document, location, URL, URLSearchParams, fluentAuthPublic: {}, ...extra};
    window.window = window;
    vm.runInNewContext(read(file), window);

    return window;
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 5));

const ways = {
    'the login form': (at, redirect) => {
        const window = run('login_helper.js', at);
        window.handleSuccess({redirect}, element());

        return window.location;
    },
    'the button after the recovery codes': (at, redirect) => {
        const window = run('login_helper.js', at);
        const form = element();
        window.handleSuccess({redirect, recovery_codes: ['one']}, form);
        assert.deepEqual(window.location.loads, [], 'The codes are shown first.');
        form.children[0].children.find((el) => el.listeners.click && el.type === 'button').listeners.click();

        return window.location;
    },
    'the passkey button': async (at, redirect) => {
        const answers = [{options: {challenge: 'AA', allowCredentials: []}, token: 't'}, {redirect}];
        const button = element('fls_passkey_login_button');
        const settings = element('fls_passkey_login_config');
        settings.textContent = JSON.stringify({ajaxUrl: '/ajax', challenge: 'c', verify: 'v', messages: {}});
        const buffer = new ArrayBuffer(1);

        const window = run('login_helper.js', at, [settings, button, element('fls_passkey_login'), element('fls_passkey_login_status')], {
            atob, btoa, Uint8Array,
            PublicKeyCredential: function () {},
            FormData: class { append() {} },
            navigator: {credentials: {create() {}, get: async () => ({
                id: 'id', rawId: buffer, type: 'public-key', getClientExtensionResults: () => ({}),
                response: {clientDataJSON: buffer, authenticatorData: buffer, signature: buffer, userHandle: buffer}
            })}},
            fetch: async () => {
                const body = JSON.stringify({success: true, data: answers.shift()});

                return {ok: true, status: 200, text: async () => body, json: async () => JSON.parse(body)};
            }
        });
        button.listeners.click();
        await settle();
        assert.equal(answers.length, 0, 'Both requests were made.');

        return window.location;
    },
    'Google One Tap': (at, redirect) => {
        let signedIn;
        const window = run('one_tap.js', at, [], {
            fluentOneTapConfig: {ajax_url: '/ajax', mode: 'global'},
            google: {accounts: {id: {initialize: (options) => { signedIn = options.callback; }, prompt() {}}}},
            XMLHttpRequest: class {
                static DONE = 4;
                open() {}
                setRequestHeader() {}
                send() {
                    Object.assign(this, {readyState: 4, status: 200, responseText: JSON.stringify({redirect_url: redirect})});
                    this.onreadystatechange();
                }
            }
        });
        signedIn({credential: 'token'});

        return window.location;
    }
};

const PAGE = 'https://site.test/portal/';
const cases = [
    ['the same page with a #', PAGE, PAGE + '#/'],
    ['the same page with the same #', PAGE + '#/tickets', PAGE + '#/tickets'],
    ['the same page with an empty #', PAGE, PAGE + '#'],
    ['the same page without its #', PAGE + '#/tickets', PAGE],
    ['the same page, no # at all', PAGE, PAGE],
    ['the same page with another query', PAGE + '?a=1#/', PAGE + '?a=2#/'],
    ['another page', PAGE + '#/', 'https://site.test/dashboard/'],
    ['another page with a #', PAGE, 'https://site.test/dashboard/#/']
];

Object.entries(ways).forEach(([way, signIn]) => {
    cases.forEach(([name, at, redirect]) => {
        test(`${way} loads ${name}, once`, async () => {
            const location = await signIn(at, redirect);
            assert.deepEqual(location.loads, [redirect]);
        });
    });
});

test('Google One Tap loads the page again when the server names no other', () => {
    [PAGE, PAGE + '#/tickets'].forEach((at) => {
        assert.deepEqual(ways['Google One Tap'](at, '').loads, [at]);
    });
});

test('an address without a host is read from the page', () => {
    assert.deepEqual(ways['the login form'](PAGE, '/portal/#/').loads, [PAGE + '#/']);
});
