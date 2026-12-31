// Run with: node --test tests/Frontend/login-helper-form-switch.test.cjs
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../..');
const source = fs.readFileSync(path.join(root, 'src/public/login_helper.js'), 'utf8');

/*
 * Just enough DOM to run login_helper.js against the [fluent_auth] markup.
 *
 * getClientRects() is empty, as in a browser, for a hidden input (the user agent
 * stylesheet gives it display:none), for anything under `hide` or an inline display:none,
 * and for the children of #loginform.showing_magic_form other than #fls_magic_login
 * (magic_url.scss). focus() refuses those and disabled fields, and accepts tabindex -1,
 * as a browser does. Selectors cover the forms the file uses on this path: tag, #id,
 * .class, compounds of those, descendants and comma lists.
 */
class FakeElement {
    constructor(document, tag, attrs = {}) {
        this.ownerDocument = document;
        this.tagName = tag.toUpperCase();
        this.id = attrs.id || '';
        this.type = attrs.type || '';
        this.name = attrs.name || '';
        this.checked = !!attrs.checked;
        this.value = attrs.value || '';
        this.disabled = !!attrs.disabled;
        this.tabIndex = attrs.tabindex === undefined ? 0 : attrs.tabindex;
        this.style = {display: attrs.display || ''};
        this.dataset = {};
        this.children = [];
        this.parentNode = null;
        this.listeners = {};
        this.classes = new Set((attrs.class || '').split(/\s+/).filter(Boolean));

        const classes = this.classes;
        this.classList = {
            contains: (name) => classes.has(name),
            add: (name) => classes.add(name),
            remove: (name) => classes.delete(name),
            toggle: (name) => (classes.has(name) ? (classes.delete(name), false) : (classes.add(name), true))
        };
    }

    append(...children) {
        children.forEach((child) => this.appendChild(child));

        return this;
    }

    appendChild(child) {
        if (child.parentNode) {
            child.parentNode.children = child.parentNode.children.filter((el) => el !== child);
        }

        child.parentNode = this;
        this.children.push(child);

        return child;
    }

    addEventListener(name, fn) {
        (this.listeners[name] = this.listeners[name] || []).push(fn);
    }

    click() {
        const event = {type: 'click', defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }};
        (this.listeners.click || []).forEach((fn) => fn.call(this, event));
    }

    focus() {
        if (this.getClientRects().length && !this.disabled) {
            this.ownerDocument.activeElement = this;
        }
    }

    getClientRects() {
        if (this.tagName === 'INPUT' && this.type === 'hidden') {
            return [];
        }

        for (let el = this; el && el.classes; el = el.parentNode) {
            const magicHidesIt = el.parentNode && el.parentNode.id === 'loginform'
                && el.parentNode.classes.has('showing_magic_form') && el.id !== 'fls_magic_login';

            if (el.classes.has('hide') || el.style.display === 'none' || magicHidesIt) {
                return [];
            }
        }

        return [{}];
    }

    descendants() {
        return this.children.flatMap((child) => [child, ...child.descendants()]);
    }

    matches(compound) {
        const tag = compound.match(/^[a-z]+/i);
        const id = compound.match(/#([\w-]+)/);
        const classes = compound.match(/\.[\w-]+/g) || [];
        const name = compound.match(/\[name=(\w+)\]/);
        const type = compound.match(/\[type=(\w+)\]/);

        return (!name || this.name === name[1]) && (!type || this.type === type[1]) && (!tag || this.tagName === tag[0].toUpperCase())
            && (!id || this.id === id[1])
            && classes.every((cls) => this.classes.has(cls.slice(1)));
    }

    closest(selector) {
        for (let el = this; el && el.matches; el = el.parentNode) {
            if (el.matches(selector)) {
                return el;
            }
        }

        return null;
    }

    querySelectorAll(selector) {
        const groups = selector.split(',').map((group) => group.trim().split(/\s+/));

        return this.descendants().filter((el) => groups.some((parts) => {
            if (!el.matches(parts[parts.length - 1])) {
                return false;
            }

            let index = parts.length - 2;
            for (let up = el.parentNode; up && up !== this.parentNode && index >= 0; up = up.parentNode) {
                if (up.matches && up.matches(parts[index])) {
                    index--;
                }
            }

            return index < 0;
        }));
    }

    querySelector(selector) {
        return this.querySelectorAll(selector)[0] || null;
    }
}

/*
 * The tree [fluent_auth redirect_to="self"] prints with registration on: login, then
 * registration and reset hidden, each form opening with its hidden inputs. Switch links
 * sit in a <p> directly inside their wrapper, which is what parentNode.parentNode hides.
 * With magic login on, its block is printed inside #loginform (login_form_bottom).
 */
function renderAuthForm({magic = false, magicPrimary = false, remembered = true, sent = [], signupFields, loginFormTop = []} = {}) {
    const document = {
        readyState: 'complete',
        activeElement: null,
        addEventListener() {},
        createElement: (tag) => new FakeElement(document, tag),
        getElementById: (id) => document.body.querySelector('#' + id),
        querySelector: (selector) => document.body.querySelector(selector),
        querySelectorAll: (selector) => document.body.querySelectorAll(selector)
    };
    const el = (tag, attrs, ...children) => new FakeElement(document, tag, attrs).append(...children);

    document.body = el('body');
    document.activeElement = document.body;

    const loginForm = el('form', {id: 'loginform'},
        ...loginFormTop.map(({tag, ...attrs}) => el(tag, attrs)),
        el('input', {type: 'hidden'}),
        el('p', {}, el('input', {id: 'user_login', type: 'text'})),
        el('p', {}, el('input', {id: 'user_pass', type: 'password'})),
        el('p', {}, el('input', {id: 'rememberme', name: 'rememberme', type: 'checkbox', checked: remembered})),
        el('p', {}, el('input', {id: 'wp-submit', type: 'submit'}), el('input', {type: 'hidden'}))
    );

    if (magic || magicPrimary) {
        loginForm.append(el('div', {id: 'fls_magic_login', display: 'none'},
            el('div', {class: 'fls_magic_initial'}, el('button', {class: 'fls_magic_show_btn'})),
            el('div', {class: 'fls_magic_login_form', display: 'none'},
                el('input', {id: 'fls_magic_logon', type: 'text'}),
                el('input', {id: 'fls_magic_logon_nonce', type: 'hidden'}),
                el('button', {id: 'fls_magic_submit'}),
                el('div', {class: 'magic_back_regular'}, el('button', {class: 'fls_magic_show_regular'}))
            )
        ));
    }

    const fields = (signupFields || ['fls_first_name', 'fls_last_name', 'fls_reg_username', 'fls_reg_email', 'fls_reg_password'])
        .map((field) => (typeof field === 'string' ? {tag: 'input', id: field, type: 'text'} : field))
        .map(({tag, ...attrs}) => el('div', {class: 'fls_field_group'}, el('div', {class: 'fs_input_wrap'}, el(tag, attrs))));

    document.body.append(
        el('div', {class: 'fls_auth_wrapper'},
            el('div', {id: 'fls_login_form', class: 'fls_login_wrapper'},
                loginForm,
                el('p', {}, el('a', {id: 'fls_show_signup'})),
                el('p', {}, el('a', {id: 'fls_show_reset_password'}))
            ),
            el('div', {class: 'fls_registration_wrapper hide'},
                el('form', {id: 'flsRegistrationForm'},
                    el('div', {class: 'fls_registration_fields'}, ...fields, el('input', {type: 'hidden'}), el('button', {id: 'fls_submit'}))
                ),
                el('p', {}, el('a', {id: 'fls_show_login'}))
            ),
            el('div', {class: 'fls_reset_pass_wrapper hide'},
                el('form', {id: 'flsResetPasswordForm'},
                    el('div', {class: 'fls_field_group'}, el('div', {class: 'fs_input_wrap'}, el('input', {id: 'fls_email', type: 'text'}))),
                    el('input', {type: 'hidden'}),
                    el('button', {id: 'fls_reset_pass'})
                )
            )
        ),
        el('p', {}, el('a', {id: 'after_link'}))
    );

    const window = {fluentAuthPublic: (magic || magicPrimary) ? {magic: {is_primary: magicPrimary}} : {}};
    window.window = window;
    window.document = document;
    window.FormData = class {
        append(key, value) {
            this[key] = value;
        }
    };
    window.fetch = (url, options) => {
        sent.push(options.body);

        return new Promise(() => {});
    };
    vm.runInNewContext(source, window);

    return document;
}

function press(document, selector) {
    const control = document.querySelector(selector);
    document.activeElement = control;
    control.click();
}

const visibleWrapper = (document) => ['fls_login_wrapper', 'fls_registration_wrapper', 'fls_reset_pass_wrapper']
    .filter((cls) => document.querySelector('.' + cls).getClientRects().length);

test('returning from registration puts focus on the username field', () => {
    const document = renderAuthForm();

    press(document, '#fls_show_signup');
    press(document, '#fls_show_login');

    assert.deepEqual(visibleWrapper(document), ['fls_login_wrapper']);
    assert.equal(document.activeElement.id, 'user_login');
});

test('opening registration puts focus on its first field', () => {
    const document = renderAuthForm();

    press(document, '#fls_show_signup');

    assert.deepEqual(visibleWrapper(document), ['fls_registration_wrapper']);
    assert.equal(document.activeElement.id, 'fls_first_name');
});

test('opening reset password puts focus on its email field', () => {
    const document = renderAuthForm();

    press(document, '#fls_show_reset_password');

    assert.deepEqual(visibleWrapper(document), ['fls_reset_pass_wrapper']);
    assert.equal(document.activeElement.id, 'fls_email');
});

test('registration without name fields starts at whichever field comes first', () => {
    const document = renderAuthForm({signupFields: ['fls_reg_username', 'fls_reg_email', 'fls_reg_password']});

    press(document, '#fls_show_signup');

    assert.equal(document.activeElement.id, 'fls_reg_username');
});

test('a select added to the signup fields can be the first field', () => {
    const document = renderAuthForm({signupFields: [{tag: 'select', id: 'fls_country'}, 'fls_reg_username', 'fls_reg_email']});

    press(document, '#fls_show_signup');

    assert.equal(document.activeElement.id, 'fls_country');
});

test('with magic login as the primary method, returning to login puts focus on the magic link email field', () => {
    const document = renderAuthForm({magicPrimary: true});

    press(document, '#fls_show_signup');
    press(document, '#fls_show_login');

    assert.equal(document.activeElement.id, 'fls_magic_logon');
});

test('"Email me a login link" puts focus on the magic link email field', () => {
    const document = renderAuthForm({magic: true});

    press(document, '.fls_magic_show_btn');

    assert.equal(document.activeElement.id, 'fls_magic_logon');
});

test('"Use Regular Login form" puts focus on the username field', () => {
    const document = renderAuthForm({magicPrimary: true});

    press(document, '.fls_magic_show_regular');

    assert.equal(document.activeElement.id, 'user_login');
});

test('guard: opening the magic form on page load leaves focus where it was', () => {
    const document = renderAuthForm({magicPrimary: true});

    assert.equal(document.activeElement.tagName, 'BODY');
    assert.ok(document.getElementById('fls_magic_logon').getClientRects().length);
});

test('a disabled field another plugin prints above Username is passed over', () => {
    const document = renderAuthForm({loginFormTop: [{tag: 'input', id: 'other_plugin_code', type: 'text', disabled: true}]});

    press(document, '#fls_show_signup');
    press(document, '#fls_show_login');

    assert.equal(document.activeElement.id, 'user_login');
});

test('a honeypot that Tab skips is passed over', () => {
    const document = renderAuthForm({loginFormTop: [{tag: 'input', id: 'other_plugin_honeypot', type: 'text', tabindex: -1}]});

    press(document, '#fls_show_signup');
    press(document, '#fls_show_login');

    assert.equal(document.activeElement.id, 'user_login');
});

test('a magic link request carries the Remember Me choice of the password form', () => {
    const ask = (remembered, changedTo = remembered) => {
        const sent = [];
        const loginFormTop = [{tag: 'input', id: 'other_plugin_remember', name: 'rememberme', type: 'hidden'}];
        const document = renderAuthForm({magic: true, remembered, sent, loginFormTop});

        document.getElementById('rememberme').checked = changedTo;
        press(document, '.fls_magic_show_btn');
        document.getElementById('fls_magic_logon').value = 'jane';
        press(document, '#fls_magic_submit');

        assert.equal(sent.length, 1);

        return sent[0].remember;
    };

    assert.equal(ask(true), 'yes');
    assert.equal(ask(false), 'no');
    assert.equal(ask(true, false), 'no');
    assert.equal(ask(false, true), 'yes');
});
