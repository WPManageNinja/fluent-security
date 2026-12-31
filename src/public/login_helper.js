/*
 * Everything the login screens run in the browser.
 *
 * Two things pushed this into one file. The first is a bug: the second factor forms are
 * delivered to the front end as a string of HTML and installed with innerHTML, and
 * innerHTML never executes a <script>. Every ceremony that lived in an inline script
 * beside its markup therefore worked on wp-login.php, which renders server side, and
 * was inert through the [fluent_auth_login] shortcode - a passkey challenge arrived
 * with nothing on it a user could operate.
 *
 * The second is ordering. The passkey button and the magic link both move themselves
 * into the login form on DOMContentLoaded, and while they were separate bundles which
 * one landed first came down to which <script> tag the parser reached first. That is
 * what the separator between them needed a setTimeout to work around. Here the order is
 * just the order `start()` calls them in.
 *
 * So the markup now carries data only - a <script type="application/json"> island,
 * which innerHTML does preserve, because it is parsed as an element and read with
 * textContent rather than run - and all the behaviour is here, loaded once and re-bound
 * as often as the page needs.
 *
 * Google One Tap is deliberately not here; it needs Google's own SDK, and that should
 * only be fetched on pages that actually offer it.
 */

const config = () => window.fluentAuthPublic || {};

/* ------------------------------------------------------------------- small helpers */

const byId = (id) => document.getElementById(id);

/*
 * A browser does not load a page again when only the part after the # changes, or when
 * nothing does and there is a #. The login form would stay on the screen.
 */
function goTo(url) {
    const target = new URL(url, document.baseURI).href;
    const staysHere = target.includes('#') && target.split('#')[0] === window.location.href.split('#')[0];

    window.location.href = target;

    if (staysHere) {
        window.location.reload();
    }
}

/**
 * The form one of our blocks was printed into.
 *
 * Both the passkey button and the magic form arrive through `login_form` or
 * `login_form_bottom`, so whoever drew the form, our block is already inside it. Asking
 * the element rather than the page is what lets a login form that is not core's
 * `#loginform` - FluentCommunity's portal renders its own, with its own id - still get
 * the password fields hidden and its submit suppressed. On wp-login.php this resolves
 * to `#loginform` anyway, so that page is unchanged.
 *
 * The id is kept as a fallback for the one shape this cannot see: a theme that prints
 * the hook's output outside the <form> it belongs to.
 */
const hostForm = (el) => (el && el.closest('form')) || byId('loginform');

/**
 * Reads one of the JSON islands the PHP prints beside a form. Null rather than a throw:
 * an absent island just means this page is not that kind of screen.
 */
function readConfig(id) {
    // Not byId(): a post author can give any element this id, but cannot post a <script>.
    const el = document.querySelector('script[type="application/json"]#' + id);

    if (!el) {
        return null;
    }

    try {
        return JSON.parse(el.textContent);
    } catch (e) {
        return null;
    }
}

/**
 * Marks an element as wired, so a second pass leaves it alone. The challenge form is
 * re-scanned every time one replaces another in place, and binding twice would run the
 * ceremony twice.
 */
function claim(el) {
    if (!el || el.dataset.flsBound === 'yes') {
        return false;
    }

    el.dataset.flsBound = 'yes';

    return true;
}

function setText(el, text) {
    if (el) {
        el.textContent = text || '';
    }
}

/**
 * Announced on the challenge form when the server refuses what was submitted.
 *
 * The WebAuthn ceremonies disable themselves for the length of the platform prompt and
 * re-enable in their own catch, which only covers a failure on this side of the network.
 * A proof the server then rejects leaves them switched off with nothing listening, so
 * this is what tells them the attempt is over and they may be used again.
 */
const VERIFY_FAILED = 'fls:verify-failed';

/**
 * requestSubmit() so the form's own submit handler still runs; click() is the fallback
 * for browsers without it.
 *
 * The button is optional, and the case that made it so is worth naming: on a screen where
 * passkeys are the only method there is no authenticator-app pane, and the submit button
 * lived inside it. Older Safari has no requestSubmit(), so calling click() on the button
 * that is not there threw inside the success handler, landed in the catch, and told the
 * user their passkey had been cancelled - after the authenticator had already created it.
 * They then hit excludeCredentials on every retry, with an orphaned credential behind them.
 */
function submitVia(form, button) {
    if (form.requestSubmit) {
        form.requestSubmit(button || undefined);
        return;
    }

    if (button) {
        button.click();
        return;
    }

    /*
     * No requestSubmit and no button. Dispatching the event runs the form's own submit
     * handler, which is what both branches above are really for; if nothing cancels it,
     * fall through to submitting the form directly.
     */
    if (form.dispatchEvent(new Event('submit', {bubbles: true, cancelable: true}))) {
        form.submit();
    }
}

/**
 * The one way this file talks to the server.
 *
 * Resolves {ok, data} rather than the body alone, because fetch() only rejects on a
 * network failure: a 422 carrying "you are trying too much" arrives looking exactly like
 * a success, and every caller here has to tell them apart. Content-Type is left unset on
 * purpose so the browser writes the multipart boundary itself.
 */
function send(url, body) {
    return fetch(url, {
        method: 'POST',
        credentials: 'same-origin',
        body
    }).then((response) => response.json()
        .catch(() => ({}))
        .then((data) => ({ok: response.ok, data})));
}

/**
 * The same call for the endpoints that take a bare action and a few fields.
 */
function post(url, action, payload) {
    const body = new FormData();

    body.append('action', action);

    Object.keys(payload || {}).forEach((key) => body.append(key, payload[key]));

    return send(url, body);
}

/* --------------------------------------------------------------- WebAuthn helpers */

function toBuffer(value) {
    const normalised = String(value).replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalised.padEnd(normalised.length + ((4 - (normalised.length % 4)) % 4), '=');
    const binary = window.atob(padded);
    const bytes = new Uint8Array(binary.length);

    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }

    return bytes;
}

function toBase64Url(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = '';

    for (let i = 0; i < bytes.length; i++) {
        binary += String.fromCharCode(bytes[i]);
    }

    return window.btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Whether the browser can run a ceremony of this kind: 'get' to prove a credential,
 * 'create' to make one. Old browsers, webviews and any page served over plain http
 * answer no, and every caller treats that as "offer the password instead".
 */
function webAuthnSupports(kind) {
    return !!(window.PublicKeyCredential && navigator.credentials && navigator.credentials[kind]);
}

/**
 * The options a challenge was issued with, as the browser wants them. Copied rather
 * than edited in place so a retry after a cancelled prompt still has the base64 it
 * started from.
 */
function decodeRequestOptions(options) {
    const decoded = JSON.parse(JSON.stringify(options || {}));

    decoded.challenge = toBuffer(decoded.challenge);
    decoded.allowCredentials = (decoded.allowCredentials || []).map((item) => ({
        ...item,
        id: toBuffer(item.id)
    }));

    return decoded;
}

function decodeCreationOptions(options) {
    const decoded = JSON.parse(JSON.stringify(options || {}));

    decoded.challenge = toBuffer(decoded.challenge);
    decoded.user.id = toBuffer(decoded.user.id);
    decoded.excludeCredentials = (decoded.excludeCredentials || []).map((item) => ({
        ...item,
        id: toBuffer(item.id)
    }));

    return decoded;
}

function assertionPayload(credential) {
    return JSON.stringify({
        rawId: toBase64Url(credential.rawId),
        clientDataJSON: toBase64Url(credential.response.clientDataJSON),
        authenticatorData: toBase64Url(credential.response.authenticatorData),
        signature: toBase64Url(credential.response.signature),
        userHandle: credential.response.userHandle
            ? toBase64Url(credential.response.userHandle)
            : ''
    });
}

/* --------------------------------------------------------- the plugin's ajax forms */

function clearErrors() {
    document.querySelectorAll('.error.text-danger').forEach((el) => {
        el.parentNode.parentNode.classList.remove('is-error');
        el.remove();
    });
}

function toggleLoading(button) {
    if (button) {
        button.classList.toggle('fls_loading');
        button.disabled = !button.disabled;
    }
}

function showError(form, message) {
    const el = document.createElement('div');
    el.classList.add('error', 'text-danger');
    el.innerHTML = message;
    form.appendChild(el);
}

function showFieldErrors(response) {
    Object.keys(response).forEach((property) => {
        const field = byId('flt_' + property);

        if (!field) {
            return;
        }

        const el = document.createElement('div');
        el.classList.add('error', 'text-danger');
        el.innerHTML = Object.values(response[property])[0];
        field.parentNode.insertBefore(el, field.nextSibling);
        field.parentNode.parentNode.classList.add('is-error');
    });
}

/**
 * A Turnstile token is good for one check, so a form that stays on screen after a reply
 * needs a fresh one before it can be sent again.
 */
function resetTurnstile(scope) {
    if (!scope || !window.turnstile) {
        return;
    }

    scope.querySelectorAll('.cf-turnstile').forEach((el) => {
        try {
            window.turnstile.reset(el);
        } catch (e) {
            // Not rendered yet; it will fetch its own token when it is.
        }
    });
}

/**
 * A control that switches forms sits inside the part it hides, so the browser drops
 * focus to the page and the next Tab continues from where that control was. Coming
 * back from registration, that is past the login form, which comes first in the markup.
 *
 * Each field is tried rather than checked, because the browser already refuses focus to
 * a hidden, disabled or inert one, including whatever another plugin prints through
 * login_form_top. A field Tab skips, the usual honeypot, is passed over.
 */
function focusFirstField(scope) {
    const fields = scope.querySelectorAll('input, select');

    for (let i = 0; i < fields.length; i++) {
        if (fields[i].tabIndex < 0) {
            continue;
        }

        fields[i].focus();

        if (document.activeElement === fields[i]) {
            return;
        }
    }
}

/**
 * Posts one of the plugin's own forms to admin-ajax and routes the reply. `callback`
 * takes over the success case where a form needs something other than handleSuccess().
 */
function submitForm(form, submitBtnId, action, callback, errorCallback) {
    const submitBtn = byId(submitBtnId);
    const settings = config();

    toggleLoading(submitBtn);
    clearErrors();

    const data = new FormData(form);

    data.append('action', action);
    data.append('_nonce', settings.fls_login_nonce);
    data.append('_is_fls_form', 'yes');

    send(settings.ajax_url, data).then(({ok, data: response}) => {
        toggleLoading(submitBtn);
        resetTurnstile(form);

        if (ok) {
            if (callback) {
                callback(response);
            } else {
                handleSuccess(response, form);
            }

            return;
        }

        let message = response.error;

        if (!message && response.message) {
            message = response.message;
        } else if (message && response.data && response.data.status === 403) {
            message = response.message;
        }

        if (message) {
            showError(form, message);
        } else {
            showFieldErrors(response);
        }

        if (errorCallback) {
            errorCallback(response);
        }
    }).catch(() => {
        /*
         * A dropped connection, which the XHR this replaced did not handle at all - it
         * left the button spinning with nothing said. There is no server message to
         * quote here, so the form says the one true thing and stays usable.
         */
        toggleLoading(submitBtn);
        resetTurnstile(form);
        showError(form, (config().i18n || {}).network_error || 'Network error. Please try again.');

        if (errorCallback) {
            errorCallback({});
        }
    });
}

/*
 * Recovery codes are shown once and never again, so this stops on the way out rather
 * than following response.redirect straight past them. The continue button carries the
 * redirect, so leaving is still one click - it just has to be a click.
 */
function showRecoveryCodes(response, form) {
    const panel = document.createElement('div');
    panel.style.cssText = 'margin-top:16px;padding:14px;border-left:4px solid #00a32a;background:#f6f7f7;';

    const intro = document.createElement('p');
    intro.style.cssText = 'margin:0 0 10px;';
    intro.textContent = response.recovery_message || '';
    panel.appendChild(intro);

    const box = document.createElement('textarea');
    box.readOnly = true;
    box.rows = response.recovery_codes.length;
    box.style.cssText = 'width:100%;font-family:Menlo,Consolas,monospace;letter-spacing:2px;';
    // textContent, not innerHTML: nothing here is meant to be markup.
    box.textContent = response.recovery_codes.join('\n');
    box.addEventListener('click', () => box.select());
    panel.appendChild(box);

    const go = document.createElement('button');
    go.type = 'button';
    go.className = 'button button-primary button-large';
    go.style.cssText = 'display:block;width:100%;margin-top:12px;cursor:pointer;';
    go.textContent = response.recovery_continue || 'Continue';
    go.addEventListener('click', () => {
        goTo(response.redirect);
    });
    panel.appendChild(go);

    form.innerHTML = '';
    form.appendChild(panel);
    go.focus();
}

function handleSuccess(response, form) {
    if (response.recovery_codes && response.recovery_codes.length && response.redirect) {
        showRecoveryCodes(response, form);
        return;
    }

    if (response.load_2fa) {
        /*
         * innerHTML does not run <script>, which is the whole reason the ceremonies
         * live in this file. The JSON islands inside the markup survive it - they are
         * elements, not code - so re-binding is all it takes to bring the form that just
         * landed to life.
         */
        mountChallenge(response.two_fa_form, byId('fls_login_form') || form.parentElement);
        return;
    }

    if (response.redirect) {
        goTo(response.redirect);
        return;
    }

    if (response.message) {
        const el = document.createElement('div');
        el.classList.add('success', 'text-success', 'fls-text-success');
        el.innerHTML = response.message;
        form.appendChild(el);
        form.reset();
        return;
    }

    window.location.reload();
}

/* -------------------------------------------------- the passkey second factor form */

function initPasskeyChallenge() {
    const settings = readConfig('fls_passkey_config');
    const form = byId('fls_2fa_form');
    const startButton = byId('fls_passkey_start');

    if (!settings || !form || !startButton || !claim(startButton)) {
        return;
    }

    const responseField = byId('fls_passkey_response');
    const status = byId('fls_passkey_status');
    const submit = byId('fls_2fa_confirm');
    const messages = settings.messages || {};
    let busy = false;

    if (!webAuthnSupports('get')) {
        startButton.disabled = true;
        setText(status, messages.unsupported);
        return;
    }

    function run() {
        if (busy) {
            return;
        }

        busy = true;
        startButton.disabled = true;
        setText(status, messages.prompting);

        navigator.credentials.get({publicKey: decodeRequestOptions(settings.options)})
            .then((credential) => {
                setText(status, messages.verifying);
                responseField.value = assertionPayload(credential);
                submitVia(form, submit);
            })
            .catch(() => {
                busy = false;
                startButton.disabled = false;
                setText(status, messages.cancelled);
            });
    }

    startButton.addEventListener('click', run);

    /*
     * A refusal from the server ends the attempt with the ceremony already finished: the
     * catch above never fires, so without this `busy` stays true and the button stays
     * disabled. The only way back would be a reload, which raises the platform prompt
     * again unasked - a passkey that the server will not accept then looks to the user
     * like a login that asks for a fingerprint over and over and never completes.
     */
    form.addEventListener(VERIFY_FAILED, () => {
        busy = false;
        startButton.disabled = false;
        responseField.value = '';
        // The error itself is already on the form; this only clears "Checking your passkey…".
        setText(status, '');
    });

    /*
     * Raised on arrival rather than waiting for the button. The user asked for this form
     * by signing in, the platform prompt is the whole content of the screen, and the
     * button stays as the way back after a cancel. The short delay is so the page has
     * painted behind the prompt.
     */
    setTimeout(run, 150);
}

/* ------------------------------------------------------- first time 2FA enrollment */

function initEnrollment() {
    const settings = readConfig('fls_enroll_config');
    const form = byId('fls_2fa_form');
    const pane = byId('fls_enroll_passkey');

    if (!settings || !form || !pane || !claim(pane)) {
        return;
    }

    const appPane = byId('fls_enroll_app');
    const startButton = byId('fls_enroll_passkey_start');
    const status = byId('fls_enroll_passkey_status');
    const credentialField = byId('fls_enroll_credential');
    const transportField = byId('fls_enroll_transports');
    const submit = byId('fls_2fa_confirm');
    const showApp = byId('fls_enroll_show_app');
    const showPasskeyWrap = byId('fls_enroll_show_passkey_wrap');
    const showPasskey = byId('fls_enroll_show_passkey');
    const codeField = byId('fls_enroll_code');
    const messages = settings.messages || {};
    let busy = false;
    /* Set once the reader picks a pane themselves - see the platform-authenticator probe. */
    let chosen = false;

    /*
     * Whether there is anything to fall back to. The server leaves the app pane out
     * entirely when authenticator apps are switched off, so its absence is the signal
     * that the passkey offer has to carry this screen on its own - and it is rendered
     * visible in that case rather than waiting to be revealed.
     */
    const passkeyOnly = !appPane;

    /*
     * No WebAuthn at all. Normally the app is the only route and the passkey offer never
     * appears. With nothing else on the screen there is no route, and the one thing this
     * must not do is leave a required user staring at a heading and no controls - so the
     * offer stays put and says why it cannot be used.
     */
    if (!webAuthnSupports('create')) {
        if (passkeyOnly) {
            setText(status, messages.unsupported);
            if (startButton) {
                startButton.disabled = true;
            }
        }

        return;
    }

    const show = (which) => {
        // Passkey-only: there is no second pane, and this one never goes away.
        if (passkeyOnly) {
            return;
        }

        pane.style.display = which === 'passkey' ? '' : 'none';
        appPane.style.display = which === 'passkey' ? 'none' : '';
    };

    /*
     * Clearing these is what keeps the app fallback usable. The field is only emptied by
     * the create() catch, so a credential the *server* rejects - a challenge that
     * expired, an authenticator it would not verify - stays in the form. The user then
     * switches to the app, types a correct code, and verifyProof() sees a credential
     * still sitting there and takes the passkey branch again, failing the same way every
     * time. With this the only route to a session, that is not a wrong answer: it is an
     * account that cannot be signed into until somebody thinks to reload.
     */
    const clearCredential = () => {
        credentialField.value = '';
        transportField.value = '';
    };

    if (showApp) {
        showApp.addEventListener('click', (event) => {
            chosen = true;
            event.preventDefault();
            clearCredential();
            show('app');
        });
    }

    // Belt and braces: typing a code is an unambiguous statement of which route is being
    // taken, whichever pane happens to be on screen.
    if (codeField) {
        codeField.addEventListener('input', clearCredential);
    }

    if (showPasskey) {
        showPasskey.addEventListener('click', (event) => {
            event.preventDefault();
            chosen = true;
            show('passkey');
        });
    }

    /*
     * A platform authenticator - Touch ID, Windows Hello, an Android screen lock - is
     * the case where a passkey is both possible and easier than anything else, so it
     * leads. Without one a passkey may still work from a security key or a phone, so the
     * offer stays reachable by link rather than leading.
     */
    if (showPasskeyWrap) {
        showPasskeyWrap.style.display = '';
    }

    /*
     * Leading with the passkey is for machines that can answer one without being asked to
     * find a security key. Where the app is not on this decides nothing - the offer is
     * already the whole screen - and asking would only risk hiding it.
     */
    if (!passkeyOnly) {
        PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
            .then((available) => {
                /*
                 * Only if they have not already picked a pane themselves. This promise can
                 * take a few hundred milliseconds to settle - Windows Hello is the slow one -
                 * which is long enough for somebody to read the app pane, click through to it
                 * and start scanning the QR code. Switching panes under them at that point
                 * takes the code off the screen mid-scan with no explanation.
                 */
                if (available && !chosen) {
                    show('passkey');
                }
            })
            .catch(() => {
                // Left on the authenticator app, which always works.
            });
    }

    startButton.addEventListener('click', () => {
        if (busy) {
            return;
        }

        busy = true;
        startButton.disabled = true;
        setText(status, messages.prompting);

        navigator.credentials.create({publicKey: decodeCreationOptions(settings.options)})
            .then((credential) => {
                setText(status, messages.saving);

                const transports = credential.response.getTransports
                    ? credential.response.getTransports()
                    : [];

                transportField.value = JSON.stringify(transports || []);
                credentialField.value = JSON.stringify({
                    rawId: toBase64Url(credential.rawId),
                    clientDataJSON: toBase64Url(credential.response.clientDataJSON),
                    attestationObject: toBase64Url(credential.response.attestationObject)
                });

                submitVia(form, submit);
            })
            .catch(() => {
                busy = false;
                startButton.disabled = false;
                clearCredential();
                setText(status, messages.cancelled);
            });
    });

    /* The same refusal the challenge form handles - see initPasskeyChallenge(). */
    form.addEventListener(VERIFY_FAILED, () => {
        busy = false;
        startButton.disabled = false;
        clearCredential();
        setText(status, '');
    });
}

/* ------------------------------------------ the standalone 2FA setup page */

/**
 * The passkey offer on wp-login.php?action=fls_2fa_setup.
 *
 * Near enough to initEnrollment() to look like a duplicate, and different in the one way
 * that matters: this screen has a session, so it is an ordinary form POST back to the
 * same page rather than a step inside a login. There is no `login_hash` to answer for,
 * no attempt cap behind it, and no VERIFY_FAILED to listen for - a rejected credential
 * comes back as a rendered notice on a fresh page, with a fresh challenge.
 *
 * Which is also why it does not simply reuse that function: sharing it would mean
 * threading "is there a login attempt behind this" through every branch, and the branch
 * that got it wrong would be the one that signs somebody in.
 */
function initSetupPasskey() {
    const settings = readConfig('fls_setup_passkey_config');
    const form = byId('fls_totp_setup');
    const pane = byId('fls_setup_passkey');

    if (!settings || !form || !pane || !claim(pane)) {
        return;
    }

    const appPane = byId('fls_setup_app');
    const startButton = byId('fls_setup_passkey_start');
    const status = byId('fls_setup_passkey_status');
    const credentialField = byId('fls_setup_credential');
    const transportField = byId('fls_setup_transports');
    const submit = byId('fls_totp_submit');
    const showApp = byId('fls_setup_show_app');
    const showPasskeyWrap = byId('fls_setup_show_passkey_wrap');
    const showPasskey = byId('fls_setup_show_passkey');
    const codeField = byId('fls_totp_confirm_code');
    const messages = settings.messages || {};
    let busy = false;
    /* Set once the reader picks a pane themselves - see the platform-authenticator probe. */
    let chosen = false;

    /*
     * The server leaves the app pane out entirely where authenticator apps are off - or
     * where the secret could not be generated - so its absence is the signal that the
     * passkey offer carries this screen alone, and it is rendered visible in that case
     * rather than waiting to be revealed.
     */
    const passkeyOnly = !appPane;

    if (!webAuthnSupports('create')) {
        /*
         * With nothing else on the screen there is no route at all, and the one thing
         * this must not do is leave a required user staring at a heading and a button
         * that cannot work. So the offer stays put and says why.
         */
        if (passkeyOnly) {
            setText(status, messages.unsupported);

            if (startButton) {
                startButton.disabled = true;
            }
        }

        return;
    }

    const show = (which) => {
        // Passkey-only: there is no second pane, and this one never goes away.
        if (passkeyOnly) {
            return;
        }

        pane.style.display = which === 'passkey' ? '' : 'none';
        appPane.style.display = which === 'passkey' ? 'none' : '';
    };

    /*
     * Keeps the app route usable after a passkey the *server* rejects. The field is only
     * emptied by the create() catch, so a credential that fails verification stays in the
     * form; the user switches to the app, types a correct code, and processSubmission()
     * sees a credential still sitting there and takes the passkey branch again - failing
     * the same way every time.
     */
    const clearCredential = () => {
        credentialField.value = '';
        transportField.value = '';
    };

    if (showApp) {
        showApp.addEventListener('click', (event) => {
            chosen = true;
            event.preventDefault();
            clearCredential();
            show('app');
        });
    }

    // Belt and braces: typing a code is an unambiguous statement of which route is being
    // taken, whichever pane happens to be on screen.
    if (codeField) {
        codeField.addEventListener('input', clearCredential);
    }

    if (showPasskey) {
        showPasskey.addEventListener('click', (event) => {
            event.preventDefault();
            chosen = true;
            show('passkey');
        });
    }

    if (showPasskeyWrap) {
        showPasskeyWrap.style.display = '';
    }

    /*
     * A platform authenticator - Touch ID, Windows Hello, an Android screen lock - is the
     * case where a passkey is both possible and easier than anything else, so it leads.
     * Without one a passkey may still work from a security key or a phone, so the offer
     * stays reachable by the link rather than leading.
     */
    if (!passkeyOnly) {
        PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
            .then((available) => {
                /*
                 * Only if they have not already picked a pane themselves. This promise can
                 * take a few hundred milliseconds to settle - Windows Hello is the slow one -
                 * which is long enough for somebody to read the app pane, click through to it
                 * and start scanning the QR code. Switching panes under them at that point
                 * takes the code off the screen mid-scan with no explanation.
                 */
                if (available && !chosen) {
                    show('passkey');
                }
            })
            .catch(() => {
                // Left on the authenticator app, which always works.
            });
    }

    startButton.addEventListener('click', () => {
        if (busy) {
            return;
        }

        busy = true;
        startButton.disabled = true;
        setText(status, messages.prompting);

        navigator.credentials.create({publicKey: decodeCreationOptions(settings.options)})
            .then((credential) => {
                setText(status, messages.saving);

                const transports = credential.response.getTransports
                    ? credential.response.getTransports()
                    : [];

                transportField.value = JSON.stringify(transports || []);
                credentialField.value = JSON.stringify({
                    rawId: toBase64Url(credential.rawId),
                    clientDataJSON: toBase64Url(credential.response.clientDataJSON),
                    attestationObject: toBase64Url(credential.response.attestationObject)
                });

                submitVia(form, submit);
            })
            .catch(() => {
                busy = false;
                startButton.disabled = false;
                clearCredential();
                setText(status, messages.cancelled);
            });
    });
}

/* -------------------------------------------- the passkey button on the login form */

function initPasskeyLogin() {
    const settings = readConfig('fls_passkey_login_config');
    const wrap = byId('fls_passkey_login');
    const button = byId('fls_passkey_login_button');

    if (!settings || !wrap || !button || !claim(button)) {
        return false;
    }

    const status = byId('fls_passkey_login_status');
    const messages = settings.messages || {};
    let busy = false;

    /*
     * Hidden until the browser has been asked, rather than shown and then withdrawn.
     * Somewhere without WebAuthn should see the ordinary password form and no sign that
     * something was missing.
     */
    if (!webAuthnSupports('get')) {
        return false;
    }

    wrap.style.display = '';

    /*
     * wp-login.php only. `login_form` fires between the password field and the submit
     * button, so on that page the block has to be moved down past it. A wp_login_form()
     * form gives us a hook that is already at the bottom, so there is nothing to move.
     */
    const loginForm = settings.move ? hostForm(wrap) : null;

    if (loginForm) {
        loginForm.appendChild(wrap);
    }

    const reset = (message) => {
        busy = false;
        button.disabled = false;
        setText(status, message);
    };

    function run() {
        if (busy) {
            return;
        }

        busy = true;
        button.disabled = true;
        setText(status, messages.prompting);

        const send = (action, payload) => post(settings.ajaxUrl, action, {
            _nonce: settings.nonce,
            ...payload
        });

        send(settings.challenge, {}).then(({data: result}) => {
            if (!result || !result.success) {
                // The server's reason when it gave one: "this page has expired" tells the user to reload.
                reset(result && result.data && result.data.message ? result.data.message : messages.failed);
                return;
            }

            const options = decodeRequestOptions(result.data.options);

            /*
             * Left empty on purpose - see PasskeyLogin. The authenticator is being asked
             * what it holds for this site, not to answer for a credential the page has
             * already named.
             */
            delete options.allowCredentials;

            return navigator.credentials.get({publicKey: options})
                .then((credential) => {
                    setText(status, messages.verifying);

                    return send(settings.verify, {
                        token: result.data.token,
                        redirect_to: settings.redirectTo,
                        webauthn_response: assertionPayload(credential)
                    });
                })
                .then(({data: verified}) => {
                    if (verified && verified.success && verified.data && verified.data.redirect) {
                        goTo(verified.data.redirect);
                        return;
                    }

                    reset(verified && verified.data && verified.data.message
                        ? verified.data.message
                        : messages.failed);
                });
        }).catch(() => {
            /*
             * A cancelled prompt, a browser that found nothing to offer and a network
             * failure all arrive here. None of them is worth an alarming message: the
             * password form is still on the page underneath, and "try again or use your
             * password" is the only useful thing to say about any of them.
             */
            reset(messages.cancelled);
        });
    }

    button.addEventListener('click', run);

    return true;
}

/* ------------------------------------------------------------------- magic login */

function initMagicLogin(passkeyButtonShowing) {
    const settings = config().magic;
    const magicLogin = byId('fls_magic_login');

    /*
     * Every login view loads this script, but only the ones carrying the magic form have
     * anything for it to do.
     */
    if (!settings || !magicLogin || !claim(magicLogin)) {
        return;
    }

    const loginForm = hostForm(magicLogin);
    const initialWrapper = document.querySelector('.fls_magic_initial');
    const formWrapper = document.querySelector('.fls_magic_login_form');
    const showMagic = document.querySelector('.fls_magic_show_btn');
    const showRegular = document.querySelector('.fls_magic_show_regular');
    const logon = byId('fls_magic_logon');
    const nonceField = byId('fls_magic_logon_nonce');
    const remember = loginForm ? loginForm.querySelector('input[type=checkbox][name=rememberme]') : null;

    const openMagic = () => {
        if (initialWrapper) {
            initialWrapper.style.display = 'none';
        }

        if (formWrapper) {
            formWrapper.style.display = 'block';
        }

        if (loginForm) {
            loginForm.classList.add('showing_magic_form');
        }
    };

    if (loginForm) {
        /*
         * Appended after the passkey button, which start() has already placed, so the
         * alternatives read in the order the settings screen lists them.
         */
        loginForm.appendChild(magicLogin);

        loginForm.addEventListener('submit', function (e) {
            if (this.classList.contains('showing_magic_form')) {
                e.preventDefault();
                return false;
            }
        });

        if (settings.is_primary) {
            openMagic();
        }
    }

    magicLogin.style.display = 'block';

    /*
     * The passkey button opens the run of alternatives with a separator of its own, and
     * this block prints one for the case where that button never appears. Exactly one of
     * them should be on the page, and it is the lower one that goes.
     */
    if (passkeyButtonShowing) {
        const duplicate = magicLogin.querySelector('.fls_or_wrap');

        if (duplicate) {
            duplicate.style.display = 'none';
        }
    }

    if (showMagic) {
        showMagic.addEventListener('click', (e) => {
            e.preventDefault();
            openMagic();

            if (logon) {
                logon.focus();
            }
        });
    }

    if (showRegular) {
        showRegular.addEventListener('click', (e) => {
            e.preventDefault();

            if (initialWrapper) {
                initialWrapper.style.display = 'block';
            }

            if (formWrapper) {
                formWrapper.style.display = 'none';
            }

            if (loginForm) {
                loginForm.classList.remove('showing_magic_form');
            }

            const password = byId('user_pass');

            if (password) {
                password.disabled = false;
            }

            if (loginForm) {
                focusFirstField(loginForm);
            }
        });
    }

    if (logon) {
        // Enter in the email field would submit the password form behind this one.
        logon.addEventListener('keyup', (e) => {
            if (e.key === 'Enter') {
                e.preventDefault();
                return false;
            }
        });
    }

    const submitButton = byId('fls_magic_submit');

    if (!submitButton) {
        return;
    }

    const setSuccess = (data) => {
        const panel = document.createElement('div');
        panel.className = 'login_magic_success';

        const icon = document.createElement('div');
        icon.className = 'login_success_icon';
        const img = document.createElement('img');
        img.src = settings.success_icon;
        icon.appendChild(img);

        const heading = document.createElement('div');
        heading.className = 'login_success_heading';
        const h3 = document.createElement('h3');
        // textContent throughout: this is a server message, not markup.
        h3.textContent = data.heading || '';
        heading.appendChild(h3);

        const message = document.createElement('div');
        message.className = 'login_success_message';
        const p = document.createElement('p');
        p.textContent = data.message || '';
        message.appendChild(p);

        panel.append(icon, heading, message);

        formWrapper.innerHTML = '';
        formWrapper.appendChild(panel);
    };

    const redirectTarget = () => {
        const fromLogin = loginForm ? loginForm.querySelector('input[name=redirect_to]') : null;

        if (fromLogin && fromLogin.value) {
            return fromLogin.value;
        }

        const fromMagic = magicLogin.querySelector('input[name=redirect_to]');

        return fromMagic ? fromMagic.value : '';
    };

    submitButton.addEventListener('click', (e) => {
        e.preventDefault();

        if (!logon.value) {
            window.alert(settings.empty_text);
            return;
        }

        const previous = submitButton.textContent;
        submitButton.dataset.prevText = previous;
        submitButton.classList.add('fls_loading');
        submitButton.textContent = settings.wait_text;
        submitButton.disabled = true;

        const payload = {
            email: logon.value,
            redirect_to: redirectTarget(),
            _nonce: nonceField ? nonceField.value : ''
        };

        if (remember) {
            payload.remember = remember.checked ? 'yes' : 'no';
        }

        post(config().ajax_url, 'fls_magic_send_magic_email', payload).then(({ok, data}) => {
            if (ok) {
                setSuccess(data);
                return;
            }

            // Rate limited, unknown address, magic login switched off: the endpoint
            // says which, and saying it is more use than a generic failure.
            window.alert(data.message || settings.empty_text);
        }).catch(() => {
            window.alert(settings.empty_text);
        }).finally(() => {
            submitButton.classList.remove('fls_loading');
            submitButton.textContent = previous;
            submitButton.disabled = false;
        });
    });
}

/* --------------------------------------------------------------- the lockout help */

/**
 * The wp-config line that lifts a second factor, shown only after a wait.
 *
 * Offering it the moment the challenge appears would teach every user that the way past
 * a second factor is to edit a file. The delay is the whole point of the feature, so the
 * server sets it and this only honours it.
 */
function initLockoutHelp() {
    const help = byId('fls_lockout_help');

    if (!help || !claim(help)) {
        return;
    }

    const delay = parseInt(help.dataset.flsDelay, 10);

    window.setTimeout(() => {
        help.style.display = '';
    }, isNaN(delay) ? 0 : delay);
}

/* ------------------------------------------------------------------- the challenge */

/**
 * Everything that has to run again when a form is swapped in after load. Safe to call
 * as often as the page likes: each initialiser claims its own root element and returns
 * early once it has wired it.
 */
function initChallenge() {
    const form = byId('fls_2fa_form');

    if (form && claim(form)) {
        form.addEventListener('submit', (event) => {
            event.preventDefault();
            submitForm(form, 'fls_2fa_confirm', 'fluent_auth_2fa_verify', null, () => {
                /*
                 * The server refused what was submitted. Whatever collected the proof - a
                 * passkey ceremony, an enrollment ceremony - disabled itself while the
                 * authenticator was busy and has no other way of hearing that the attempt
                 * is over. Announced on the form rather than called directly because the
                 * two ceremonies claim their own elements and may not both be present.
                 */
                form.dispatchEvent(new CustomEvent(VERIFY_FAILED));
            });
        });
    }

    initPasskeyChallenge();
    initEnrollment();
    initLockoutHelp();
}

/**
 * Installs a challenge that arrived as html and brings it to life.
 *
 * Exported on `window.fluentAuthLogin` because the form a challenge interrupts is not
 * always ours. A host that renders its own login form and posts it to its own
 * admin-ajax action - FluentCommunity's portal is the case this was written for - gets
 * `two_fa_form` back in that reply, and without this it has the markup and no way to
 * wire it: the ceremonies live in this file precisely because innerHTML will not run a
 * <script>, so a host that simply assigns the html gets a form nobody can operate.
 *
 * @param html {string} the `two_fa_form` from the login reply
 * @param container {Element} where to put it - not a <form>, since the markup carries
 *                            its own and the parser drops a nested one
 * @return {boolean} false when there was nowhere to put it
 */
function mountChallenge(html, container) {
    if (!container || !html) {
        return false;
    }

    container.innerHTML = html;
    initChallenge();

    return true;
}

/* ------------------------------------------------------------------ the shortcodes */

function initShortcodeForms() {
    /*
     * Scoped to the shortcode's own wrapper, and deliberately so. This file is loaded on
     * wp-login.php too, where `loginform` is core's real login form - binding to it there
     * would quietly turn every sign in on the site into an admin-ajax POST to a handler
     * meant only for the shortcode, which refuses outright when the front end forms are
     * switched off.
     */
    const loginForm = document.querySelector('#fls_login_form #loginform');
    const registrationForm = byId('flsRegistrationForm');
    const resetPasswordForm = byId('flsResetPasswordForm');

    if (loginForm && claim(loginForm)) {
        const i18n = config().i18n || {};
        const login = loginForm.querySelector('#user_login');
        const password = loginForm.querySelector('#user_pass');

        if (login && i18n.Username_or_Email) {
            login.placeholder = i18n.Username_or_Email;
        }

        if (password && i18n.Password) {
            password.placeholder = i18n.Password;
        }

        loginForm.addEventListener('submit', (event) => {
            event.preventDefault();
            submitForm(loginForm, 'wp-submit', 'fluent_auth_login');
        });
    }

    if (registrationForm && claim(registrationForm)) {
        registrationForm.addEventListener('submit', (event) => {
            event.preventDefault();

            const verifyBtn = byId('fls_verification_submit');
            toggleLoading(verifyBtn);

            submitForm(registrationForm, 'fls_submit', 'fluent_auth_signup', (response) => {
                toggleLoading(verifyBtn);

                if (!response.verifcation_html) {
                    handleSuccess(response, registrationForm);
                    return;
                }

                const el = document.createElement('div');
                el.innerHTML = response.verifcation_html;
                registrationForm.appendChild(el);

                registrationForm.querySelectorAll('.fls_registration_fields')
                    .forEach((fields) => {
                        fields.style.display = 'none';
                    });
            }, () => toggleLoading(verifyBtn));
        });
    }

    if (resetPasswordForm && claim(resetPasswordForm)) {
        resetPasswordForm.addEventListener('submit', (event) => {
            event.preventDefault();
            submitForm(resetPasswordForm, 'fls_reset_pass', 'fluent_auth_rp');
        });
    }

    const toggles = {
        fls_show_signup: '.fls_registration_wrapper',
        fls_show_reset_password: '.fls_reset_pass_wrapper',
        fls_show_login: '.fls_login_wrapper'
    };

    Object.keys(toggles).forEach((id) => {
        const trigger = byId(id);

        if (!trigger || !claim(trigger)) {
            return;
        }

        trigger.addEventListener('click', function (event) {
            event.preventDefault();
            this.parentNode.parentNode.classList.toggle('hide');

            const shown = document.querySelector(toggles[id]);
            shown.classList.toggle('hide');
            // Rendered while hidden, and its token may have run out since.
            resetTurnstile(shown);
            focusFirstField(shown);
        });
    });
}

/* ------------------------------------------------------------------------- startup */

/**
 * The order here is the order the alternatives appear under the password form, which is
 * the whole reason these share a file.
 */
function start() {
    initShortcodeForms();
    initChallenge();

    /*
     * Not in initChallenge(), which is the set that has to run again when a form arrives
     * over the wire. This screen is server rendered and never replaced in place.
     */
    initSetupPasskey();

    const passkeyButtonShowing = initPasskeyLogin();

    initMagicLogin(passkeyButtonShowing);
}

/*
 * The seam for a host that owns its own login form. Everything else here binds to
 * markup we printed; these two are for a caller who has our html but not our DOM. Kept
 * to the smallest surface that makes a third-party challenge answerable, because
 * anything published here has to keep working.
 */
window.fluentAuthLogin = window.fluentAuthLogin || {
    mountChallenge: mountChallenge,
    initChallenge: initChallenge
};

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', start);
} else {
    start();
}
