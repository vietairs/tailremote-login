import test from 'node:test';
import assert from 'node:assert/strict';

globalThis.window ??= { addEventListener() {}, removeEventListener() {} };
globalThis.document ??= {
  documentElement: { lang: 'en' },
  getElementById: () => null,
  querySelectorAll: () => [],
  addEventListener() {},
  removeEventListener() {},
};

const { SUPPORTED_LOCALES, setLocale } = await import('../web/i18n.js');
const { isPlainPage, LOGIN_EN, loadLoginText, loginErrorText, loginText, loginView } = await import('../web/login.js');
const { LOGIN_STRINGS } = await import('../web/login-strings.js');
const { api, needsSignIn } = await import('../web/api.js');

const tailscale = { login: true, damaged: false, listener: 'tailscale', methods: ['password', 'code'], passkeys: true, passkeyOldName: false };
const withPasskey = { ...tailscale, methods: ['passkey', 'password', 'code'] };
const direct = { login: true, damaged: false, listener: 'direct', methods: ['code', 'password'], passkeys: false, passkeyOldName: false };

test('a host without the state route, or with login off, keeps the access code form', () => {
  assert.deepEqual(loginView(null, { passkeys: true }), { kind: 'accessCode' });
  assert.deepEqual(loginView({ login: false, listener: 'direct', methods: ['accessCode'] }), { kind: 'accessCode' });
});

test('a damaged login offers no field and no button', () => {
  assert.deepEqual(loginView({ ...withPasskey, damaged: true, methods: [] }, { passkeys: true }), { kind: 'damaged' });
});

test('Tailscale always shows the password field, and the passkey button only when it can work', () => {
  for (const [state, passkeys, button] of [
    [withPasskey, true, true],
    [withPasskey, false, false],
    [tailscale, true, false],
  ]) {
    const view = loginView(state, { passkeys });
    assert.equal(view.field, 'either');
    assert.equal(view.passkey, button);
    assert.equal(view.lost, true);
    assert.ok(!view.warning && !view.hint && !view.change);
  }
});

test('a renamed computer is explained next to the password field', () => {
  const view = loginView({ ...tailscale, passkeyOldName: true }, { passkeys: true });
  assert.equal(view.renamed, true);
  assert.equal(view.passkey, false);
  assert.equal(view.field, 'either');
});

test('Direct Network asks for the code first and never offers a passkey', () => {
  const view = loginView({ ...direct, methods: ['passkey', 'code', 'password'] }, { passkeys: true });
  assert.equal(view.field, 'code');
  assert.equal(view.hint, true);
  assert.equal(view.change, 'usePassword');
  assert.ok(!view.passkey && !view.warning);
});

test('Direct Network shows the warning together with the password field', () => {
  const view = loginView(direct, { usePassword: true });
  assert.equal(view.field, 'password');
  assert.equal(view.warning, true);
  assert.equal(view.change, 'useCode');
});

test('only a page over plain HTTP from another computer is not encrypted', () => {
  for (const address of [
    'http://192.168.1.10:7444/', 'http://100.64.0.9:7444/', 'http://studio.local:7444/display/disp-2',
    'http://[fe80::1]:7444/', 'http://localhost.example.com/', 'http://127.0.0.1.example.com/',
  ]) assert.equal(isPlainPage(new URL(address)), true, address);
  for (const address of [
    'https://studio.tail1234.ts.net:7443/', 'https://192.168.1.10/', 'http://localhost:7442/', 'http://studio.localhost:7442/',
    'http://127.0.0.1:7442/', 'http://127.1.2.3/', 'http://[::1]:7442/',
  ]) assert.equal(isPlainPage(new URL(address)), false, address);
});

test('every error code has its own text', () => {
  const expected = {
    'login-wrong': 'That password or code is not right.',
    'login-code-expired': 'This sign-in code no longer works. Create a new one on the computer.',
    'login-ended': 'You were signed out. Sign in to continue.',
    'login-recent': 'Sign in again to change this.',
    'login-damaged': 'Sign-in is not available. Reset login on the computer.',
    'login-busy': 'The computer is busy. Try again in a moment.',
    'passkey-exists': 'This device already has a passkey for this computer. Use it next time.',
    'passkey-unknown': 'This passkey is not registered here. It may have been removed.',
    'passkey-old-name': 'This computer was renamed. Sign in with your password, then save a new passkey.',
    'passkey-failed': 'The passkey could not be checked. Try again, or use your password.',
    'passkey-cancelled': 'Passkey sign-in was cancelled. Try again, or use your password.',
    'update-tailscale': 'Open the Tailscale address to update this computer.',
  };
  for (const [code, text] of Object.entries(expected)) assert.equal(loginErrorText({ code, message: 'from the host' }), text);
  assert.equal(loginErrorText({ code: 'login-wait', retryAfter: 42 }), 'Too many tries. Try again in 42 seconds.');
  assert.equal(loginErrorText({ code: 'login-wait' }), 'Too many tries. Try again in 60 seconds.');
});

test('an unknown code keeps the message that came with it', () => {
  assert.equal(loginErrorText({ code: 'constructor', message: 'Incorrect passcode.' }), 'Incorrect passcode.');
  assert.equal(loginErrorText({ message: 'Connection lost.' }), 'Connection lost.');
});

test('every language has every login text with the same placeholders', () => {
  assert.deepEqual(['en', ...Object.keys(LOGIN_STRINGS)].sort(), [...SUPPORTED_LOCALES].sort());
  const holes = (text) => (text.match(/\{\w+\}/g) || []).sort();
  for (const [language, strings] of Object.entries(LOGIN_STRINGS)) {
    assert.deepEqual(Object.keys(strings), Object.keys(LOGIN_EN), language);
    for (const [key, text] of Object.entries(strings)) {
      assert.ok(text.trim(), `${language} ${key}`);
      assert.deepEqual(holes(text), holes(LOGIN_EN[key]), `${language} ${key}`);
    }
  }
});

test('login text follows the page language', async () => {
  const fetchBefore = globalThis.fetch;
  globalThis.fetch = async () => ({ ok: false });
  try {
    await setLocale('de');
    await loadLoginText();
    assert.equal(loginText('login-wait', { seconds: 3 }), 'Zu viele Versuche. Versuche es in 3 Sekunden erneut.');
    await setLocale('en');
    await loadLoginText();
    assert.equal(loginText('title'), 'Sign in');
  } finally {
    globalThis.fetch = fetchBefore;
  }
});

test('api passes on the code and the waiting time', async () => {
  const fetchBefore = globalThis.fetch;
  globalThis.fetch = async () => ({
    ok: false,
    status: 429,
    text: async () => '{"error":"Too many tries.","code":"login-wait","retryAfter":17}',
  });
  try {
    await assert.rejects(api('/api/auth', 'POST', { token: 'x' }), (error) =>
      error.code === 'login-wait' && error.retryAfter === 17 && !needsSignIn(error));
  } finally {
    globalThis.fetch = fetchBefore;
  }
});

test('only a missing sign-in or a damaged login opens the sign-in card', () => {
  assert.ok(needsSignIn({ status: 401 }));
  assert.ok(needsSignIn({ status: 400, authRequired: true }));
  assert.ok(needsSignIn({ status: 503, code: 'login-damaged' }));
  assert.ok(!needsSignIn({ status: 403, code: 'login-recent' }));
  assert.ok(!needsSignIn(undefined));
});
