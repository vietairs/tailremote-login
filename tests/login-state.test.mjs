import test from 'node:test';
import assert from 'node:assert/strict';

const button = { hidden: true, setAttribute() {} };
const saved = new Map();
globalThis.localStorage = {
  getItem: (key) => saved.get(key) ?? null,
  setItem: (key, value) => saved.set(key, value),
  removeItem: (key) => saved.delete(key),
};
globalThis.window = { addEventListener() {}, removeEventListener() {} };
globalThis.document = {
  documentElement: { lang: 'en' },
  getElementById: () => button,
  querySelectorAll: () => [],
  addEventListener() {},
  removeEventListener() {},
};

const { loginState, refreshLogin } = await import('../web/login.js');

const LOGIN_ON = 'tailremote.loginOn';
const on = { login: true, damaged: false, listener: 'tailscale', methods: ['password', 'code'], passkeys: true };
let asked = 0;

function answer(status, body) {
  globalThis.fetch = async () => {
    ++asked;
    if (!status) throw new TypeError('dropped');
    return { ok: status < 400, status, text: async () => JSON.stringify(body) };
  };
}

test('a host that does not mention a login is not asked about it', async () => {
  answer(200, on);
  await refreshLogin({});
  await refreshLogin({ login: false });
  assert.equal(asked, 0);
  assert.equal(button.hidden, true);
});

test('the device list appears as soon as the host says that login is on', async () => {
  answer(200, on);
  await refreshLogin({ login: true });
  assert.equal(button.hidden, false);
  assert.equal(saved.get(LOGIN_ON), '1');
});

test('a passing failure keeps what is known about the login', async () => {
  for (const [status, body] of [[0], [500, {}], [503, { code: 'login-busy' }], [429, { code: 'login-wait' }]]) {
    answer(status, body);
    await refreshLogin({});
    assert.equal(loginState()?.login, true, `HTTP ${status}`);
    assert.equal(saved.get(LOGIN_ON), '1', `HTTP ${status}`);
    assert.equal(button.hidden, false, `HTTP ${status}`);
  }
});

test('an answer without a login forgets it', async () => {
  for (const [status, body] of [
    [200, { login: false }],
    [404, {}],
    [401, { authRequired: true }],
    [429, { authRequired: true }],
  ]) {
    answer(200, on);
    await refreshLogin({ login: true });
    answer(status, body);
    await refreshLogin({});
    assert.ok(!loginState()?.login, `HTTP ${status}`);
    assert.equal(saved.has(LOGIN_ON), false, `HTTP ${status}`);
    assert.equal(button.hidden, true, `HTTP ${status}`);
  }
});
