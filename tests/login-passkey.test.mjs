import test from 'node:test';
import assert from 'node:assert/strict';

globalThis.window ??= { addEventListener() {}, removeEventListener() {} };
Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { userAgent: '', languages: ['en'] } });

const { canUsePasskeys, savePasskey, signInWithPasskey } = await import('../web/login-passkey.js');

// 0xfb 0xff needs both characters that differ between base64 and base64url.
const bytes = (...values) => new Uint8Array(values).buffer;
const RAW = bytes(0xfb, 0xff, 1);
const TEXT = '-_8B';

const signInOptions = { challenge: TEXT, rpId: 'studio.tail1234.ts.net', timeout: 300000, userVerification: 'required' };
const saveOptions = {
  challenge: TEXT,
  rp: { id: 'studio.tail1234.ts.net', name: 'studio' },
  user: { id: TEXT, name: 'studio', displayName: 'studio' },
  pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
  excludeCredentials: [{ type: 'public-key', id: TEXT }],
  authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
  attestation: 'none',
  timeout: 300000,
};

function browser(t, { options, credentials, userAgent = '', maxTouchPoints = 0 }) {
  const sent = [];
  const fetchBefore = globalThis.fetch;
  Object.assign(navigator, { credentials, userAgent, maxTouchPoints });
  globalThis.fetch = async (path, { body }) => {
    sent.push([path, JSON.parse(body)]);
    return { ok: true, status: 200, text: async () => JSON.stringify(sent.length === 1 ? options : { ok: true }) };
  };
  t.after(() => { globalThis.fetch = fetchBefore; });
  return sent;
}

const created = (extra = {}) => ({
  id: TEXT,
  response: {
    clientDataJSON: RAW,
    getPublicKey: () => RAW,
    getPublicKeyAlgorithm: () => -7,
    getAuthenticatorData: () => RAW,
    ...extra,
  },
});

test('signing in decodes the challenge and sends every reply field as base64url', async (t) => {
  let asked;
  const sent = browser(t, {
    options: signInOptions,
    credentials: {
      get: async ({ publicKey }) => {
        asked = publicKey;
        return { id: TEXT, response: { clientDataJSON: RAW, authenticatorData: RAW, signature: RAW, userHandle: RAW } };
      },
    },
  });
  await signInWithPasskey();
  assert.deepEqual([...asked.challenge], [0xfb, 0xff, 1]);
  assert.equal(asked.rpId, signInOptions.rpId);
  assert.equal(asked.userVerification, 'required');
  assert.deepEqual(sent, [
    ['/api/auth/passkey/options', {}],
    ['/api/auth/passkey', { id: TEXT, clientDataJSON: TEXT, authenticatorData: TEXT, signature: TEXT, userHandle: TEXT }],
  ]);
});

test('a missing user ID is left out', async (t) => {
  const sent = browser(t, {
    options: signInOptions,
    credentials: { get: async () => ({ id: TEXT, response: { clientDataJSON: RAW, authenticatorData: RAW, signature: RAW, userHandle: null } }) },
  });
  await signInWithPasskey();
  assert.ok(!('userHandle' in sent[1][1]));
});

test('saving sends the public key, the algorithm and a device name', async (t) => {
  let asked;
  const sent = browser(t, {
    options: saveOptions,
    credentials: { create: async ({ publicKey }) => { asked = publicKey; return created(); } },
    userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15',
    maxTouchPoints: 5,
  });
  await savePasskey();
  assert.deepEqual([...asked.user.id], [0xfb, 0xff, 1]);
  assert.deepEqual([...asked.excludeCredentials[0].id], [0xfb, 0xff, 1]);
  assert.deepEqual(asked.authenticatorSelection, saveOptions.authenticatorSelection);
  assert.deepEqual(sent[1], ['/api/auth/passkeys', {
    id: TEXT, publicKey: TEXT, algorithm: -7, clientDataJSON: TEXT, authenticatorData: TEXT, name: 'iPad · Safari',
  }]);
});

test('a new passkey has the name of its device and browser', async (t) => {
  const chrome = 'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0';
  for (const [userAgent, name] of [
    [`Mozilla/5.0 (Linux; Android 15; Pixel 9) ${chrome} Mobile Safari/537.36`, 'Android · Chrome'],
    ['Mozilla/5.0 (Android 15; Mobile; rv:150.0) Gecko/150.0 Firefox/150.0', 'Android · Firefox'],
    [`Mozilla/5.0 (Windows NT 10.0; Win64; x64) ${chrome} Safari/537.36 Edg/150.0.0.0`, 'Windows · Edge'],
    [`Mozilla/5.0 (Windows NT 10.0; Win64; x64) ${chrome} Safari/537.36`, 'Windows · Chrome'],
    [`Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) ${chrome} Safari/537.36`, 'ChromeOS · Chrome'],
    ['Mozilla/5.0 (X11; Linux x86_64; rv:150.0) Gecko/20100101 Firefox/150.0', 'Linux · Firefox'],
    ['Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/150.0 Mobile/15E148 Safari/604.1', 'iPhone · Chrome'],
    ['', 'TailRemote'],
  ]) {
    const sent = browser(t, { options: saveOptions, credentials: { create: async () => created() }, userAgent });
    await savePasskey();
    assert.equal(sent[1][1].name, name);
  }
});

test('a device without ES256 saves an RS256 key', async (t) => {
  const sent = browser(t, {
    options: saveOptions,
    credentials: { create: async () => created({ getPublicKeyAlgorithm: () => -257 }) },
  });
  await savePasskey();
  assert.equal(sent[1][1].algorithm, -257);
  assert.equal(sent[1][1].publicKey, TEXT);
});

test('a reply without the key, its data or an offered algorithm is refused before anything is sent', async (t) => {
  for (const extra of [
    { getPublicKey: undefined },
    { getPublicKey: () => null },
    { getAuthenticatorData: undefined },
    { getPublicKeyAlgorithm: undefined },
    { getPublicKeyAlgorithm: () => -8 },
  ]) {
    const sent = browser(t, { options: saveOptions, credentials: { create: async () => created(extra) } });
    await assert.rejects(savePasskey(), { code: 'passkey-failed' });
    assert.equal(sent.length, 1);
  }
});

test('browser errors become login codes', async (t) => {
  const thrown = (name) => async () => { throw Object.assign(new Error(name), { name }); };
  for (const [run, action, name, code] of [
    [signInWithPasskey, 'get', 'NotAllowedError', 'passkey-cancelled'],
    [signInWithPasskey, 'get', 'AbortError', 'passkey-cancelled'],
    [signInWithPasskey, 'get', 'InvalidStateError', 'passkey-failed'],
    [signInWithPasskey, 'get', 'SecurityError', 'passkey-failed'],
    [savePasskey, 'create', 'NotAllowedError', 'passkey-cancelled'],
    [savePasskey, 'create', 'InvalidStateError', 'passkey-exists'],
    [savePasskey, 'create', 'NotSupportedError', 'passkey-failed'],
  ]) {
    browser(t, { options: action === 'get' ? signInOptions : saveOptions, credentials: { [action]: thrown(name) } });
    await assert.rejects(run(), { code });
  }
});

test('passkeys need a secure page and browser support', () => {
  Object.assign(navigator, { credentials: { create() {} } });
  globalThis.PublicKeyCredential = class {};
  globalThis.isSecureContext = false;
  assert.equal(canUsePasskeys(), false);
  globalThis.isSecureContext = true;
  assert.equal(canUsePasskeys(), true);
  delete globalThis.PublicKeyCredential;
  assert.equal(canUsePasskeys(), false);
  delete globalThis.isSecureContext;
});
