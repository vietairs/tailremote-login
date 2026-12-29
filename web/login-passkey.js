import { api } from './api.js';

const toBytes = (text) => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const toText = (buffer) =>
  btoa(String.fromCharCode(...new Uint8Array(buffer))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

export function canUsePasskeys() {
  return Boolean(globalThis.isSecureContext && globalThis.PublicKeyCredential && navigator.credentials?.create);
}

const failure = (code) => Object.assign(new Error(code), { code });

async function prompt(action, options) {
  try {
    const credential = await navigator.credentials[action]({ publicKey: options });
    if (credential) return credential;
  } catch (error) {
    if (error?.name === 'NotAllowedError' || error?.name === 'AbortError') throw failure('passkey-cancelled');
    if (error?.name === 'InvalidStateError' && action === 'create') throw failure('passkey-exists');
  }
  throw failure('passkey-failed');
}

function deviceName() {
  const agent = navigator.userAgent || '';
  // An iPad asks for desktop pages and then calls itself a Mac.
  const isPad = /iPad/.test(agent) || (/Macintosh/.test(agent) && navigator.maxTouchPoints > 1);
  // Android also calls itself Linux, and Edge also Chrome. So the more exact name comes first.
  const first = (names) => names.find((name) => agent.includes(name)) || '';
  const device = isPad ? 'iPad' : first(['iPhone', 'Android', 'Windows', 'CrOS', 'Macintosh', 'Linux']);
  const browser = first(['Edg', 'Firefox', 'FxiOS', 'CriOS', 'Chrome', 'Safari']);
  const names = { Macintosh: 'Mac', CrOS: 'ChromeOS', Edg: 'Edge', FxiOS: 'Firefox', CriOS: 'Chrome' };
  return [device, browser].filter(Boolean).map((name) => names[name] || name).join(' · ') || 'TailRemote';
}

export async function signInWithPasskey() {
  const options = await api('/api/auth/passkey/options', 'POST', {});
  const { id, response } = await prompt('get', { ...options, challenge: toBytes(options.challenge) });
  const reply = {
    id,
    clientDataJSON: toText(response.clientDataJSON),
    authenticatorData: toText(response.authenticatorData),
    signature: toText(response.signature),
  };
  if (response.userHandle?.byteLength) reply.userHandle = toText(response.userHandle);
  await api('/api/auth/passkey', 'POST', reply);
}

export async function savePasskey() {
  const options = await api('/api/auth/passkeys/options', 'POST', {});
  const { id, response } = await prompt('create', {
    ...options,
    challenge: toBytes(options.challenge),
    user: { ...options.user, id: toBytes(options.user.id) },
    excludeCredentials: (options.excludeCredentials || []).map((item) => ({ ...item, id: toBytes(item.id) })),
  });
  // Some password manager extensions leave these out. The host needs all three.
  const publicKey = response.getPublicKey?.();
  const authenticatorData = response.getAuthenticatorData?.();
  const algorithm = response.getPublicKeyAlgorithm?.();
  const offered = options.pubKeyCredParams.some(({ alg }) => alg === algorithm);
  if (!publicKey || !authenticatorData || !offered) throw failure('passkey-failed');
  await api('/api/auth/passkeys', 'POST', {
    id,
    publicKey: toText(publicKey),
    algorithm,
    clientDataJSON: toText(response.clientDataJSON),
    authenticatorData: toText(authenticatorData),
    name: deviceName(),
  });
}
