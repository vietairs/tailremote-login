import { api, needsSignIn } from './api.js';
import { getLanguage, onLanguageChange, t } from './i18n.js';
import { canUsePasskeys, savePasskey, signInWithPasskey } from './login-passkey.js';
import { initSourceLinks } from './source-link.js';

const $ = (id) => document.getElementById(id);
const OFFERED = 'tailremote.passkeyOffered';
const LOGIN_ON = 'tailremote.loginOn';

// The other languages are in login-strings.js. They ship with the host, unlike web/i18n/.
export const LOGIN_EN = {
  title: 'Sign in',
  usePasskey: 'Use a passkey',
  or: 'or',
  either: 'Password or sign-in code',
  code: 'Sign-in code',
  password: 'Password',
  working: 'Signing in…',
  usePassword: 'Use password instead',
  useCode: 'Use a sign-in code',
  tailscaleHint: 'Have Tailscale on both devices? Open the Tailscale address to use a passkey.',
  notEncrypted: 'This connection is not encrypted. Someone on this network could capture your password. A sign-in code is safer.',
  accountNotEncrypted: 'This connection is not encrypted. Someone on this network could capture the password of this computer account. Unlock over Tailscale if you can.',
  lost: 'Lost your password?',
  lostHelp: 'Open TailRemote on the computer and choose Change password. This cannot be done from here.',
  offer: 'Save a passkey on this device?',
  savePasskey: 'Save passkey',
  notNow: 'Not now',
  continue: 'Continue',
  notSaved: 'The passkey was not saved. You can try again.',
  signOut: 'Sign out',
  devices: 'Devices and passkeys',
  signedIn: 'Signed-in devices',
  passkeys: 'Passkeys',
  passkey: 'Passkey',
  thisDevice: 'This device',
  added: 'Added {date}',
  lastUsed: 'Last used {date}',
  oldName: 'Made for the computer’s old name',
  remove: 'Remove',
  'login-wrong': 'That password or code is not right.',
  'login-wait': 'Too many tries. Try again in {seconds} seconds.',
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

// True if what is typed here travels over a network without encryption.
export function isPlainPage({ protocol, hostname }) {
  return protocol === 'http:' && !/^(?:(?:.+\.)?localhost|127(?:\.\d+){3}|\[::1\])$/.test(hostname);
}

let strings = null;
let state = null;

export async function loadLoginText() {
  const language = getLanguage();
  if (language === 'en') strings = null;
  else {
    try {
      strings = (await import('./login-strings.js')).LOGIN_STRINGS[language] || null;
    } catch {
      strings = null;
    }
  }
}

export function loginText(key, values = {}) {
  const text = strings?.[key] ?? LOGIN_EN[key] ?? key;
  return text.replace(/\{(\w+)\}/g, (all, name) => values[name] ?? all);
}

export function loginErrorText(error) {
  if (!Object.hasOwn(LOGIN_EN, error?.code ?? '')) return error?.message || loginText('login-wrong');
  return loginText(error.code, { seconds: waitSeconds(error) });
}

const waitSeconds = (error) => Math.max(1, Math.ceil(Number(error.retryAfter)) || 60);

export const loginState = () => state;

function recall(key) {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function remember(key, on) {
  try {
    if (on) localStorage.setItem(key, '1');
    else localStorage.removeItem(key);
  } catch {}
}

// Returns the error if the host could not answer. What is known then stays as it was.
async function readState() {
  try {
    const next = await api('/api/auth/state');
    state = typeof next?.login === 'boolean' ? next : null;
  } catch (error) {
    // A host without a login does not have this route, or asks for its access code first.
    if (error.status !== 404 && !needsSignIn(error)) return error;
    state = null;
  }
  remember(LOGIN_ON, state?.login);
  if (state?.login) await loadLoginText();
  return null;
}

// Called after the desktop list loads. Asks only if the host says that login is on, or where this
// browser has signed in before, because hosts without a login have no such route.
export async function refreshLogin(status) {
  window.__trLoginCode = null;
  if (status?.login === true || state?.login || recall(LOGIN_ON)) await readState();
  const button = $('devicesButton');
  button.hidden = !state?.login;
  button.title = loginText('devices');
  button.setAttribute('aria-label', button.title);
}

export function loginView(from, { passkeys = false, usePassword = false } = {}) {
  if (!from?.login) return { kind: 'accessCode' };
  if (from.damaged) return { kind: 'damaged' };
  if (from.listener === 'direct') {
    return usePassword
      ? { kind: 'signIn', field: 'password', warning: true, lost: true, change: 'useCode' }
      : { kind: 'signIn', field: 'code', hint: true, change: 'usePassword' };
  }
  return {
    kind: 'signIn',
    field: 'either',
    lost: true,
    passkey: passkeys && Boolean(from.methods?.includes('passkey')),
    renamed: Boolean(from.passkeyOldName),
  };
}

// showAccessCode opens the access code form, which belongs to hosts without a login (panels.js).
export function initLogin({ showConnection, load, showAccessCode }) {
  const connection = $('connection');
  const box = $('login');
  const field = $('loginField');
  const submit = $('loginSubmit');
  const passkeyButton = $('passkeyButton');
  let shown = 0;
  let usePassword = false;
  let opening = false;
  let offering = false;
  let busy = null;
  let info = null;
  let problem = null;
  let waitTimer = null;
  initSourceLinks();

  const put = (id, text) => {
    const node = $(id);
    node.textContent = text || '';
    node.hidden = !text;
  };

  function paint() {
    const view = offering ? { kind: 'offer' } : loginView(state, { passkeys: canUsePasskeys(), usePassword });
    const signIn = view.kind === 'signIn';
    const exists = problem?.code === 'passkey-exists';
    $('connectionTitle').textContent = loginText(offering ? 'offer' : 'title');
    put('connectionSub', location.hostname);
    put('loginInfo', view.kind === 'damaged' ? loginText('login-damaged')
      : exists ? loginText('passkey-exists')
        : info ? loginText(info)
          : view.renamed && loginText('passkey-old-name'));

    const passkey = view.passkey || (offering && !exists);
    put('passkeyButton', passkey && loginText(busy === passkeyButton && !offering ? 'working' : offering ? 'savePasskey' : 'usePasskey'));
    put('passkeySkip', offering ? loginText(exists ? 'continue' : 'notNow') : view.kind === 'damaged' && t('conn.reconnect'));
    put('loginOr', view.passkey && loginText('or'));

    $('loginForm').hidden = !signIn;
    submit.className = view.passkey ? '' : 'loginMain';
    submit.textContent = loginText(busy === submit ? 'working' : 'title');
    put('loginLabel', signIn && loginText(view.field));
    field.type = view.field === 'code' ? 'text' : 'password';
    field.autocomplete = view.field === 'code' ? 'one-time-code' : 'current-password';
    field.autocapitalize = view.field === 'code' ? 'characters' : 'none';
    put('loginWarning', view.warning && loginText('notEncrypted'));

    put('loginChange', view.change && loginText(view.change));
    put('loginHint', view.hint && loginText('tailscaleHint'));
    $('loginLost').hidden = !view.lost;
    $('loginLost').firstElementChild.textContent = loginText('lost');
    $('loginLost').lastElementChild.textContent = loginText('lostHelp');

    for (const id of ['passkeyButton', 'passkeySkip', 'loginSubmit', 'loginChange']) $(id).disabled = Boolean(busy);
    if (waitTimer) submit.disabled = true;
    else put('loginError', problem && !exists && (offering && problem.code === 'passkey-cancelled'
      ? loginText('notSaved')
      : loginErrorText(problem)));
  }

  function stopWaiting() {
    clearInterval(waitTimer);
    waitTimer = null;
    $('loginError').removeAttribute('aria-live');
  }

  function startWaiting(error) {
    const end = Date.now() + waitSeconds(error) * 1000;
    const tick = () => {
      const seconds = Math.ceil((end - Date.now()) / 1000);
      if (seconds > 0) {
        put('loginError', loginText('login-wait', { seconds }));
        return;
      }
      stopWaiting();
      problem = null;
      paint();
    };
    waitTimer = setInterval(() => {
      // Screen readers hear the first text, not every second of the countdown.
      $('loginError').setAttribute('aria-live', 'off');
      tick();
    }, 1000);
    tick();
  }

  const focus = (node) => setTimeout(() => {
    if (!box.hidden) node.focus();
  }, 0);
  const focusFirst = () => focus([passkeyButton, $('passkeySkip'), field].find((node) => !node.hidden));

  function hide() {
    ++shown;
    stopWaiting();
    busy = problem = info = null;
    opening = offering = false;
    box.hidden = true;
    connection.classList.remove('signIn');
    connection.setAttribute('role', 'status');
    connection.removeAttribute('aria-labelledby');
    fit();
  }

  // Keeps the card above the on-screen keyboard, which covers the page on iPhones.
  function fit() {
    const view = window.visualViewport;
    const on = !box.hidden && view && Math.abs(view.scale - 1) < 0.01;
    connection.style.top = on ? view.offsetTop + 'px' : '';
    connection.style.height = on ? view.height + 'px' : '';
    if (on && document.activeElement === field) submit.scrollIntoView({ block: 'nearest' });
  }
  window.visualViewport?.addEventListener('resize', fit);
  window.visualViewport?.addEventListener('scroll', fit);

  async function show(error) {
    // Several requests can find out at once that the sign-in ended. Only the first opens the card,
    // so the others do not disturb what the person is typing or a sign-in on its way.
    // The access code form gives way as well once the host answers that login is on.
    const accessCode = $('authForm');
    const replace = window.__trLoginCode || state?.damaged || error?.code === 'login-damaged'
      || (!accessCode.hidden && error?.code?.startsWith('login-'));
    if (opening || ((!box.hidden || !accessCode.hidden) && !replace)) return;
    showConnection(t('conn.connecting'));
    opening = true;
    const mine = shown;
    for (let left = 3; ; --left) {
      const failure = await readState();
      if (mine !== shown) return;
      if (!failure) break;
      if (!left) {
        showConnection(t('conn.failed'), true, { context: 'Sign-in state', error: failure.detail || failure.message });
        return;
      }
      await new Promise((done) => setTimeout(done, 1000));
      if (mine !== shown) return;
    }
    opening = false;
    if (error?.code === 'login-damaged') state = { ...state, login: true, damaged: true };
    document.title = 'TailRemote';
    if (loginView(state).kind === 'accessCode') {
      window.__trLoginCode = null;
      showAccessCode();
      return;
    }
    info = ['login-ended', 'login-recent'].includes(error?.code) ? error.code : null;
    usePassword = false;
    field.value = '';
    connection.classList.add('signIn');
    // As a status area, the whole card would be read out again at every change.
    connection.setAttribute('role', 'group');
    connection.setAttribute('aria-labelledby', 'connectionTitle');
    box.hidden = false;
    paint();
    fit();
    const code = window.__trLoginCode;
    window.__trLoginCode = null;
    if (code && !state.damaged) signIn(submit, () => api('/api/auth', 'POST', { token: code }));
    else focusFirst();
  }

  async function attempt(button, work) {
    if (busy) return false;
    const mine = shown;
    stopWaiting();
    busy = button;
    problem = null;
    paint();
    try {
      await work();
    } catch (error) {
      if (mine !== shown) return false;
      problem = error;
    }
    if (mine !== shown) return false;
    busy = null;
    return true;
  }

  async function signIn(button, work) {
    if (!(await attempt(button, work))) return;
    if (problem) {
      if (problem.code === 'login-damaged') state = { ...state, damaged: true };
      if (problem.code === 'login-wait') startWaiting(problem);
      paint();
      field.select();
      if (state?.damaged) focusFirst();
      else focus(field);
      return;
    }
    field.value = '';
    if (button === submit && state?.passkeys && canUsePasskeys() && !recall(OFFERED)) {
      offering = true;
      info = null;
      paint();
      focus(passkeyButton);
    } else await open();
  }

  function open() {
    showConnection(t('conn.connecting'));
    return load();
  }

  $('loginForm').onsubmit = (event) => {
    event.preventDefault();
    const typed = field.value;
    if (!typed.trim() || waitTimer) return;
    signIn(submit, () => api('/api/auth', 'POST', { token: typed }));
  };
  passkeyButton.onclick = async () => {
    if (!offering) {
      signIn(passkeyButton, signInWithPasskey);
      return;
    }
    if (!(await attempt(passkeyButton, savePasskey))) return;
    if (!problem || problem.code === 'passkey-exists') remember(OFFERED, true);
    if (!problem) {
      await open();
      return;
    }
    paint();
    focusFirst();
  };
  $('passkeySkip').onclick = () => {
    if (offering) remember(OFFERED, true);
    open();
  };
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && !box.hidden && state?.damaged) open();
  });
  $('loginChange').onclick = () => {
    usePassword = !usePassword;
    field.value = '';
    if (!waitTimer) problem = null;
    paint();
    focus(field);
  };
  // A sign-in link opened on this page changes only the part after #, so nothing else reads it.
  window.addEventListener('hashchange', () => {
    const code = /^#code=(\w+)/.exec(location.hash)?.[1];
    if (!code) return;
    history.replaceState(null, '', location.pathname + location.search);
    window.__trLoginCode = code;
    if (!box.hidden || !$('authForm').hidden) show();
  });
  onLanguageChange(async () => {
    if (state?.login) await loadLoginText();
    if (!box.hidden) paint();
  });

  return { show, hide };
}
