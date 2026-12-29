import assert from 'node:assert/strict';
import test from 'node:test';
import { installFakePage } from './fake-page.mjs';

const { $, events } = installFakePage();
let answer = () => ({ status: 200, body: {} });
let requests = [];
globalThis.fetch = async (path, { method = 'GET' } = {}) => {
  requests.push(`${method} ${path}`);
  const reply = answer(path);
  if (!reply) throw new TypeError('no answer');
  return { ok: reply.status < 400, status: reply.status, text: async () => JSON.stringify(reply.body), json: async () => reply.body };
};

const { setLocale } = await import('../web/i18n.js');
const { refreshLogin } = await import('../web/login.js');
const { LOGIN_STRINGS } = await import('../web/login-strings.js');
const { initOverlay } = await import('../web/overlay.js');
const { installPanels } = await import('../web/panels.js');

const OPEN_TAILSCALE = 'Open the Tailscale address to update this computer.';
const available = { current: '2.5.1-login.1', available: '2.5.1-login.2', state: 'available' };
const installing = { ...available, state: 'installing' };

let panels;
const toasts = [];
const overlay = initOverlay({
  getHost: () => null,
  getPrefs: () => null,
  getPanels: () => panels,
  getTransfer: () => ({ showToast: (text) => toasts.push(text) }),
  getCurrent: () => null,
  clearConnectOverlay() {},
  reveal() {},
  load() {},
});
panels = installPanels({
  panel: $('panel'),
  toolbar: $('toolbar'),
  input: { releaseAll() {} },
  getPrefs: () => ({}),
  getDisplay: () => ({}),
  clearHideTimer() {},
  scheduleHide() {},
  onHostUpdate: overlay.receiveHostUpdate,
});

const card = () => $('panelContent');
const updateButton = () => card().querySelector('.updatePrimary');

async function openCard(login) {
  answer = () => (login ? { status: 200, body: { login: true, ...login } } : { status: 404, body: {} });
  await refreshLogin({ login: Boolean(login) });
  panels.closePanel();
  events.length = 0;
  requests = [];
  panels.refreshUpdate(available);
  $('updateButton').onclick();
}

async function press(status, body) {
  answer = () => ({ status, body });
  await updateButton().onclick();
  assert.deepEqual(requests, ['POST /api/update/install']);
}

test('with login off the card has the Update button', async () => {
  await openCard(null);
  assert.ok(card().textContent.includes('v2.5.1-login.2'));
  assert.ok(updateButton());
});

test('with login on the card has the Update button over Tailscale', async () => {
  await openCard({ listener: 'tailscale' });
  assert.ok(updateButton());
  assert.ok(!card().textContent.includes(OPEN_TAILSCALE));
});

test('with login on the card sends a person on the local network to the Tailscale address', async () => {
  await openCard({ listener: 'direct' });
  assert.ok(card().textContent.includes(OPEN_TAILSCALE));
  assert.equal(updateButton(), null);
});

test('the local network still sees how far an update is', async () => {
  await openCard({ listener: 'direct' });
  panels.refreshUpdate({ ...available, state: 'downloading', progress: 0.4 });
  assert.ok(card().querySelector('.updateProgressFill'));
  assert.ok(!card().textContent.includes(OPEN_TAILSCALE));
});

test('an old sign-in is explained, with a button that opens the sign-in', async () => {
  await openCard({ listener: 'tailscale' });
  await press(403, { error: 'Text from the host.', code: 'login-recent' });
  assert.equal(card().querySelector('.updateError').textContent, 'Sign in again to change this. Sign in');
  assert.equal(updateButton(), null);
  assert.equal(events.length, 0);
  // A new state of the update does not take the explanation away.
  panels.refreshUpdate(available);
  await card().querySelector('.updateError button').onclick();
  assert.deepEqual(events.map(({ type, detail }) => [type, detail.code]), [['tailremote-sign-in', 'login-recent']]);

  $('updateButton').onclick();
  $('updateButton').onclick();
  assert.ok(updateButton(), 'the card offers the update again when it is opened again');
});

test('a sign-in that ended opens the sign-in at once', async () => {
  await openCard({ listener: 'tailscale' });
  await press(401, { error: 'Text from the host.', authRequired: true, code: 'login-ended' });
  assert.deepEqual(events.map(({ type, detail }) => [type, detail.code]), [['tailremote-sign-in', 'login-ended']]);
  assert.ok(!card().textContent.includes('Text from the host.'));
});

test('the refusal of the local network is explained before the page knows that login is on', async () => {
  await openCard(null);
  await press(403, { error: 'Tailnet access required.', code: 'tailscale-only' });
  assert.ok(card().textContent.includes(OPEN_TAILSCALE));
  assert.ok(!card().textContent.includes('Tailnet access required.'));
  assert.equal(updateButton(), null);

  await setLocale('de');
  await openCard(null);
  await press(403, { error: 'Tailnet access required.', code: 'tailscale-only' });
  assert.ok(card().textContent.includes(LOGIN_STRINGS.de['update-tailscale']));
  await setLocale('en');
});

test('any other failure shows what the host says', async () => {
  await openCard({ listener: 'tailscale' });
  await press(409, { error: 'No update available.' });
  assert.equal(card().querySelector('.updateError').textContent, 'No update available.');
});

// The wait after the start of an update, with a clock that the test moves on.
async function install(t, statusAt, seconds, otherAnswer = () => null) {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'] });
  t.mock.method(AbortSignal, 'timeout', () => undefined);
  const reload = t.mock.method(location, 'reload', () => {});
  toasts.length = 0;
  let second = 0;
  answer = () => {
    const update = statusAt(second);
    return update ? { status: 200, body: { update } } : otherAnswer(second);
  };
  overlay.receiveHostUpdate(installing);
  assert.equal(overlay.hostUpdating, true);
  const title = () => $('connectionTitle').textContent;
  let ended = null;
  for (second = 0; second < seconds && ended === null; ++second) {
    for (let step = 0; step < 4; ++step) {
      t.mock.timers.tick(250);
      await new Promise((done) => setImmediate(done));
    }
    if (reload.mock.callCount() || !overlay.hostUpdating) ended = second;
  }
  return { ended, reloads: reload.mock.callCount(), title: title() };
}

// Ends the wait of a page that would now load again.
const endWait = () => overlay.receiveHostUpdate({ ...available, state: 'error' });

test('the page waits while the host waits for an answer on the computer', async (t) => {
  const result = await install(t, (second) => (second < 170 ? installing : second < 190 ? null : { current: '2.5.1-login.2', state: 'idle' }), 400);
  assert.equal(result.reloads, 1);
  assert.ok(result.ended >= 190 && result.ended <= 193, String(result.ended));
  endWait();
});

test('an old version that comes back after a while is a failed update', async (t) => {
  const result = await install(t, (second) => (second < 5 ? installing : second < 155 ? null : { ...available, state: 'idle' }), 400);
  assert.equal(result.reloads, 0);
  assert.ok(result.ended >= 155 && result.ended <= 158, String(result.ended));
  assert.equal(result.title, 'Host update failed.');
});

test('a host that stays silent for more than three minutes is lost', async (t) => {
  const result = await install(t, (second) => (second < 5 ? installing : null), 400);
  assert.equal(result.reloads, 0);
  assert.ok(result.ended >= 184 && result.ended <= 188, String(result.ended));
  assert.equal(result.title, 'Connection lost.');
});

test('a host that comes back and wants a sign-in is not taken for a silent one', async (t) => {
  for (const reply of [
    { status: 401, body: { error: 'Sign in to continue.', authRequired: true } },
    { status: 503, body: { error: 'Sign-in is not available.', code: 'login-damaged' } },
  ]) {
    const result = await install(t, (second) => (second < 5 ? installing : null), 400, (second) => (second < 20 ? null : reply));
    assert.equal(result.reloads, 1, 'the page loads again and then shows the sign-in');
    assert.ok(result.ended >= 20 && result.ended <= 23, String(result.ended));
    endWait();
    t.mock.reset();
  }
  // The proxy of Tailscale answers while the host is away.
  const result = await install(t, (second) => (second < 5 ? installing : null), 400, () => ({ status: 502, body: {} }));
  assert.equal(result.reloads, 0);
  assert.equal(result.title, 'Connection lost.');
});

test('a page that slept longer than the wait still asks the host once more', async (t) => {
  let asleep = true;
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'] });
  t.mock.method(AbortSignal, 'timeout', () => undefined);
  const reload = t.mock.method(location, 'reload', () => {});
  answer = () => (asleep ? null : { status: 200, body: { update: { current: '2.5.1-login.2', state: 'idle' } } });
  overlay.receiveHostUpdate(installing);
  t.mock.timers.setTime(Date.now() + 600_000);
  asleep = false;
  t.mock.timers.tick(5000);
  await new Promise((done) => setImmediate(done));
  assert.equal(reload.mock.callCount(), 1);
  endWait();
});
