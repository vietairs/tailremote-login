import test, { beforeEach, mock } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';

const listeners = new Map();
const listen = (type, work) => listeners.set(type, [...(listeners.get(type) || []), work]);
const fire = (type) => { for (const work of listeners.get(type) || []) work({ type }); };

let focused = true;
let clipboard = null;
let posts = [];
let platform = 'windows';
/** The answer of the computer to a read of its clipboard. */
let computerText = async () => '';
let gets = 0;

globalThis.window = { addEventListener: listen, removeEventListener() {}, dispatchEvent() {} };
globalThis.document = {
  documentElement: { lang: 'en' },
  hidden: false,
  hasFocus: () => focused && !document.hidden,
  getElementById: () => null,
  querySelectorAll: () => [],
  addEventListener: listen,
  removeEventListener() {},
};
Object.defineProperty(globalThis, 'navigator', {
  configurable: true,
  value: { get clipboard() { return clipboard; }, language: 'en', languages: ['en'] },
});
globalThis.fetch = async (path, init = {}) => {
  if (init.method === 'POST') posts.push(JSON.parse(init.body));
  if (path === '/api/clipboard' && init.method !== 'POST') {
    gets++;
    return new Response(JSON.stringify({ text: await computerText() }), { headers: { 'Content-Type': 'application/json' } });
  }
  return new Response('{}', { headers: { 'Content-Type': 'application/json' } });
};
mock.timers.enable({ apis: ['setTimeout'] });

const { installClipboard } = await import('../web/transfer-clipboard.js');

const settle = async () => { for (let n = 0; n < 60; ++n) await Promise.resolve(); await new Promise(setImmediate); };
const pass = async (ms) => { mock.timers.tick(ms); await settle(); };

/** A clipboard item as `read()` gives it. */
const item = (parts) => ({
  types: Object.keys(parts),
  getType: async (type) => new Blob([parts[type]], { type }),
});
const refused = () => Object.assign(new Error('refused'), { name: 'NotAllowedError' });

/**
 * The clipboard of the device. `refuseWrite` is a browser that wants a tap first. `textIsOffered` is what an app that
 * shows the page may add to its refusal: `true` says that the app offers the text itself.
 */
function deviceClipboard({ text = '', items, read, refuseWrite = false, textIsOffered } = {}) {
  const device = {
    text,
    refuseWrite,
    textIsOffered,
    calls: [],
    read: read || (async () => { device.calls.push('read'); return items || (device.text ? [item({ 'text/plain': device.text })] : []); }),
    readText: async () => { device.calls.push('readText'); return device.text; },
    writeText: async (next) => {
      device.calls.push('writeText');
      if (device.refuseWrite) throw Object.assign(refused(), device.textIsOffered === undefined ? {} : { textIsOffered: device.textIsOffered });
      device.text = next;
    },
  };
  return device;
}

let session;
let toasts;
let toast;
/** The texts for which the page opened a field, so that the person copies by hand. */
let fields;
let page;

function show(text, options = {}) {
  toast = { text, ...options };
  if (options.actionLabel) toasts.push(toast);
}

function leave() { focused = false; document.hidden = true; fire('blur'); fire('visibilitychange'); }
function comeBack() { focused = true; document.hidden = false; fire('visibilitychange'); fire('focus'); }
const copyOnComputer = async (text) => { await page.handleRemoteMessage({ type: 'clipboard-text', text }); await pass(30); };

beforeEach(async () => {
  listeners.clear();
  focused = true;
  document.hidden = false;
  posts = [];
  gets = 0;
  platform = 'windows';
  computerText = async () => '';
  toasts = [];
  toast = null;
  fields = [];
  session = { id: 'one' };
  clipboard = deviceClipboard();
  page = installClipboard({
    getCurrent: () => session,
    getHostName: () => 'Office',
    getPlatform: () => platform,
    showTransferToast: show,
    hideTransferToast: () => { toast = null; },
    showClipboardSurface: ({ text }) => { toast = null; fields.push(text); },
    restoreStageFocus() {},
  });
  await pass(60000);
});

test('one paste reads the clipboard once, so a browser that refuses a second read sends the new text', async () => {
  let reads = 0;
  clipboard = deviceClipboard({ text: 'new text' });
  clipboard.read = async () => { if (reads++) throw refused(); return [item({ 'text/plain': 'new text' })]; };
  clipboard.readText = async () => { if (reads++) throw refused(); return 'new text'; };
  assert.equal(await page.syncClipboardBeforePaste(), true);
  assert.deepEqual(posts, [{ text: 'new text' }]);
  assert.equal(reads, 1);
  assert.equal(toast, null);
});

test('HTML with a picture and no text needs no second read', async () => {
  clipboard = deviceClipboard({ items: [item({ 'text/html': '<img src="x">' })] });
  await page.syncClipboardBeforePaste();
  assert.deepEqual(posts, [{ html: '<img src="x">', text: '' }]);
  assert.deepEqual(clipboard.calls, ['read']);
});

test('HTML with a picture keeps its text, and HTML without one is sent as text', async () => {
  clipboard = deviceClipboard({ items: [item({ 'text/html': '<b>a</b><img src="x">', 'text/plain': 'a' })] });
  await page.syncClipboardBeforePaste();
  clipboard = deviceClipboard({ items: [item({ 'text/html': '<b>b</b>', 'text/plain': 'b' })] });
  await page.syncClipboardBeforePaste();
  assert.deepEqual(posts, [{ html: '<b>a</b><img src="x">', text: 'a' }, { text: 'b' }]);
});

test('a browser without read(), or with one that it does not support, uses readText()', async () => {
  clipboard = deviceClipboard({ text: 'first' });
  delete clipboard.read;
  await page.syncClipboardBeforePaste();
  clipboard = deviceClipboard({ text: 'second', read: async () => { throw Object.assign(new Error('no'), { name: 'NotSupportedError' }); } });
  await page.syncClipboardBeforePaste();
  clipboard = deviceClipboard({ text: 'third', items: [{ types: ['text/plain'], getType: async () => { throw Object.assign(new Error('no'), { name: 'NotFoundError' }); } }] });
  await page.syncClipboardBeforePaste();
  assert.deepEqual(posts, [{ text: 'first' }, { text: 'second' }, { text: 'third' }]);
});

test('a refused read asks the person to paste, and does not read again', async () => {
  clipboard = deviceClipboard({ text: 'secret', read: async () => { throw refused(); } });
  await page.syncClipboardBeforePaste();
  assert.deepEqual(posts, []);
  assert.deepEqual(clipboard.calls, []);
  assert.equal(toasts.length, 1);
});

test('a clipboard without text sends nothing and asks nothing', async () => {
  clipboard = deviceClipboard({ items: [] });
  await page.syncClipboardBeforePaste();
  assert.deepEqual(posts, []);
  assert.equal(toasts.length, 0);
});

test('pasting the text of the computer back keeps what the computer has, also after a change of line ends', async () => {
  await copyOnComputer('Name\u00a0A\tPrice\r\nTea\t2\r\n');
  assert.equal(clipboard.text, 'Name\u00a0A\tPrice\r\nTea\t2\r\n');
  await page.syncClipboardBeforePaste();
  clipboard.text = 'Name A\tPrice\nTea\t2\n';
  await page.syncClipboardBeforePaste();
  await page.syncClipboardBeforePaste({ kind: 'text', text: 'Name A\tPrice\nTea\t2\n' });
  assert.deepEqual(posts, []);
  clipboard.text = 'mine';
  await page.syncClipboardBeforePaste();
  assert.deepEqual(posts, [{ text: 'mine' }]);
});

test('a text that was copied while the page was away is written when it comes back', async () => {
  leave();
  await copyOnComputer('older');
  await copyOnComputer('newest');
  await pass(60000);
  assert.equal(clipboard.text, '');
  comeBack();
  await settle();
  assert.equal(clipboard.text, 'newest');
  assert.equal(toast, null);
  const writes = clipboard.calls.filter((call) => call === 'writeText').length;
  leave();
  comeBack();
  await settle();
  assert.equal(clipboard.calls.filter((call) => call === 'writeText').length, writes);
});

test('a text that the person copied here while the page was away is not replaced without a question', async () => {
  clipboard = deviceClipboard({ text: 'before' });
  page.noteRemoteClipboardAction();
  await settle();
  leave();
  await copyOnComputer('theirs');
  clipboard.text = 'mine';
  comeBack();
  await settle();
  assert.equal(clipboard.text, 'mine');
  assert.ok(toast?.actionLabel);
  await page.syncClipboardBeforePaste();
  assert.deepEqual(posts, [{ text: 'mine' }]);

  page.noteRemoteClipboardAction();
  await settle();
  leave();
  await copyOnComputer('theirs again');
  comeBack();
  await settle();
  assert.equal(clipboard.text, 'theirs again');
});

test('a page that is visible but has no focus counts as away', async () => {
  focused = false;
  fire('blur');
  await copyOnComputer('text');
  await pass(60000);
  fire('visibilitychange');
  await settle();
  assert.equal(clipboard.text, '');
  focused = true;
  fire('focus');
  await settle();
  assert.equal(clipboard.text, 'text');
});

test('if the browser refuses, Copy is offered until it was seen once for its full time', async () => {
  clipboard = deviceClipboard({ refuseWrite: true });
  leave();
  await copyOnComputer('text');
  await pass(60000);
  assert.equal(toasts.length, 1);
  comeBack();
  await settle();
  assert.equal(toasts.length, 2);
  await pass(5000);
  leave();
  await pass(60000);
  comeBack();
  await settle();
  assert.equal(toasts.length, 3);
  await pass(8000);
  leave();
  comeBack();
  await settle();
  assert.equal(toasts.length, 3);
});

test('a refused text that the person saw in front only for a moment is offered again', async () => {
  clipboard = deviceClipboard({ refuseWrite: true });
  await copyOnComputer('text');
  assert.equal(toasts.length, 1);
  await pass(3000);
  leave();
  await pass(60000);
  comeBack();
  await settle();
  assert.equal(toasts.length, 2);
  clipboard.refuseWrite = false;
  toast.onAction();
  await settle();
  assert.equal(clipboard.text, 'text');
  leave();
  comeBack();
  await settle();
  assert.equal(toasts.length, 2);
});

// The public copy of the source holds only a small part of contract/, without the rules for apps and without its tests.
const skip = !existsSync(new URL('../contract/tests/', import.meta.url)) && 'this copy has no rules for apps';
test('the page keeps the rule of the contract for each answer of an app', { skip }, async () => {
  const file = new URL('../contract/vectors/clipboard.json', import.meta.url);
  for (const { name, error, textIsOffered } of JSON.parse(readFileSync(file, 'utf8')).pageReplies) {
    session = { id: name };
    toasts = [];
    clipboard = deviceClipboard();
    clipboard.writeText = async () => { if (error) throw Object.assign(new DOMException('refused', error), textIsOffered && { textIsOffered }); };
    await copyOnComputer(`text ${name}`);
    assert.equal(toasts.length, name === 'refused' ? 1 : 0, name);
  }
});

const writes = () => clipboard.calls.filter((call) => call === 'writeText').length;

test('if the app around the page offers the text itself, the page says nothing and leaves the text to the app', async () => {
  clipboard = deviceClipboard({ text: 'mine', refuseWrite: true, textIsOffered: true });
  await copyOnComputer('theirs');
  assert.equal(writes(), 1);
  assert.equal(toast, null);
  leave();
  comeBack();
  await settle();
  assert.equal(writes(), 1);
  assert.equal(toasts.length, 0);

  await copyOnComputer('theirs again');
  assert.equal(writes(), 2, 'the app must get each new text');
  assert.equal(await page.syncClipboardBeforePaste(), true);
  assert.deepEqual(posts, [], 'the computer still has the newest text');
  assert.equal(toasts.length, 0);
});

test('a message from the time away goes when the app offers the text on the return', async () => {
  clipboard = deviceClipboard({ refuseWrite: true, textIsOffered: true });
  leave();
  await copyOnComputer('theirs');
  assert.ok(toast?.actionLabel);
  assert.equal(writes(), 0);
  comeBack();
  await settle();
  assert.equal(writes(), 1);
  assert.equal(toast, null);
});

test('a tap on Copy opens no field when the app offers the text then', async () => {
  clipboard = deviceClipboard({ refuseWrite: true });
  await copyOnComputer('theirs');
  clipboard.textIsOffered = true;
  toast.onAction();
  await settle();
  assert.equal(writes(), 2);
  assert.equal(toast, null);
  assert.deepEqual(fields, []);
  leave();
  comeBack();
  await settle();
  assert.equal(writes(), 2);
});

test('a refusal without a clear offer of the app keeps the message and the field of the page', async () => {
  for (const textIsOffered of [undefined, false, 'true', 1]) {
    session = { id: `refused ${textIsOffered}` };
    fields = [];
    clipboard = deviceClipboard({ refuseWrite: true, textIsOffered });
    await copyOnComputer(`theirs ${textIsOffered}`);
    assert.ok(toast?.actionLabel);
    toast.onAction();
    await settle();
    assert.deepEqual(fields, [`theirs ${textIsOffered}`]);
  }
});

test('an offer that the person closed does not come back', async () => {
  clipboard = deviceClipboard({ refuseWrite: true });
  await copyOnComputer('text');
  toast.onDismiss();
  leave();
  comeBack();
  await settle();
  assert.equal(toasts.length, 1);
});

test('newer content on the computer, a new session and a paste of new text clear the kept text', async () => {
  const away = async (work) => {
    focused = true;
    document.hidden = false;
    clipboard = deviceClipboard({ text: 'mine' });
    leave();
    await copyOnComputer('kept');
    await work();
    comeBack();
    await settle();
    return clipboard.text;
  };
  assert.equal(await away(() => {}), 'kept');
  assert.equal(await away(() => page.handleRemoteMessage({ type: 'clipboard-rich' })), 'mine');
  assert.equal(await away(() => { session = { id: 'two' }; }), 'mine');
  assert.equal(await away(() => page.syncClipboardBeforePaste({ kind: 'text', text: 'my new text' })), 'mine');
  assert.deepEqual(posts, [{ text: 'my new text' }]);
});

test('a text that the person copied here while the page was away is still sent after a refused write', async () => {
  clipboard = deviceClipboard({ refuseWrite: true });
  leave();
  await copyOnComputer('theirs');
  clipboard.text = 'mine';
  comeBack();
  await settle();
  await page.syncClipboardBeforePaste();
  assert.deepEqual(posts, [{ text: 'mine' }]);
  leave();
  comeBack();
  await settle();
  assert.equal(toasts.length, 2);
});

const pressCopy = async () => { page.noteRemoteClipboardAction(); await settle(); };
/** Starts a paste. `result` stays undefined while the paste waits. */
function startPaste(payload, options) {
  const paste = { result: undefined };
  page.syncClipboardBeforePaste(payload, options).then((result) => { paste.result = result; });
  return paste;
}

test('after a copy that copied nothing, the text of this device is the newest again', async () => {
  for (platform of ['windows', 'macos']) {
    session = { id: platform };
    posts = [];
    await copyOnComputer('old text of the computer');
    leave();
    clipboard.text = 'mine';
    comeBack();
    await pressCopy();
    await pass(1501);
    assert.equal(await page.syncClipboardBeforePaste(), true);
    assert.deepEqual(posts, [{ text: 'mine' }]);
  }
});

test('a paste right after the copy shortcut waits until the computer tells of a copy', async () => {
  clipboard = deviceClipboard({ text: 'mine' });
  await pressCopy();
  await pass(300);
  const paste = startPaste();
  await pass(1000);
  assert.equal(paste.result, undefined);
  await copyOnComputer('theirs');
  assert.equal(paste.result, true);
  assert.deepEqual(posts, []);
  assert.equal(clipboard.text, 'theirs');
});

test('a paste right after a copy that copied nothing sends the text of this device when the time is over', async () => {
  clipboard = deviceClipboard({ text: 'mine' });
  await pressCopy();
  await pass(300);
  const paste = startPaste({ kind: 'text', text: 'mine' });
  await pass(1100);
  assert.deepEqual(posts, []);
  await pass(101);
  assert.equal(paste.result, true);
  assert.deepEqual(posts, [{ text: 'mine' }]);
});

test('files or a picture on the computer end the waiting too', async () => {
  for (const type of ['clipboard-rich', 'clipboard-file']) {
    session = { id: type };
    clipboard = deviceClipboard({ text: `mine before ${type}` });
    await pressCopy();
    const paste = startPaste();
    await pass(200);
    assert.equal(paste.result, undefined);
    await page.handleRemoteMessage({ type });
    await settle();
    assert.equal(paste.result, true);
  }
  await pass(2000);
  assert.deepEqual(posts, []);
});

test('a long text that the page cannot read still counts as copied on the computer', async () => {
  clipboard = deviceClipboard({ text: 'mine' });
  computerText = async () => { throw new Error('no answer'); };
  await pressCopy();
  await page.handleRemoteMessage({ type: 'clipboard-text', fetch: true });
  await pass(2000);
  await page.syncClipboardBeforePaste();
  assert.deepEqual(posts, []);
});

test('a secret on the computer: nothing is read, written or said here, and a paste there keeps it', async () => {
  for (const withShortcut of [true, false]) {
    session = { id: `secret ${withShortcut}` };
    posts = [];
    clipboard = deviceClipboard({ text: `mine ${withShortcut}` });
    if (withShortcut) await pressCopy();
    await page.handleRemoteMessage({ type: 'clipboard-rich' });
    await pass(2000);
    await page.syncClipboardBeforePaste();
    assert.deepEqual(posts, []);
    assert.ok(!clipboard.calls.includes('writeText'));
  }
  assert.equal(gets, 0);
  assert.equal(toast, null);
});

test('a secret that takes the place of a long text before the page read it does not empty this device', async () => {
  clipboard = deviceClipboard({ text: 'mine' });
  await page.handleRemoteMessage({ type: 'clipboard-text', fetch: true });
  await pass(100);
  assert.equal(gets, 1);
  assert.equal(clipboard.text, 'mine');
  await page.syncClipboardBeforePaste();
  assert.deepEqual(posts, [], 'the computer has something new, even without a text');

  session = { id: 'two' };
  clipboard.text = 'newer';
  await copyOnComputer('');
  assert.equal(clipboard.text, 'newer');
  await page.syncClipboardBeforePaste();
  assert.deepEqual(posts, [{ text: 'newer' }], 'an empty text in a message is no news');
  assert.equal(toast, null);
});

test('a copy that is told late still counts as new', async () => {
  clipboard = deviceClipboard({ text: 'mine' });
  await pressCopy();
  await pass(1501);
  await copyOnComputer('theirs');
  assert.equal(clipboard.text, 'theirs');
  await page.syncClipboardBeforePaste();
  assert.deepEqual(posts, []);
});

test('a paste does not wait when the text of this device was not newer before the shortcut', async () => {
  await copyOnComputer('theirs');
  await pressCopy();
  assert.equal(await startPasteAndSettle(), true);
  await pass(2000);
  await page.syncClipboardBeforePaste();
  assert.deepEqual(posts, []);

  await page.handleRemoteMessage({ type: 'clipboard-rich' });
  await pressCopy();
  assert.equal(await startPasteAndSettle(), true);
  await pass(2000);
  await page.syncClipboardBeforePaste();
  assert.deepEqual(posts, []);
});

async function startPasteAndSettle() {
  const paste = startPaste();
  await settle();
  return paste.result;
}

test('two copy shortcuts that copied nothing start the time again and forget nothing', async () => {
  clipboard = deviceClipboard({ text: 'mine' });
  await pressCopy();
  await pass(1000);
  await pressCopy();
  const paste = startPaste();
  await pass(1400);
  assert.equal(paste.result, undefined);
  await pass(101);
  assert.equal(paste.result, true);
  assert.deepEqual(posts, [{ text: 'mine' }]);
});

test('a break right after the copy shortcut leaves the text of this device as the newest', async () => {
  clipboard = deviceClipboard({ text: 'mine' });
  await pressCopy();
  const paste = startPaste();
  await pass(100);
  page.resetSession();
  session = { id: 'after the break' };
  await settle();
  assert.equal(paste.result, false);
  assert.deepEqual(posts, []);
  await page.syncClipboardBeforePaste();
  assert.deepEqual(posts, [{ text: 'mine' }]);
});

test('a paste that is cancelled while it waits sends nothing', async () => {
  clipboard = deviceClipboard({ text: 'mine' });
  await pressCopy();
  const controller = new AbortController();
  const paste = startPaste(undefined, { signal: controller.signal });
  await pass(100);
  controller.abort();
  await pass(2000);
  assert.equal(paste.result, false);
  assert.deepEqual(posts, []);
});

test('the clipboard of this device is read at the tap, before the waiting', async () => {
  clipboard = deviceClipboard({ text: 'mine' });
  await pressCopy();
  startPaste();
  await settle();
  clipboard.read = async () => { throw refused(); };
  await pass(1501);
  assert.deepEqual(posts, [{ text: 'mine' }]);
  assert.equal(toast, null);
});

test('on Linux the page reads the text of the computer, because an older one tells of no change', async () => {
  platform = 'linux';
  clipboard = deviceClipboard({ text: 'mine' });
  computerText = async () => 'old';
  page.sessionOpened();
  await settle();
  await pressCopy();
  const nothing = startPaste();
  await pass(301);
  assert.equal(nothing.result, true);
  assert.deepEqual(posts, [{ text: 'mine' }]);

  leave();
  clipboard.text = 'mine again';
  comeBack();
  computerText = async () => 'copied there';
  await pressCopy();
  const copied = startPaste();
  await pass(301);
  assert.equal(copied.result, true);
  await pass(2000);
  await page.syncClipboardBeforePaste();
  assert.deepEqual(posts, [{ text: 'mine' }]);
});

test('on Linux an empty text means that something else was copied, and a failed read that nothing was', async () => {
  platform = 'linux';
  clipboard = deviceClipboard({ text: 'mine' });
  computerText = async () => 'old';
  page.sessionOpened();
  await settle();
  computerText = async () => '';
  await pressCopy();
  await pass(301);
  await pass(2000);
  await page.syncClipboardBeforePaste();
  assert.deepEqual(posts, []);

  session = { id: 'two' };
  clipboard = deviceClipboard({ text: 'other' });
  computerText = async () => { throw new Error('no answer'); };
  await pressCopy();
  await pass(301);
  await page.syncClipboardBeforePaste();
  assert.deepEqual(posts, [{ text: 'other' }]);
  assert.equal(toast, null);
});

test('on Linux an answer that comes late still counts as a new copy', async () => {
  platform = 'linux';
  clipboard = deviceClipboard({ text: 'mine' });
  computerText = async () => 'old';
  page.sessionOpened();
  await settle();
  let answer;
  computerText = () => new Promise((resolve) => { answer = resolve; });
  await pressCopy();
  await pass(301);
  await pass(1300);
  answer('copied there');
  await settle();
  await page.syncClipboardBeforePaste();
  assert.deepEqual(posts, []);
});

test('only a Linux computer is asked for its text at the start and after a copy shortcut', async () => {
  for (platform of ['windows', 'macos']) {
    page.sessionOpened();
    await pressCopy();
    await pass(2000);
  }
  assert.equal(gets, 0);
});
