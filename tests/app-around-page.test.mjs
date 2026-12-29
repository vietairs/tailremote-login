import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import test, { beforeEach } from 'node:test';
import { installFakePage } from './fake-page.mjs';

const { $, body, events } = installFakePage();
const signIn = JSON.stringify({ login: true, listener: 'direct', methods: ['password'] });
globalThis.fetch = async () => ({ ok: true, status: 200, text: async () => signIn, json: async () => JSON.parse(signIn) });

// The device, the button of an app that shows this page, and what the page may do.
let device;
let button;
let writes;
let pageCanCopy;
let fieldTakesFocus;
let answer;

const refuse = (more) => { throw Object.assign(new DOMException('refused', 'NotAllowedError'), more); };
/** An app whose person copied something elsewhere: it writes nothing and offers the text with its own button. */
const offer = (text) => { button = text; refuse({ textIsOffered: true }); };
Object.defineProperty(globalThis, 'navigator', {
  configurable: true,
  value: {
    userAgent: 'Test',
    languages: ['en'],
    get clipboard() { return answer && { writeText: async (text) => { writes++; answer(text); } }; },
  },
});

const FakeNode = $('copyForAI').constructor;
FakeNode.prototype.focus = function focus() { if (this.tagName !== 'TEXTAREA' || fieldTakesFocus) document.activeElement = this; };
FakeNode.prototype.remove = function remove() {
  this.parent.childNodes = this.parent.childNodes.filter((node) => node !== this);
  if (document.activeElement === this) document.activeElement = body;
};
for (const [name, place] of [['firstElementChild', 0], ['lastElementChild', -1]]) {
  Object.defineProperty(FakeNode.prototype, name, { get() { return this.children.at(place); } });
}
$('loginLost').append(document.createElement('p'));
document.body = body;
document.execCommand = () => {
  if (!pageCanCopy) return false;
  device = document.activeElement.value;
  return true;
};

const { initOverlay } = await import('../web/overlay.js');
const { renderStreamPanel } = await import('../web/panel-stream.js');

const overlay = initOverlay({
  getHost: () => null, getPrefs: () => null, getPanels: () => null, getTransfer: () => null, getCurrent: () => null, reveal() {}, load() {},
});

/** Both buttons that copy a text of the page itself. */
const buttons = () => {
  overlay.showConnection('Failed', true, { context: 'Test', error: 'Test' });
  const content = document.createElement('div');
  body.append(content);
  renderStreamPanel({
    panel: { open: true }, content, getHost: () => ({ name: 'studio' }), getPrefs: () => ({ dataSaver: false, hud: false }), getCurrent: () => null,
  });
  return [$('copyForAI'), content.querySelector('.relay-fix-btn')];
};

/** Taps each button, and tells which of them then said "Copied". */
async function tapAll(check = () => {}) {
  const said = [];
  for (const node of buttons()) {
    const before = node.textContent;
    node.focus();
    await node.onclick();
    said.push(node.textContent !== before && /^Copied/.test(node.textContent));
    check(node);
  }
  return said;
}

beforeEach(() => {
  device = 'from another app';
  button = 'from the computer';
  writes = 0;
  pageCanCopy = true;
  fieldTakesFocus = true;
  answer = offer;
  events.length = 0;
});

test('a text of the page does not take the place of the text that the app offers', async () => {
  assert.deepEqual(await tapAll((node) => {
    assert.ok(device.length > 100, 'the text is not on the device');
    assert.equal(document.activeElement, node, 'the button lost the focus');
    device = '';
  }), [true, true]);
  assert.equal(button, 'from the computer');
  assert.equal(writes, 0);
});

test('the page does not say "Copied" when only the button of the app has the text', async () => {
  pageCanCopy = false;
  assert.deepEqual(await tapAll(), [false, false]);
  assert.equal(device, 'from another app');
  assert.equal(writes, 2);
});

test('a browser that only knows writeText() still copies', async () => {
  pageCanCopy = false;
  answer = (text) => { device = text; };
  assert.deepEqual(await tapAll(() => { assert.ok(device.length > 100); device = ''; }), [true, true]);
});

test('without any way to copy, the page does not say "Copied"', async () => {
  pageCanCopy = false;
  for (const way of [refuse, null]) {
    answer = way;
    assert.deepEqual(await tapAll(), [false, false]);
  }
});

test('the page does not copy the content of another field by mistake', async () => {
  fieldTakesFocus = false;
  answer = (text) => { device = text; };
  assert.deepEqual(await tapAll(() => { assert.ok(device.length > 100); device = ''; }), [true, true]);
  assert.equal(writes, 2);
});

test('an old browser that does not know :focus-visible still copies', async () => {
  const { matches } = FakeNode.prototype;
  FakeNode.prototype.matches = function old(selector) {
    if (selector.includes(':focus-visible')) throw new DOMException('unknown selector', 'SyntaxError');
    return matches.call(this, selector);
  };
  try {
    assert.deepEqual(await tapAll(() => { assert.ok(device.length > 100); device = ''; }), [true, true]);
  } finally {
    FakeNode.prototype.matches = matches;
  }
});

const over = () => events.filter(({ type }) => type === 'tailremote-session-over').length;

test('the page tells an app when the person has to sign in again, and only then', async () => {
  overlay.showConnection('Reconnecting');
  overlay.showConnection('Connection lost', true);
  overlay.showLocked();
  assert.equal(over(), 0);
  for (const error of [{ code: 'login-ended' }, { status: 401, authRequired: true }]) {
    events.length = 0;
    await overlay.showAuth(error);
    assert.equal(over(), 1);
  }
});

// The public copy of the source holds only a small part of contract/, without the rules for apps.
const file = new URL('../contract/vectors/clipboard.json', import.meta.url);
const skip = !existsSync(file) && 'this copy has no rules for apps';
test('the contract names the same event', { skip }, () => {
  const { windowEvent } = JSON.parse(readFileSync(file, 'utf8')).pageEvents.find(({ name }) => name === 'session-over');
  assert.equal(windowEvent, 'tailremote-session-over');
});
