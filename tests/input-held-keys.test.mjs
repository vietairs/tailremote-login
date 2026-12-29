import test from 'node:test';
import assert from 'node:assert/strict';
import { installInput } from '../web/input.js';
import { inputSender } from '../web/input-sender.js';

const PHONES = {
  iPhone: { userAgent: 'iPhone', platform: 'iPhone' },
  Android: { userAgent: 'Android', platform: 'Linux armv8l' },
};

// The page on a phone with its field for the on-screen keyboard. `sent` shows what the computer gets.
function setup(t, { phone = 'iPhone', onBeforePaste, onRemoteClipboardAction } = {}) {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const saved = {};
  const define = (name, value) => {
    saved[name] = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
  };
  t.after(() => {
    for (const [name, old] of Object.entries(saved)) {
      if (old) Object.defineProperty(globalThis, name, old);
      else delete globalThis[name];
    }
  });
  define('window', new EventTarget());
  define('navigator', PHONES[phone]);
  define('document', Object.assign(new EventTarget(), { getElementById: () => null, activeElement: null, hidden: false }));

  const sent = [];
  const down = new Set();
  const link = { open: true };
  const field = (extra) => Object.assign(new EventTarget(), {
    contains: () => false, setSelectionRange() {}, setAttribute() {},
    focus() { document.activeElement = this; },
    blur() { document.activeElement = null; this.dispatchEvent(new Event('blur')); },
    ...extra,
  });
  const stage = field();
  const softKeyboard = field({ value: '' });
  const input = installInput({
    stage, softKeyboard, touchViewer: true, touchCursor: null,
    zoom: { frame: { left: 0, top: 0, width: 400, height: 225 }, viewport: { left: 0, top: 0, right: 400, bottom: 800, width: 400, height: 800 } },
    mode: () => 'mouse',
    getHost: () => ({ platform: 'macos' }),
    onBeforePaste, onRemoteClipboardAction,
    send(event) {
      if (!link.open) return false;
      if (event.type === 'key') {
        sent.push((event.action === 'down' ? '+' : '-') + event.code);
        down[event.action === 'down' ? 'add' : 'delete'](event.code);
      } else if (event.type === 'text') sent.push('text ' + event.text);
      else sent.push(`${event.type} ${event.action ?? ''} ${event.modifiers}`);
      return true;
    },
  });
  input.openSoftKeyboard();
  const type = (value) => {
    softKeyboard.value = value;
    softKeyboard.dispatchEvent(Object.assign(new Event('input'), { inputType: 'insertText' }));
  };
  const erase = () => softKeyboard.dispatchEvent(Object.assign(
    new Event('beforeinput', { cancelable: true }), { inputType: 'deleteContentBackward' }));
  const take = () => sent.splice(0);
  return { input, link, softKeyboard, stage, sent, down, type, erase, take };
}

const later = () => new Promise((resolve) => { setImmediate(resolve); });

test('a held key goes from the next key only, to always, to off, and is pressed and let go once', (t) => {
  const { input, take } = setup(t);
  let changes = 0;
  input.onModifiersChange = () => { changes += 1; };
  assert.equal(input.modifierState('ShiftLeft'), '');
  input.toggleModifier('ShiftLeft');
  assert.equal(input.modifierState('ShiftLeft'), 'once');
  assert.deepEqual(take(), ['+ShiftLeft']);
  input.toggleModifier('ShiftLeft');
  assert.equal(input.modifierState('ShiftLeft'), 'stay');
  assert.deepEqual(take(), []);
  input.toggleModifier('ShiftLeft');
  assert.equal(input.modifierState('ShiftLeft'), '');
  assert.deepEqual(take(), ['-ShiftLeft']);
  assert.equal(changes, 3);
});

for (const phone of Object.keys(PHONES)) {
  test(`${phone}: a key held once is let go after the next key or letter`, (t) => {
    const { input, type, erase, take } = setup(t, { phone });
    for (const [press, sent] of [
      [() => input.keyTap('ArrowLeft'), ['+ArrowLeft', '-ArrowLeft']],
      [() => type('a'), ['+KeyA', '-KeyA']],
      [() => type('ä'), ['text ä']],
      [() => erase(), ['+Backspace', '-Backspace']],
      [() => input.keyCombo('MetaLeft', 'KeyC'), ['+MetaLeft', '+KeyC', '-KeyC', '-MetaLeft']],
    ]) {
      input.toggleModifier('ShiftLeft');
      press();
      assert.deepEqual(take(), ['+ShiftLeft', ...sent, '-ShiftLeft']);
      assert.equal(input.modifierState('ShiftLeft'), '');
    }
  });

  test(`${phone}: a key that stays held is kept by keys, letters, words, shortcuts and the mouse`, (t) => {
    const { input, type, erase, down, take } = setup(t, { phone });
    input.toggleModifier('ShiftLeft');
    input.toggleModifier('ShiftLeft');
    take();
    input.keyTap('ArrowLeft');
    type('a');
    type('ä');
    erase();
    assert.deepEqual(take(), ['+ArrowLeft', '-ArrowLeft', '+KeyA', '-KeyA', 'text ä', '+Backspace', '-Backspace']);
    input.keyCombo('MetaLeft', 'KeyC');
    assert.deepEqual(take(), ['+MetaLeft', '+KeyC', '-KeyC', '-MetaLeft']);
    input.mouseButtonDown(0);
    input.dragMouse(5, 5);
    input.mouseButtonUp(0);
    assert.deepEqual(take(), ['pointer down 1', 'pointer move 1', 'pointer up 1']);
    type('hi');
    assert.deepEqual(take(), ['+KeyH', '-KeyH', '+KeyI', '-KeyI'], 'a word of the keyboard goes key by key');
    assert.equal(input.modifierState('ShiftLeft'), 'stay');
    assert.deepEqual([...down], ['ShiftLeft']);
  });
}

test('a shortcut lets go of the key held once and keeps the one that stays', (t) => {
  const { input, down, take } = setup(t);
  input.toggleModifier('ShiftLeft');
  input.toggleModifier('ShiftLeft');
  input.toggleModifier('MetaLeft');
  take();
  input.keyCombo('MetaLeft', 'KeyZ');
  assert.deepEqual(take(), ['+KeyZ', '-KeyZ', '-MetaLeft']);
  assert.deepEqual([...down], ['ShiftLeft']);
  assert.equal(input.modifierState('MetaLeft'), '');
});

test('copy, cut and paste move the text of the device, also with shift held; a plain shortcut never does', async (t) => {
  const calls = [];
  const { input, down } = setup(t, {
    onBeforePaste: async () => { calls.push('paste'); },
    onRemoteClipboardAction: () => { calls.push('copy'); },
  });
  input.toggleModifier('ShiftLeft');
  input.toggleModifier('ShiftLeft');
  input.keyCombo('MetaLeft', 'KeyC');
  input.keyCombo('MetaLeft', 'KeyX');
  input.keyCombo('MetaLeft', 'KeyV');
  await later();
  assert.deepEqual(calls, ['copy', 'copy', 'paste']);
  input.keyCombo('ControlLeft', 'KeyC', true);
  input.keyCombo('MetaLeft', 'KeyV', true);
  await later();
  assert.deepEqual(calls, ['copy', 'copy', 'paste']);
  assert.deepEqual([...down], ['ShiftLeft']);
});

const lettingGo = {
  'the keyboard hides': ({ input }) => input.releaseModifiers(),
  'the window loses the focus': () => window.dispatchEvent(new Event('blur')),
  'the page goes to the background': () => {
    document.hidden = true;
    document.dispatchEvent(new Event('visibilitychange'));
  },
  'the viewer closes': ({ input }) => input.releaseAll(),
};
for (const [reason, letGo] of Object.entries(lettingGo)) {
  test(`every held key is let go when ${reason}`, (t) => {
    const s = setup(t);
    let released = 0;
    s.input.onRelease = () => { released += 1; };
    s.input.toggleModifier('ShiftLeft');
    s.input.toggleModifier('ShiftLeft');
    s.input.toggleModifier('ControlLeft');
    letGo(s);
    assert.deepEqual([...s.down], []);
    assert.equal(s.input.modifierState('ShiftLeft'), '');
    assert.equal(s.input.modifierState('ControlLeft'), '');
    assert.equal(released, reason === 'the keyboard hides' ? 0 : 1);
    s.take();
    s.input.keyTap('KeyA');
    assert.deepEqual(s.take(), ['+KeyA', '-KeyA']);
  });
}

test('a lost connection forgets the held keys', (t) => {
  const channel = Object.assign(new EventTarget(), { readyState: 'open', bufferedAmount: 0, send() {} });
  const { input, take } = setup(t);
  let released = 0;
  input.onRelease = () => { released += 1; };
  inputSender(channel);
  input.toggleModifier('ShiftLeft');
  input.toggleModifier('ShiftLeft');
  take();
  channel.dispatchEvent(new Event('close'));
  assert.equal(input.modifierState('ShiftLeft'), '');
  assert.equal(released, 1);
  assert.deepEqual(take(), []);
  input.toggleModifier('ShiftLeft');
  assert.deepEqual(take(), ['+ShiftLeft'], 'the next connection presses the key again');
});

test('a paste that waits is not left with a key down when the keyboard hides', async (t) => {
  let allow;
  const { input, down } = setup(t, { onBeforePaste: () => new Promise((resolve) => { allow = resolve; }) });
  input.toggleModifier('ShiftLeft');
  input.toggleModifier('ShiftLeft');
  input.keyCombo('MetaLeft', 'KeyV');
  await later();
  input.releaseModifiers();
  assert.equal(input.modifierState('ShiftLeft'), '');
  allow(true);
  await later();
  assert.deepEqual([...down], []);
});

test('without a connection a key does not look held, because the computer does not get it', (t) => {
  const { input, link, take } = setup(t);
  link.open = false;
  input.toggleModifier('ShiftLeft');
  assert.equal(input.modifierState('ShiftLeft'), '');
  link.open = true;
  input.toggleModifier('ShiftLeft');
  input.toggleModifier('ShiftLeft');
  input.keyTap('ArrowLeft');
  assert.deepEqual(take(), ['+ShiftLeft', '+ArrowLeft', '-ArrowLeft']);
});

test('the input says when it waits for a paste', async (t) => {
  let answer;
  const { input } = setup(t, { onBeforePaste: () => new Promise((resolve) => { answer = resolve; }) });
  assert.equal(input.isWaiting(), false);
  input.keyCombo('MetaLeft', 'KeyV');
  await later();
  assert.equal(input.isWaiting(), true);
  answer(true);
  await later();
  assert.equal(input.isWaiting(), false);
});
