import test from 'node:test';
import assert from 'node:assert/strict';
import { isOffer, PRESSED, setup } from './paste-page.mjs';

const refusal = (name) => Object.assign(new Error('refused'), { name });
/** A device whose person refused for good. The page may still write. */
const refuses = (name = 'NotAllowedError') => ({
  read: async () => { throw refusal(name); },
  readText: async () => { throw refusal(name); },
  writeText: async () => {},
});
const leaveAndComeBack = () => { window.dispatchEvent(new Event('blur')); window.dispatchEvent(new Event('focus')); };
/** A program on the computer copies a text, and the page writes it to the device. */
const copyOnComputer = async ({ page, pass }, text) => { await page.handleRemoteMessage({ type: 'clipboard-text', text }); await pass(30); };

test('after a No the keys stay away, and the page offers the paste', async (t) => {
  const { computer, reads, settle, pasteKey, type, take } = await setup(t);
  await pasteKey();
  await type('x');
  reads[0].refuse();
  await settle();
  assert.deepEqual(take(), ['text x'], 'only the paste is left out');
  assert.ok(isOffer(computer.toast));
});

// Browsers give the same error for a No of the person, for a page without the focus and for one without a recent touch.
// Chrome has another one for a clipboard that changed just now. An app that shows the page may have its own.
for (const name of ['NotAllowedError', 'DataError', 'InvalidStateError', 'Error']) {
  test(`a refusal with ${name} is not kept: the next paste asks again and can paste`, async (t) => {
    const { computer, reads, settle, pasteKey, take } = await setup(t);
    for (const round of [0, 1]) {
      await pasteKey();
      reads[round].refuse(name);
      await settle();
      assert.deepEqual(take(), []);
      assert.ok(isOffer(computer.toast), 'each refused paste says so');
      computer.toast = null;
    }
    await pasteKey();
    reads[2].allow('text');
    await settle();
    assert.deepEqual(take(), ['clipboard text', ...PRESSED]);
  });
}

const unsupported = async () => { throw refusal('NotSupportedError'); };
for (const [what, clipboard] of Object.entries({
  'no clipboard, as on plain HTTP': null,
  'no functions to read': { writeText: async () => {} },
  'functions that it does not support': { read: unsupported, readText: unsupported },
  'only a read() that it does not support': { read: unsupported },
})) {
  test(`a browser with ${what} sends the keys, because the person has no other way`, async (t) => {
    const { computer, pasteKey, take } = await setup(t, { clipboard });
    await pasteKey();
    assert.deepEqual(take(), PRESSED);
    assert.ok(isOffer(computer.toast));
    computer.toast = null;
    await pasteKey();
    assert.deepEqual(take(), PRESSED);
    assert.equal(computer.toast, null, 'one offer is enough');
  });
}

test('after a No for good, a copy on the computer can still be pasted there', async (t) => {
  const s = await setup(t, { clipboard: refuses() });
  s.input.keyCombo('MetaLeft', 'KeyC');
  await s.settle();
  await copyOnComputer(s, 'theirs');
  s.take();
  for (let n = 0; n < 2; n++) {
    await s.pasteKey();
    assert.deepEqual(s.take(), PRESSED);
    assert.equal(s.computer.toast, null);
  }
});

test('after a No, a text that was copied before the person left the page is not pasted', async (t) => {
  const s = await setup(t, { clipboard: refuses() });
  await copyOnComputer(s, 'theirs');
  leaveAndComeBack();
  await s.settle();
  s.take();
  await s.pasteKey();
  assert.deepEqual(s.take(), [], 'the person may have copied something else meanwhile');
  assert.ok(isOffer(s.computer.toast));
});

test('after a No, what the person pasted into the field can be pasted again', async (t) => {
  const { computer, settle, pasteKey, take } = await setup(t, { clipboard: refuses() });
  await pasteKey();
  computer.toast.onAction();
  await computer.surface.onPaste({ files: [], getData: (type) => (type === 'text/plain' ? 'mine' : '') });
  await settle();
  assert.deepEqual(take(), ['clipboard mine']);
  await pasteKey();
  assert.deepEqual(take(), PRESSED);
});

test('after a No, a text that was still on its way when the person left the page is not pasted again', async (t) => {
  const { computer, settle, pasteKey, take } = await setup(t, { clipboard: refuses() });
  const answer = globalThis.fetch;
  let arrive;
  globalThis.fetch = async (...request) => { await new Promise((resolve) => { arrive = resolve; }); return answer(...request); };
  await pasteKey();
  computer.toast.onAction();
  const pasted = computer.surface.onPaste({ files: [], getData: (type) => (type === 'text/plain' ? 'mine' : '') });
  await settle();
  leaveAndComeBack();
  arrive();
  await pasted;
  assert.deepEqual(take(), ['clipboard mine']);
  await pasteKey();
  assert.deepEqual(take(), [], 'the person may have copied something else meanwhile');
  assert.ok(isOffer(computer.toast));
});

test('after a No, a file that was dropped on the clipboard of the computer can be pasted', async (t) => {
  const { page, pasteKey, take } = await setup(t, { clipboard: refuses() });
  await page.commitDroppedFiles(['a.txt']);
  take();
  await pasteKey();
  assert.deepEqual(take(), PRESSED);
});

for (const [platform, what, sent] of [['windows', 'nothing', []], ['windows', 'something', PRESSED]]) {
  test(`a refused paste right after a copy shortcut that copied ${what}`, async (t) => {
    const s = await setup(t, { clipboard: refuses(), computerSystem: platform });
    s.input.keyCombo('MetaLeft', 'KeyC');
    await s.settle();
    s.take();
    await s.pasteKey();
    await s.pass(400);
    assert.deepEqual(s.take(), []);
    if (what === 'something') await copyOnComputer(s, 'theirs');
    else await s.pass(1200);
    assert.deepEqual(s.take(), sent);
    assert.equal(isOffer(s.computer.toast), what === 'nothing');
  });
}

test('a long text that was copied on the computer is not replaced while the page still gets it', async (t) => {
  const { computer, page, reads, settle, pasteKey, take } = await setup(t);
  const answer = globalThis.fetch;
  let arrive;
  globalThis.fetch = async (path, init) => {
    if (init.method === 'GET') await new Promise((resolve) => { arrive = resolve; });
    return answer(path, init);
  };
  computer.text = 'a long text';
  const arrived = page.handleRemoteMessage({ type: 'clipboard-text', fetch: true });
  await settle();
  await pasteKey();
  reads[0]?.allow('older text of the device');
  await settle();
  assert.deepEqual(take(), PRESSED);
  arrive();
  await arrived;
});

/** Holds Command-V on a real keyboard. */
async function holdPaste(t) {
  const s = await setup(t, { platform: 'MacIntel' });
  document.activeElement = s.stage;
  const key = (type, code, name, more = {}) => s.stage.fire(type, { code, key: name, metaKey: true, ...more });
  key('keydown', 'MetaLeft', 'Meta');
  key('keydown', 'KeyV', 'v');
  await s.pass(80);
  const repeat = async (times) => { for (let n = 0; n < times; n++) key('keydown', 'KeyV', 'v', { repeat: true }); await s.settle(); };
  await repeat(20);
  return { ...s, key, repeat };
}

test('repeats of a held V do not wait for the text, and go on once it is pasted', async (t) => {
  const { reads, settle, repeat, key, take } = await holdPaste(t);
  reads[0].allow('text');
  await settle();
  assert.deepEqual(take(), ['+MetaLeft', 'clipboard text', '+KeyV']);
  await repeat(2);
  assert.deepEqual(take(), ['+KeyV again', '+KeyV again']);
  key('keyup', 'KeyV', 'v');
  assert.deepEqual(take(), ['-KeyV']);
});

test('repeats of a V that was left out are left out too, until the person presses it again', async (t) => {
  const { computer, reads, settle, pass, repeat, key, take } = await holdPaste(t);
  reads[0].refuse();
  await settle();
  await repeat(3);
  key('keyup', 'KeyV', 'v');
  assert.deepEqual(take(), ['+MetaLeft']);
  assert.ok(isOffer(computer.toast));
  key('keydown', 'KeyV', 'v');
  await pass(80);
  reads[1].allow('text');
  await settle();
  assert.deepEqual(take(), ['clipboard text', '+KeyV']);
});

test('a held letter V is no paste, also when macOS never told that the V of the paste went up', async (t) => {
  const { reads, settle, key, take } = await holdPaste(t);
  reads[0].refuse();
  await settle();
  key('keyup', 'MetaLeft', 'Meta', { metaKey: false });
  take();
  key('keydown', 'KeyV', 'v', { metaKey: false });
  key('keydown', 'KeyV', 'v', { metaKey: false, repeat: true });
  assert.deepEqual(take(), ['+KeyV', '+KeyV again']);
});

test('repeats stay away while a paste is late, and after it', async (t) => {
  const { reads, settle, pass, repeat, take } = await holdPaste(t);
  await pass(12000);
  await repeat(3);
  reads[0].allow('text');
  await settle();
  await repeat(3);
  assert.deepEqual(take(), ['+MetaLeft', 'clipboard text', '+KeyV', '-KeyV']);
});
