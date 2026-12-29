import test from 'node:test';
import assert from 'node:assert/strict';
import { isOffer, PRESSED, setup } from './paste-page.mjs';

test('an answer after 12 seconds still pastes, once', async (t) => {
  const { computer, reads, settle, pass, pasteKey, take } = await setup(t);
  await pasteKey();
  await pass(12000);
  assert.deepEqual(take(), []);
  reads[0].allow('slow text');
  await settle();
  assert.deepEqual(take(), ['clipboard slow text', ...PRESSED]);
  assert.equal(computer.toast, null, 'the offer goes away when the paste is done');
  await pass(60000);
  assert.deepEqual(take(), []);
  assert.equal(reads.length, 1, 'WebKit allows one read for one tap');
});

test('the page offers the paste as soon as it stops waiting', async (t) => {
  const { computer, pass, pasteKey, input } = await setup(t);
  await pasteKey();
  await pass(9999);
  assert.equal(computer.toast, null);
  assert.equal(input.isWaiting(), true);
  await pass(1);
  assert.ok(isOffer(computer.toast));
  assert.equal(input.isWaiting(), false, 'the person can use the computer again');
});

const somethingElse = {
  'typed a letter': ({ type }) => type('x'),
  'touched the screen': ({ stage }) => stage.fire('pointerdown'),
  'pressed a key': ({ stage }) => stage.fire('keydown', { code: 'Enter', key: 'Enter' }),
  'turned the wheel': ({ stage }) => stage.fire('wheel', { deltaX: 0, deltaY: 1 }),
  'dropped a file': ({ stage }) => stage.fire('drop'),
};
for (const [what, act] of Object.entries(somethingElse)) {
  test(`a late answer sends no text after the person ${what}, but offers the paste again`, async (t) => {
    const s = await setup(t);
    await s.pasteKey();
    await s.pass(12000);
    await act(s);
    await s.pass(8000);
    s.take();
    s.computer.toast = null;
    s.reads[0].allow('late text');
    await s.settle();
    assert.deepEqual(s.take(), []);
    assert.ok(isOffer(s.computer.toast));
  });
}

// On many Linux desktops the window under the mouse gets the keys, without a click.
for (const [computerSystem, isPasted] of [['linux', false], ['macos', true]]) {
  test(`a late answer after a move of the mouse ${isPasted ? 'pastes on' : 'sends no text to'} a ${computerSystem} computer`, async (t) => {
    const { computer, stage, reads, settle, pass, pasteKey, take } = await setup(t, { computerSystem });
    await pasteKey();
    await pass(12000);
    stage.fire('pointermove', { pointerType: 'mouse' });
    take();
    reads[0].allow('late text');
    await settle();
    assert.equal(take().includes('clipboard late text'), isPasted);
    assert.equal(isOffer(computer.toast), !isPasted);
  });
}

test('what the person types while the page still waits comes after the pasted text', async (t) => {
  const { reads, settle, pass, pasteKey, type, take } = await setup(t);
  await pasteKey();
  await pass(5000);
  await type('x');
  reads[0].allow('text');
  await settle();
  assert.deepEqual(take(), ['clipboard text', ...PRESSED, 'text x']);
});

test('letters typed before the page stops waiting go on their way, and a later answer sends no text', async (t) => {
  const { computer, reads, settle, pass, pasteKey, type, take } = await setup(t);
  await pasteKey();
  await pass(5000);
  await type('x');
  await pass(5000);
  assert.deepEqual(take(), ['text x']);
  reads[0].allow('late text');
  await settle();
  assert.deepEqual(take(), []);
  assert.ok(isOffer(computer.toast));
});

test('a late No sends nothing, not even the old text of the computer, and offers the paste', async (t) => {
  const { computer, reads, settle, pass, pasteKey, take } = await setup(t);
  await pasteKey();
  await pass(12000);
  computer.toast = null;
  reads[0].refuse();
  await settle();
  assert.deepEqual(take(), []);
  assert.ok(isOffer(computer.toast));
});

test('an answer after the page lost the focus sends nothing and offers the paste', async (t) => {
  const { computer, reads, settle, pass, pasteKey, take } = await setup(t);
  await pasteKey();
  await pass(3000);
  window.dispatchEvent(new Event('blur'));
  reads[0].allow('late text');
  await settle();
  assert.deepEqual(take(), []);
  assert.ok(isOffer(computer.toast));
});

for (const choice of ['takes', 'closes']) {
  test(`after the person ${choice} the offer, a late answer changes nothing`, async (t) => {
    const { computer, reads, settle, pass, pasteKey, take } = await setup(t);
    await pasteKey();
    await pass(10000);
    const { onAction, onDismiss } = computer.toast;
    computer.toast = null;
    if (choice === 'takes') onAction();
    else onDismiss();
    reads[0].allow('late text');
    await settle();
    assert.deepEqual(take(), []);
    assert.equal(computer.toast, null);
    assert.equal(Boolean(computer.surface), choice === 'takes');
  });
}

test('a second paste takes the place of the slow one', async (t) => {
  const { computer, field, reads, settle, pass, pasteKey, take } = await setup(t);
  await pasteKey();
  await pass(11000);
  field.fire('pointerdown');
  await pasteKey();
  reads[1].allow('second');
  await settle();
  assert.deepEqual(take(), ['clipboard second', ...PRESSED]);
  assert.equal(computer.toast, null);
  reads[0].allow('first');
  await settle();
  assert.deepEqual(take(), []);
  assert.equal(computer.toast, null);
});

test('a late answer for another connection sends nothing and says nothing', async (t) => {
  const { computer, reads, settle, pass, pasteKey, take } = await setup(t);
  await pasteKey();
  await pass(11000);
  computer.session = { id: 'two' };
  computer.toast = null;
  reads[0].allow('late text');
  await settle();
  assert.deepEqual(take(), []);
  assert.equal(computer.toast, null);
});

test('typing during the sending of a late paste comes after the pasted text', async (t) => {
  const { reads, settle, pass, pasteKey, type, take } = await setup(t);
  await pasteKey();
  await pass(12000);
  const { fetch } = globalThis;
  let answer;
  globalThis.fetch = async (...args) => { await new Promise((resolve) => { answer = resolve; }); return fetch(...args); };
  reads[0].allow('late text');
  await settle();
  await type('x');
  assert.deepEqual(take(), []);
  answer();
  await settle();
  assert.deepEqual(take(), ['clipboard late text', ...PRESSED, 'text x']);
});

test('a late paste with a real keyboard presses and lets go of every key', async (t) => {
  const { stage, reads, settle, pass, take } = await setup(t, { platform: 'MacIntel' });
  document.activeElement = stage;
  const key = (type, code, name, metaKey) => stage.fire(type, { code, key: name, metaKey });
  key('keydown', 'MetaLeft', 'Meta', true);
  key('keydown', 'KeyV', 'v', true);
  key('keyup', 'KeyV', 'v', true);
  key('keyup', 'MetaLeft', 'Meta', false);
  await pass(80);
  await pass(12000);
  assert.deepEqual(take(), ['+MetaLeft', '-MetaLeft']);
  reads[0].allow('slow text');
  await settle();
  assert.deepEqual(take(), ['clipboard slow text', ...PRESSED]);
});
