import test from 'node:test';
import assert from 'node:assert/strict';
import { installTouchInput } from '../web/input-touch.js';

const clamp = (n) => Math.max(0, Math.min(1, n));

// A phone of 400 × 800 that shows a 1920 × 1080 display. Zoomed, the picture is twice as large.
function setup(t, { zoomed = false } = {}) {
  let now = 1000;
  t.mock.timers.enable({ apis: ['setTimeout'] });
  t.mock.method(performance, 'now', () => now);
  const saved = {};
  for (const name of ['window', 'document', 'MutationObserver', 'requestAnimationFrame', 'cancelAnimationFrame']) {
    saved[name] = Object.getOwnPropertyDescriptor(globalThis, name);
  }
  const define = (name, value) => Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
  define('window', new EventTarget());
  define('document', Object.assign(new EventTarget(), { getElementById: () => null, activeElement: null }));
  define('MutationObserver', class { observe() {} });
  define('requestAnimationFrame', () => 1);
  define('cancelAnimationFrame', () => {});
  t.after(() => {
    for (const [name, old] of Object.entries(saved)) {
      if (old) Object.defineProperty(globalThis, name, old);
      else delete globalThis[name];
    }
  });

  const viewport = { left: 0, top: 0, right: 400, bottom: 800, width: 400, height: 800 };
  const frame = zoomed
    ? { left: -200, top: 175, width: 800, height: 450 }
    : { left: 0, top: 287.5, width: 400, height: 225 };
  const pans = [];
  const zoom = {
    viewport, frame, scale: zoomed ? 2 : 1, isZoomed: zoomed, keyboardInset: 0,
    panBy(dx, dy) { pans.push([dx, dy]); },
    zoomAt() {}, settle() {}, stopSettle() {}, isOutOfBounds: () => false,
  };
  const state = { pos: { x: 0.9, y: 0.9 }, buttons: 0, latched: new Set() };
  const sent = [];
  const stage = Object.assign(new EventTarget(), { focus() {}, contains: () => false });
  const softKeyboard = Object.assign(new EventTarget(), { value: '', setSelectionRange() {}, blur() {}, focus() {} });
  installTouchInput({
    stage, zoom, touchViewer: true, touchCursor: null, softKeyboard, state,
    mode: () => 'direct',
    modifiers: () => 0,
    pointAt(x, y, crop = false) {
      const px = (x - frame.left) / (frame.width - 1);
      const py = (y - frame.top) / (frame.height - 1);
      if (!crop && (px < 0 || px > 1 || py < 0 || py > 1)) return null;
      return { x: clamp(px), y: clamp(py) };
    },
    pointer(action, button) {
      if (action === 'down') state.buttons = 1 << button;
      if (action === 'up') state.buttons = 0;
      sent.push({ action, button, ...state.pos });
    },
    commitTap: (tap, emit) => emit(tap),
    send: (event) => sent.push({ action: event.type, x: event.x, y: event.y, dy: event.dy }),
    transmit() {}, emitKey() {}, enqueue: (command) => command(), paste() {}, keyTap() {},
    clearLatched() {}, consumeLatched: () => [], releaseLatchedCodes() {},
  });

  const touch = (type, ...points) => {
    const event = new Event(type, { cancelable: true });
    event.targetTouches = points.map(([clientX, clientY]) => ({ clientX, clientY }));
    stage.dispatchEvent(event);
  };
  const wait = (ms) => { now += ms; t.mock.timers.tick(ms); };
  const buttons = () => sent.filter((e) => e.action === 'down' || e.action === 'up').map((e) => e.action + e.button);
  const downs = () => sent.filter((e) => e.action === 'down');
  return { touch, wait, sent, pans, buttons, downs, state };
}

test('a tap still clicks when the finger shakes, at the place where it came down', (t) => {
  const s = setup(t);
  s.touch('touchstart', [100, 400]);
  s.wait(40);
  s.touch('touchmove', [104, 406]);
  s.wait(40);
  s.touch('touchend');
  s.wait(200);
  assert.deepEqual(s.buttons(), ['down0', 'up0']);
  assert.ok(Math.abs(s.downs()[0].x - 100 / 399) < 1e-9);
  assert.deepEqual(s.pans, []);
});

test('a finger that shakes can still be held to drag', (t) => {
  const s = setup(t);
  s.touch('touchstart', [100, 400]);
  s.wait(100);
  s.touch('touchmove', [105, 403]);
  s.wait(500);
  s.touch('touchmove', [180, 440]);
  s.wait(20);
  s.touch('touchend');
  assert.deepEqual(s.buttons(), ['down0', 'up0']);
  assert.ok(Math.abs(s.downs()[0].x - 100 / 399) < 1e-9);
  assert.ok(Math.abs(s.sent.at(-1).x - 180 / 399) < 1e-9);
  assert.deepEqual(s.pans, []);
});

for (const gap of [80, 250]) {
  test(`two taps near each other, ${gap} ms apart, click the same place`, (t) => {
    const s = setup(t);
    s.touch('touchstart', [100, 400]);
    s.wait(60);
    s.touch('touchend');
    s.wait(gap);
    s.touch('touchstart', [112, 408]);
    s.wait(60);
    s.touch('touchend');
    s.wait(200);
    const [first, second] = s.downs();
    assert.equal(s.downs().length, 2);
    assert.deepEqual([second.x, second.y], [first.x, first.y]);
  });
}

test('two taps on different places, or far apart in time, stay separate', (t) => {
  const s = setup(t);
  const tap = (x, y) => { s.touch('touchstart', [x, y]); s.wait(60); s.touch('touchend'); };
  tap(100, 400);
  s.wait(80);
  tap(140, 400);
  s.wait(700);
  tap(150, 400);
  s.wait(200);
  assert.equal(new Set(s.downs().map((e) => e.x)).size, 3);
});

test('a tap before a hold is not lost', (t) => {
  const s = setup(t);
  s.touch('touchstart', [100, 400]);
  s.wait(60);
  s.touch('touchend');
  s.wait(80);
  s.touch('touchstart', [100, 400]);
  s.wait(600);
  s.touch('touchmove', [200, 400]);
  s.touch('touchend');
  s.wait(200);
  assert.deepEqual(s.buttons(), ['down0', 'up0', 'down0', 'up0']);
});

test('a second finger ends a drag and does nothing else', (t) => {
  const s = setup(t);
  s.touch('touchstart', [100, 400]);
  s.wait(600);
  s.touch('touchmove', [150, 400]);
  s.touch('touchstart', [150, 400], [220, 400]);
  s.wait(60);
  s.touch('touchend', [150, 400]);
  s.touch('touchend');
  s.wait(200);
  assert.deepEqual(s.buttons(), ['down0', 'up0']);
});

test('two fingers beside the picture scroll at its nearest edge, not at an old place', (t) => {
  const s = setup(t);
  s.touch('touchstart', [100, 650], [200, 650]);
  s.touch('touchmove', [100, 610], [200, 610]);
  s.touch('touchend');
  const wheel = s.sent.find((e) => e.action === 'wheel');
  assert.ok(Math.abs(wheel.x - 150 / 399) < 1e-9);
  assert.equal(wheel.y, 1);
});

test('one finger moves a zoomed picture and sends nothing', (t) => {
  const s = setup(t, { zoomed: true });
  s.touch('touchstart', [200, 400]);
  s.touch('touchmove', [150, 380]);
  s.touch('touchend');
  s.wait(200);
  assert.deepEqual(s.sent, []);
  assert.deepEqual(s.pans, [[-50, -20]]);
});

test('holding still and lifting is a right click', (t) => {
  const s = setup(t);
  s.touch('touchstart', [100, 400]);
  s.wait(600);
  assert.deepEqual(s.buttons(), []);
  s.touch('touchmove', [104, 402]);
  s.touch('touchend');
  assert.deepEqual(s.buttons(), ['down2', 'up2']);
  assert.ok(Math.abs(s.downs()[0].x - 100 / 399) < 1e-9);
  assert.equal(s.state.buttons, 0);
});

test('one finger scrolls when the whole picture is visible', (t) => {
  const s = setup(t);
  s.touch('touchstart', [100, 400]);
  s.wait(20);
  s.touch('touchmove', [100, 370]);
  s.wait(20);
  s.touch('touchmove', [100, 350]);
  s.wait(200);
  s.touch('touchend');
  s.wait(600);
  const wheels = s.sent.filter((e) => e.action === 'wheel');
  assert.deepEqual(wheels.map((e) => e.dy), [30, 20]);
  assert.ok(wheels.every((e) => Math.abs(e.x - 100 / 399) < 1e-9));
  assert.deepEqual(s.buttons(), []);
  assert.deepEqual(s.pans, []);
});

test('a cancelled hold or drag leaves no button down', (t) => {
  const s = setup(t);
  s.touch('touchstart', [100, 400]);
  s.wait(600);
  s.touch('touchcancel');
  assert.deepEqual(s.buttons(), []);
  s.touch('touchstart', [100, 400]);
  s.wait(600);
  s.touch('touchmove', [150, 400]);
  s.touch('touchcancel');
  assert.deepEqual(s.buttons(), ['down0', 'up0']);
  assert.equal(s.state.buttons, 0);
});
