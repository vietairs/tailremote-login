import test from 'node:test';
import assert from 'node:assert/strict';

globalThis.window ??= { addEventListener() {}, removeEventListener() {} };
globalThis.document ??= {};

const { SUPPORTED_LOCALES } = await import('../web/i18n.js');
const { installKeyBar, keyBarKeys } = await import('../web/key-bar.js');
const { KEY_BAR_STRINGS } = await import('../web/key-bar-strings.js');

const names = (keys) => keys.map((key) => key.id);
const held = (states) => (code) => states[code] || '';

// Just enough of a page for the bar: every key is 47 wide and 46 high, side by side.
class Node extends EventTarget {
  constructor(tag) {
    super();
    Object.assign(this, { tag, children: [], dataset: {}, attributes: {}, style: { values: {}, setProperty(k, v) { this.values[k] = v; } } });
    const classes = new Set();
    this.classList = {
      add: (c) => classes.add(c), remove: (...all) => all.forEach((c) => classes.delete(c)),
      contains: (c) => classes.has(c), toggle: (c, on) => { classes[on ? 'add' : 'delete'](c); },
    };
  }
  append(...nodes) { for (const node of nodes) { node.parent = this; this.children.push(node); } }
  replaceChildren(...nodes) { this.children = []; this.append(...nodes); }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  removeAttribute(name) { delete this.attributes[name]; }
  closest(tag) { return this.tag === tag ? this : this.parent?.closest(tag) ?? null; }
  getBoundingClientRect() {
    const left = this.parent.children.indexOf(this) * 51;
    return { left, right: left + 47, top: 0, bottom: 46 };
  }
}

function setup(t, platform = 'macos') {
  t.mock.timers.enable({ apis: ['setTimeout', 'setInterval'] });
  let now = 1000;
  t.mock.method(performance, 'now', () => now);
  const saved = globalThis.document;
  globalThis.document = { createElement: (tag) => new Node(tag), createElementNS: (_, tag) => new Node(tag) };
  t.after(() => { globalThis.document = saved; });

  const states = {};
  const sent = [];
  let changed = () => {};
  const letGoOnce = () => {
    for (const code of Object.keys(states)) if (states[code] === 'once') delete states[code];
    changed();
  };
  const input = {
    waiting: false,
    isWaiting() { return this.waiting; },
    keyTap(code) { sent.push(code); letGoOnce(); },
    keyCombo(mod, code, plain = false) { sent.push(`${mod}+${code}${plain ? '' : ' clipboard'}`); letGoOnce(); },
    toggleModifier(code) {
      states[code] = { undefined: 'once', once: 'stay' }[states[code]];
      if (!states[code]) delete states[code];
      changed();
    },
    modifierState: (code) => states[code] || '',
    set onModifiersChange(fn) { changed = fn; },
    set onRelease(fn) { this.release = fn; },
  };
  const bar = new Node('div');
  const computer = { platform };
  const hidden = [];
  const keyBar = installKeyBar({ bar, input, getPlatform: () => computer.platform, onHide: (button) => hidden.push(button) });
  keyBar.open();
  const row = bar.children[0];
  const all = () => [...row.children, bar.children[1]];
  const button = (id) => all().find((b) => b.dataset.key === id);
  const fire = (type, target, extra = {}) => {
    const event = Object.assign(new Event(type, { cancelable: true }), extra);
    Object.defineProperty(event, 'target', { value: target });
    bar.dispatchEvent(event);
    return event;
  };
  // One finger on a key. Places are counted from the middle of the key.
  const finger = (id, pointerId = 1) => {
    const target = typeof id === 'string' ? button(id) : id;
    assert.ok(target, `no key ${id}`);
    const at = (dx = 0, dy = 0) => {
      const box = target.getBoundingClientRect();
      return { pointerId, pointerType: 'touch', button: 0, clientX: box.left + 23 + dx, clientY: 23 + dy };
    };
    const event = fire('pointerdown', target, at());
    return {
      event, target,
      move: (dx, dy) => fire('pointermove', target, at(dx, dy)),
      up(dx, dy) {
        fire('pointerup', target, at(dx, dy));
        fire('click', target, { detail: 1 });
      },
      cancel: () => fire('pointercancel', target, at()),
    };
  };
  const wait = (ms) => { now += ms; t.mock.timers.tick(ms); };
  const tap = (id) => finger(id).up();
  return { bar, row, input, computer, states, sent, hidden, keyBar, button, fire, finger, tap, wait, order: () => row.children.map((b) => b.dataset.key), take: () => sent.splice(0) };
}

test('the keys stand in the same order on every computer, with the names of that computer', () => {
  const order = ['Escape', 'Tab', 'ControlLeft', 'AltLeft', 'MetaLeft', 'ShiftLeft',
    'ArrowLeft', 'ArrowDown', 'ArrowUp', 'ArrowRight', 'paste', 'Enter', 'Delete'];
  for (const [platform, mods] of [
    ['macos', ['ctrl', 'opt', 'cmd', 'shift']],
    ['windows', ['ctrl', 'alt', 'win', 'shift']],
    ['linux', ['ctrl', 'alt', 'super', 'shift']],
  ]) {
    const keys = keyBarKeys(platform, held({}));
    assert.deepEqual(names(keys), order);
    assert.deepEqual(keys.slice(2, 6).map((key) => key.label), mods);
  }
});

test('each computer has its own shortcuts', () => {
  const table = (platform, mod) => keyBarKeys(platform, held({ [mod]: 'once' }))
    .filter((key) => key.word).map((key) => `${key.code.replace('Key', '')} ${key.word}`);
  assert.deepEqual(table('macos', 'MetaLeft'), ['C copy', 'X cut', 'Z undo', 'A all', 'S save', 'Tab apps', 'Space search']);
  assert.deepEqual(table('macos', 'ControlLeft'), ['C stop', 'D eof', 'R search', 'L clear', 'Z suspend', 'A start', 'E end']);
  assert.deepEqual(table('windows', 'ControlLeft'), ['C copy', 'X cut', 'Z undo', 'A all', 'S save', 'F find', 'Y redo']);
  assert.deepEqual(table('windows', 'MetaLeft'), ['D desktop', 'E files', 'R run', 'S search', 'Tab tasks', 'I settings', 'V history']);
  assert.deepEqual(table('linux', 'ControlLeft'), ['C copy', 'X cut', 'Z undo', 'A all', 'S save', 'F find', 'D eof']);
  assert.deepEqual(table('linux', 'MetaLeft'), []);
});

test('held keys keep their place, the shortcuts come first and the other held keys behind them', () => {
  assert.deepEqual(names(keyBarKeys('macos', held({ MetaLeft: 'once', ShiftLeft: 'stay' }))), [
    'MetaLeft+KeyC', 'MetaLeft+KeyX', 'MetaLeft+KeyZ', 'MetaLeft+KeyA', 'MetaLeft', 'ShiftLeft',
    'MetaLeft+KeyS', 'MetaLeft+Tab', 'MetaLeft+Space', 'ControlLeft', 'AltLeft', 'paste', 'Enter',
  ]);
  const usual = names(keyBarKeys('macos', held({})));
  for (const states of [
    { MetaLeft: 'stay' }, { ControlLeft: 'stay' }, { ShiftLeft: 'once' }, { AltLeft: 'once' },
    { MetaLeft: 'once', ControlLeft: 'stay' }, { MetaLeft: 'once', ControlLeft: 'once' },
  ]) assert.deepEqual(names(keyBarKeys('macos', held(states))), usual, JSON.stringify(states));
  assert.deepEqual(names(keyBarKeys('linux', held({ MetaLeft: 'once' }))), usual);
});

test('a tap sends one key, and the click of the browser after it sends nothing more', (t) => {
  const { tap, take, finger, hidden, button } = setup(t);
  assert.equal(finger('Escape').event.defaultPrevented, true, 'the text field keeps the focus');
  for (const id of ['Tab', 'ArrowUp', 'Enter', 'Delete']) {
    tap(id);
    assert.deepEqual(take(), [id]);
  }
  tap('paste');
  assert.deepEqual(take(), ['MetaLeft+KeyV clipboard']);
  tap('hide');
  assert.deepEqual(hidden, [button('hide')]);
});

test('the bar hides at the click, or the click would land on the button below it', (t) => {
  const { fire, button, hidden } = setup(t);
  const at = { pointerId: 1, pointerType: 'touch', button: 0, clientX: 23, clientY: 23 };
  assert.equal(fire('pointerdown', button('hide'), at).defaultPrevented, true, 'the text field keeps the focus');
  fire('pointerup', button('hide'), at);
  assert.deepEqual(hidden, []);
  fire('click', button('hide'), { detail: 1 });
  assert.equal(hidden.length, 1);
});

test('a finger that stops the gliding row sends nothing', (t) => {
  const { row, tap, take, wait, hidden } = setup(t);
  row.dispatchEvent(new Event('scroll'));
  wait(16);
  tap('Tab');
  tap('ShiftLeft');
  assert.deepEqual(take(), []);
  assert.equal(row.children.some((key) => key.dataset.state), false);
  tap('hide');
  assert.equal(hidden.length, 1);
  wait(200);
  tap('Tab');
  assert.deepEqual(take(), ['Tab']);
});

test('a click without a finger, from a screen reader or a keyboard, uses the key', (t) => {
  const { fire, button, take, wait, tap } = setup(t, 'windows');
  fire('click', button('Tab'), { detail: 0 });
  fire('click', button('Enter'), { detail: 1 });
  fire('click', button('paste'), { detail: 0 });
  assert.deepEqual(take(), ['Tab', 'Enter', 'ControlLeft+KeyV clipboard']);
  tap('Tab');
  wait(1000);
  fire('click', button('Enter'), { detail: 1 });
  assert.deepEqual(take(), ['Tab', 'Enter']);
});

test('the names of the keys follow the computer', (t) => {
  const { computer, keyBar, button } = setup(t, undefined);
  const text = (id) => button(id).children[0].textContent;
  assert.deepEqual([text('AltLeft'), text('MetaLeft')], ['opt', 'cmd']);
  computer.platform = 'windows';
  keyBar.open();
  assert.deepEqual([text('AltLeft'), text('MetaLeft')], ['alt', 'win']);
});

test('ctrl, cmd and shift say how long they are held', (t) => {
  const { tap, button } = setup(t);
  const look = () => [button('MetaLeft').dataset.state, button('MetaLeft').attributes['aria-pressed'], button('MetaLeft').attributes['aria-label']];
  const place = button('MetaLeft');
  assert.deepEqual(look(), ['', 'false', 'Command']);
  tap('MetaLeft');
  assert.deepEqual(look(), ['once', 'true', 'Command']);
  tap('MetaLeft');
  assert.deepEqual(look(), ['stay', 'true', 'Command, stays held']);
  tap('MetaLeft');
  assert.deepEqual(look(), ['', 'false', 'Command']);
  assert.equal(button('MetaLeft'), place);
  assert.equal(button('Tab').attributes['aria-pressed'], undefined);
});

test('a shortcut is one tap, only copy and cut touch the clipboard, and the usual keys come back', (t) => {
  const { tap, take, order, button } = setup(t);
  const usual = order();
  tap('MetaLeft');
  assert.equal(button('MetaLeft+KeyC').attributes['aria-label'], 'copy, Command C');
  tap('MetaLeft+KeyC');
  assert.deepEqual(order(), usual);
  tap('MetaLeft');
  tap('MetaLeft+KeyX');
  tap('MetaLeft');
  tap('MetaLeft+Space');
  tap('ControlLeft');
  tap('ControlLeft+KeyC');
  assert.deepEqual(take(), ['MetaLeft+KeyC clipboard', 'MetaLeft+KeyX clipboard', 'MetaLeft+Space', 'ControlLeft+KeyC']);
});

test('the clipboard history of Windows does not ask for the text of the phone', (t) => {
  const { tap, take } = setup(t, 'windows');
  tap('MetaLeft');
  tap('MetaLeft+KeyV');
  assert.deepEqual(take(), ['MetaLeft+KeyV']);
});

test('swiping up on an arrow sends the small word on it, and shows that before the finger leaves', (t) => {
  const { finger, take, button } = setup(t);
  for (const [arrow, code] of [['ArrowLeft', 'Home'], ['ArrowDown', 'PageDown'], ['ArrowUp', 'PageUp'], ['ArrowRight', 'End']]) {
    const f = finger(arrow);
    f.move(2, -20);
    assert.equal(button(arrow).classList.contains('swiped'), true);
    f.up(2, -60);
    assert.equal(button(arrow).classList.contains('swiped'), false);
    assert.deepEqual(take(), [code]);
  }
  const back = finger('ArrowUp');
  back.move(0, -20);
  back.move(0, -2);
  back.up(0, -2);
  assert.deepEqual(take(), ['ArrowUp']);
  const other = finger('Escape');
  other.move(0, -60);
  other.up(0, -60);
  assert.deepEqual(take(), []);
});

test('a swiped arrow does not repeat', (t) => {
  const { finger, take, wait } = setup(t);
  const f = finger('ArrowUp');
  f.move(0, -20);
  wait(1000);
  f.up(0, -20);
  assert.deepEqual(take(), ['PageUp']);
});

test('a sideways swipe scrolls and sends nothing', (t) => {
  const { finger, take, wait } = setup(t);
  // The browser scrolls the row and takes the finger away.
  const scrolled = finger('ArrowLeft');
  scrolled.move(-9, 1);
  scrolled.cancel();
  wait(2000);
  // All keys fit, so the browser has nothing to scroll.
  const f = finger('ArrowRight');
  f.move(-20, 2);
  f.move(0, 0);
  wait(2000);
  f.up();
  const away = finger('Tab');
  away.up(60, 0);
  assert.deepEqual(take(), []);
});

test('a held arrow repeats until the finger leaves and sends nothing more', (t) => {
  const { finger, take, wait } = setup(t);
  const f = finger('ArrowLeft');
  wait(379);
  assert.deepEqual(take(), []);
  wait(1);
  assert.deepEqual(take(), ['ArrowLeft']);
  wait(210);
  assert.deepEqual(take(), ['ArrowLeft', 'ArrowLeft', 'ArrowLeft']);
  f.up();
  wait(2000);
  assert.deepEqual(take(), []);
  const other = finger('Tab');
  wait(2000);
  other.up();
  assert.deepEqual(take(), ['Tab'], 'other keys do not repeat');
});

test('a held arrow does not pile up while the input waits, for example for a pasted text', (t) => {
  const { finger, input, take, wait } = setup(t);
  input.waiting = true;
  const f = finger('ArrowLeft');
  wait(380);
  wait(5000);
  assert.deepEqual(take(), ['ArrowLeft']);
  input.waiting = false;
  wait(140);
  assert.deepEqual(take(), ['ArrowLeft', 'ArrowLeft']);
  f.up();
});

for (const [reason, stop] of Object.entries({
  'the browser takes the finger': (s, f) => f.cancel(),
  'the bar hides': (s) => s.keyBar.stopPresses(),
  'the connection is lost or the page goes to the background': (s) => s.input.release(),
})) {
  test(`a held arrow stops when ${reason}, also if the finger lifts later`, (t) => {
    const s = setup(t);
    const f = s.finger('ArrowLeft');
    s.wait(380);
    s.wait(140);
    assert.ok(s.take().length > 1);
    stop(s, f);
    s.wait(2000);
    f.up();
    assert.deepEqual(s.take(), []);
    s.tap('ArrowLeft');
    assert.deepEqual(s.take(), ['ArrowLeft']);
  });
}

test('two fingers on two keys send both, and a key does not change under a finger', (t) => {
  const { finger, take, button, tap } = setup(t);
  const a = finger('Tab', 1);
  const b = finger('Enter', 2);
  a.up();
  b.up();
  assert.deepEqual(take(), ['Tab', 'Enter']);

  tap('MetaLeft');
  const save = finger('MetaLeft+KeyS', 1);
  finger('MetaLeft+KeyC', 2).up();
  assert.equal(save.target.dataset.key, 'MetaLeft+KeyS');
  assert.equal(button('Escape').dataset.key, 'Escape', 'the other keys are back');
  save.up();
  assert.equal(save.target.dataset.key, 'ShiftLeft');
  assert.deepEqual(take(), ['MetaLeft+KeyC clipboard', 'MetaLeft+KeyS']);
});

test('the edge of the row is soft only where more keys follow', (t) => {
  const { row, keyBar } = setup(t);
  const edges = () => [row.style.values['--left'], row.style.values['--right']];
  Object.assign(row, { scrollWidth: 660, clientWidth: 340, scrollLeft: 0 });
  keyBar.updateEdges();
  assert.deepEqual(edges(), ['0px', '22px']);
  row.scrollLeft = 100;
  row.dispatchEvent(new Event('scroll'));
  assert.deepEqual(edges(), ['22px', '22px']);
  row.scrollLeft = 320;
  row.dispatchEvent(new Event('scroll'));
  assert.deepEqual(edges(), ['22px', '0px']);
});

test('every language has every word of the keys', () => {
  assert.deepEqual(Object.keys(KEY_BAR_STRINGS).sort(), [...SUPPORTED_LOCALES].sort());
  for (const [language, strings] of Object.entries(KEY_BAR_STRINGS)) {
    assert.deepEqual(Object.keys(strings), Object.keys(KEY_BAR_STRINGS.en), language);
    for (const [key, text] of Object.entries(strings)) assert.ok(text.trim(), `${language} ${key}`);
  }
  for (const platform of ['macos', 'windows', 'linux']) {
    for (const mod of ['MetaLeft', 'ControlLeft']) {
      for (const { word } of keyBarKeys(platform, held({ [mod]: 'once' }))) {
        if (word && word !== 'eof') assert.ok(KEY_BAR_STRINGS.en[word], word);
      }
    }
  }
});
