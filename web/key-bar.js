// The row of keys above the on-screen keyboard: esc, tab, held keys, arrows and shortcuts.
import { getLanguage } from './i18n.js';
import { KEY_BAR_STRINGS } from './key-bar-strings.js';

const REPEAT_DELAY_MS = 380;
const REPEAT_EVERY_MS = 70;
const SWIPE_UP_PX = 12;
const SWIPE_SIDE_PX = 16;
const TAP_SLACK_PX = 10;
// The browser sends its click shortly after the finger leaves.
const CLICK_AFTER_FINGER_MS = 700;
// A gliding row scrolls in every frame. A finger that comes down now only stops it.
const GLIDE_MS = 100;

const ICONS = {
  ArrowLeft: '<path d="M19 12H5m6-6-6 6 6 6"/>',
  ArrowDown: '<path d="M12 5v14m-6-6 6 6 6-6"/>',
  ArrowUp: '<path d="M12 19V5m-6 6 6-6 6 6"/>',
  ArrowRight: '<path d="M5 12h14m-6-6 6 6-6 6"/>',
  paste: '<rect x="5" y="4.5" width="14" height="16.5" rx="2"/><rect x="9" y="2.5" width="6" height="4" rx="1"/>',
  Enter: '<path d="M20 5v6a3 3 0 0 1-3 3H5m4-4-4 4 4 4"/>',
  hide: '<rect x="2.5" y="3.5" width="19" height="12" rx="2"/><path d="M6.5 7.5h0m3.7 0h0m3.7 0h0m3.6 0h0M8 11.5h8M9.5 19l2.5 2 2.5-2"/>',
};

// Key names stay as they are in every language. `say` is the name for screen readers.
const CTRL = { id: 'ControlLeft', label: 'ctrl', say: 'Control' };
const ALT = { id: 'AltLeft', label: 'alt', say: 'Alt' };
const SHIFT = { id: 'ShiftLeft', label: 'shift', say: 'Shift' };
const HELD_KEYS = {
  macos: [CTRL, { id: 'AltLeft', label: 'opt', say: 'Option' }, { id: 'MetaLeft', label: 'cmd', say: 'Command' }, SHIFT],
  windows: [CTRL, ALT, { id: 'MetaLeft', label: 'win', say: 'Windows' }, SHIFT],
  linux: [CTRL, ALT, { id: 'MetaLeft', label: 'super', say: 'Super' }, SHIFT],
};
const ESC = { id: 'Escape', label: 'esc', say: 'Escape' };
const TAB = { id: 'Tab', label: 'tab', say: 'Tab' };
const DEL = { id: 'Delete', label: 'del', say: 'Delete' };
const ENTER = { id: 'Enter', icon: 'Enter', say: 'Enter' };
const HIDE = { id: 'hide', icon: 'hide', name: 'hide' };
const ARROWS = [
  { id: 'ArrowLeft', icon: 'ArrowLeft', name: 'left', up: 'Home', small: 'home' },
  { id: 'ArrowDown', icon: 'ArrowDown', name: 'down', up: 'PageDown', small: 'pgdn' },
  { id: 'ArrowUp', icon: 'ArrowUp', name: 'up', up: 'PageUp', small: 'pgup' },
  { id: 'ArrowRight', icon: 'ArrowRight', name: 'right', up: 'End', small: 'end' },
];

const EDIT = 'KeyC copy, KeyX cut, KeyZ undo, KeyA all, KeyS save, ';
const table = (text) => text.split(', ').map((entry) => entry.split(' '));
const SHORTCUTS = {
  macos: {
    MetaLeft: table(EDIT + 'Tab apps, Space search'),
    ControlLeft: table('KeyC stop, KeyD eof, KeyR search, KeyL clear, KeyZ suspend, KeyA start, KeyE end'),
  },
  windows: {
    MetaLeft: table('KeyD desktop, KeyE files, KeyR run, KeyS search, Tab tasks, KeyI settings, KeyV history'),
    ControlLeft: table(EDIT + 'KeyF find, KeyY redo'),
  },
  // Every Linux desktop uses the super key in another way.
  linux: { ControlLeft: table(EDIT + 'KeyF find, KeyD eof') },
};
const SIGNS = {
  macos: { MetaLeft: '⌘', ControlLeft: '^' },
  windows: { MetaLeft: 'win ', ControlLeft: '^' },
  linux: { ControlLeft: '^' },
};
const KEY_SIGNS = { Tab: '⇥', Space: '␣' };

/** The held key whose shortcuts show. With ctrl and cmd held together, the names would be wrong. */
function shortcutKey(platform, stateOf) {
  const [mod, other] = stateOf('MetaLeft') ? ['MetaLeft', 'ControlLeft'] : ['ControlLeft', 'MetaLeft'];
  return stateOf(mod) === 'once' && !stateOf(other) && SHORTCUTS[platform][mod] ? mod : null;
}

/** The keys of the row from left to right. `stateOf` tells how a key is held: '', 'once' or 'stay'. */
export function keyBarKeys(hostPlatform, stateOf) {
  const platform = HELD_KEYS[hostPlatform] ? hostPlatform : 'macos';
  const mods = HELD_KEYS[platform].map((key) => ({ ...key, held: true }));
  const paste = { id: 'paste', icon: 'paste', name: 'paste', mod: platform === 'macos' ? 'MetaLeft' : 'ControlLeft', code: 'KeyV' };
  const usual = [ESC, TAB, ...mods, ...ARROWS, paste, ENTER, DEL];
  const mod = shortcutKey(platform, stateOf);
  if (!mod) return usual;
  const { say } = mods.find((key) => key.id === mod);
  const shortcuts = SHORTCUTS[platform][mod].map(([code, word]) => {
    const letter = code.replace('Key', '');
    return {
      id: `${mod}+${code}`, mod, code, word,
      label: SIGNS[platform][mod] + (KEY_SIGNS[code] || letter),
      say: `${say} ${letter}`,
      plain: word !== 'copy' && word !== 'cut',
    };
  });
  const free = [...shortcuts, ...mods.filter((key) => !stateOf(key.id)), paste, ENTER];
  return usual.map((key) => (key.held && stateOf(key.id) ? key : free.shift()));
}

function icon(name) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  svg.innerHTML = ICONS[name];
  return svg;
}

function textNode(tag, text) {
  const node = document.createElement(tag);
  node.textContent = text;
  return node;
}

export function installKeyBar({ bar, input, getPlatform, onHide }) {
  const row = document.createElement('div');
  row.className = 'keyBarRow';
  const shown = new Map(); // button -> the key it shows
  const presses = new Map(); // pointerId -> the press of that finger
  let ignoreClicksUntil = 0;
  let scrolledAt = -Infinity;
  const words = () => KEY_BAR_STRINGS[getLanguage()] || KEY_BAR_STRINGS.en;

  function nameOf(key) {
    const strings = words();
    if (key.word) return `${strings[key.word] || key.word}, ${key.say}`;
    const name = key.name ? strings[key.name] : key.say;
    return key.held && input.modifierState(key.id) === 'stay' ? `${name}, ${strings.stays}` : name;
  }

  function show(button, key) {
    const before = shown.get(button);
    if (before?.id !== key.id || before.label !== key.label || key.word) {
      const main = key.icon ? icon(key.icon) : textNode('span', key.label);
      const small = key.small || (key.word && (words()[key.word] || key.word));
      const parts = small ? [main, textNode('small', small)] : [main];
      if (key.small) parts.reverse();
      button.replaceChildren(...parts);
    }
    shown.set(button, key);
    button.dataset.key = key.id;
    const state = key.held ? input.modifierState(key.id) : '';
    button.dataset.state = state;
    if (key.held) button.setAttribute('aria-pressed', String(Boolean(state)));
    else button.removeAttribute('aria-pressed');
    button.setAttribute('aria-label', nameOf(key));
  }

  // The buttons stay in place and only change what they show, so the scroll position stays too.
  function render() {
    const underFinger = new Set([...presses.values()].map((press) => press.button));
    keyBarKeys(getPlatform(), input.modifierState).forEach((key, index) => {
      const button = row.children[index];
      if (!underFinger.has(button)) show(button, key);
    });
  }

  function updateEdges() {
    const more = row.scrollWidth - row.clientWidth - row.scrollLeft;
    row.style.setProperty('--left', row.scrollLeft > 4 ? '22px' : '0px');
    row.style.setProperty('--right', more > 4 ? '22px' : '0px');
  }

  function use(key, button) {
    if (key === HIDE) onHide(button);
    else if (key.held) input.toggleModifier(key.id);
    else if (key.mod) input.keyCombo(key.mod, key.code, key.plain);
    else input.keyTap(key.id);
  }

  function endPress(id) {
    const press = presses.get(id);
    if (!press) return null;
    presses.delete(id);
    clearTimeout(press.delay);
    clearInterval(press.repeat);
    press.button.classList.remove('pressed', 'swiped');
    return press;
  }

  function cancelPress(event) {
    if (endPress(event.pointerId)) render();
  }

  function stopPresses() {
    for (const id of [...presses.keys()]) endPress(id);
    render();
  }

  function startRepeat(press) {
    // While the input waits, for example until a pasted text is on the computer, more steps would all come later at once.
    press.repeat = setInterval(() => {
      if (!input.isWaiting()) input.keyTap(press.key.id);
    }, REPEAT_EVERY_MS);
    input.keyTap(press.key.id);
  }

  bar.addEventListener('pointerdown', (event) => {
    const button = event.target.closest('button');
    if (!button || event.button) return;
    event.preventDefault();
    // The bar hides at the click. If it hid when the finger leaves, the click would go to the button below it.
    if (button === hide) return;
    if (performance.now() - scrolledAt < GLIDE_MS) return;
    if ([...presses.values()].some((press) => press.button === button)) return;
    // A finger belongs to its key by itself; a mouse can leave the key while it is pressed.
    if (event.pointerType === 'mouse') button.setPointerCapture?.(event.pointerId);
    const press = { button, key: shown.get(button), x: event.clientX, y: event.clientY, up: false, delay: 0, repeat: 0 };
    presses.set(event.pointerId, press);
    button.classList.add('pressed');
    if (press.key.up) press.delay = setTimeout(startRepeat, REPEAT_DELAY_MS, press);
  });
  bar.addEventListener('pointermove', (event) => {
    const press = presses.get(event.pointerId);
    if (!press || press.repeat) return;
    const side = Math.abs(event.clientX - press.x);
    const up = press.y - event.clientY;
    if (side > SWIPE_SIDE_PX && side > Math.abs(up)) {
      cancelPress(event);
      return;
    }
    press.up = Boolean(press.key.up) && up > SWIPE_UP_PX;
    if (press.up) clearTimeout(press.delay);
    press.button.classList.toggle('swiped', press.up);
  });
  bar.addEventListener('pointerup', (event) => {
    ignoreClicksUntil = performance.now() + CLICK_AFTER_FINGER_MS;
    const press = endPress(event.pointerId);
    if (!press) return;
    const box = press.button.getBoundingClientRect();
    const onKey = event.clientX >= box.left - TAP_SLACK_PX && event.clientX <= box.right + TAP_SLACK_PX &&
      event.clientY >= box.top - TAP_SLACK_PX && event.clientY <= box.bottom + TAP_SLACK_PX;
    if (press.up) input.keyTap(press.key.up);
    else if (onKey && !press.repeat) use(press.key, press.button);
    render();
  });
  bar.addEventListener('pointercancel', cancelPress);
  bar.addEventListener('lostpointercapture', cancelPress);
  // Screen readers and attached keyboards send a click without a finger.
  bar.addEventListener('click', (event) => {
    const button = event.target.closest('button');
    if (!button || (button !== hide && event.detail && performance.now() < ignoreClicksUntil)) return;
    use(shown.get(button), button);
  });
  // Keep the focus in the text field, or the on-screen keyboard closes.
  bar.addEventListener('mousedown', (event) => event.preventDefault());
  bar.addEventListener('contextmenu', (event) => event.preventDefault());
  row.addEventListener('scroll', () => {
    scrolledAt = performance.now();
    updateEdges();
  }, { passive: true });
  input.onModifiersChange = render;
  input.onRelease = stopPresses;

  const newButton = () => {
    const button = document.createElement('button');
    button.type = 'button';
    return button;
  };
  const hide = newButton();
  hide.className = 'keyBarHide';
  row.append(...keyBarKeys(getPlatform(), () => '').map(newButton));
  bar.replaceChildren(row, hide);

  return {
    /** Shows the keys of the present computer in the present language. */
    open() {
      show(hide, HIDE);
      render();
    },
    stopPresses,
    updateEdges,
  };
}
