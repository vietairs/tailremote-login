// The input and the clipboard code of the page together, on a phone or on a computer with a keyboard.
// `sent` shows what the remote computer gets: its new clipboard text, keys and typed text, in this order.
// `clipboard` replaces the one of the device, or takes it away with null. `computer.text` is what the computer has to read.
export async function setup(t, { platform = 'iPhone', computerSystem = 'macos', clipboard: other } = {}) {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const define = (name, value) => {
    const old = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
    t.after(() => { if (old) Object.defineProperty(globalThis, name, old); else delete globalThis[name]; });
  };
  const sent = [];
  const computer = { session: { id: 'one' }, text: '', toast: null, surface: null };
  const reads = [];
  const clipboard = {
    // The browser answers a read only after the person answered the question of the device.
    read: () => new Promise((resolve, reject) => {
      reads.push({
        allow: (text) => resolve([{ types: ['text/plain'], getType: async () => new Blob([text]) }]),
        refuse: (name = 'NotAllowedError') => reject(Object.assign(new Error('refused'), { name })),
      });
    }),
    writeText: async () => {},
  };
  define('window', new EventTarget());
  define('document', Object.assign(new EventTarget(), {
    documentElement: { lang: 'en' }, hidden: false, activeElement: null, hasFocus: () => true,
    getElementById: () => null, querySelectorAll: () => [],
  }));
  define('navigator', { userAgent: platform, platform, clipboard: other === undefined ? clipboard : other ?? undefined, language: 'en', languages: ['en'] });
  define('fetch', async (path, init) => {
    if (init.method === 'POST') sent.push(`clipboard ${JSON.parse(init.body).text}`);
    return new Response(JSON.stringify(init.method === 'POST' ? {} : { text: computer.text }), { headers: { 'Content-Type': 'application/json' } });
  });

  const { installInput } = await import('../web/input.js');
  const { installClipboard } = await import('../web/transfer-clipboard.js');
  // In a real page the window sees each event before the field does.
  const element = (extra) => {
    const node = Object.assign(new EventTarget(), {
      contains: () => false, setSelectionRange() {}, setAttribute() {},
      focus() { document.activeElement = this; }, blur() {}, ...extra,
    });
    node.fire = (type, detail = {}) => {
      const make = () => Object.assign(new Event(type, { cancelable: true }), detail);
      window.dispatchEvent(make());
      node.dispatchEvent(make());
    };
    return node;
  };
  const page = installClipboard({
    getCurrent: () => computer.session, getHostName: () => 'Office', getPlatform: () => computerSystem,
    showTransferToast: (text, options = {}) => { computer.toast = { text, ...options }; },
    hideTransferToast: () => { computer.toast = null; },
    showClipboardSurface: (surface) => { computer.toast = null; computer.surface = surface; },
    restoreStageFocus() {},
  });
  const stage = element();
  const field = element({ value: '' });
  const input = installInput({
    stage, softKeyboard: field, touchViewer: platform === 'iPhone', touchCursor: null,
    zoom: { frame: { left: 0, top: 0, width: 400, height: 225 }, viewport: { left: 0, top: 0, width: 400, height: 800 } },
    mode: () => 'mouse', getHost: () => ({ platform: computerSystem }),
    onBeforePaste: page.syncClipboardBeforePaste, onRemoteClipboardAction: page.noteRemoteClipboardAction,
    send(event) {
      sent.push(event.type === 'key' ? (event.action === 'down' ? '+' : '-') + event.code + (event.repeat ? ' again' : '') : `${event.type} ${event.text ?? event.action}`);
      return true;
    },
  });
  const settle = async () => { for (let n = 0; n < 4; n++) await new Promise(setImmediate); };
  const pass = async (ms) => { t.mock.timers.tick(ms); await settle(); };
  const pasteKey = async () => { input.keyCombo('MetaLeft', 'KeyV'); await settle(); };
  const type = async (value) => { field.value = value; field.fire('input', { inputType: 'insertText' }); await settle(); };
  return { computer, page, input, stage, field, reads, settle, pass, pasteKey, type, take: () => sent.splice(0) };
}

export const PRESSED = ['+MetaLeft', '+KeyV', '-KeyV', '-MetaLeft'];
export const isOffer = (toast) => toast?.text === 'Paste to Office' && toast.actionLabel === 'Paste';
