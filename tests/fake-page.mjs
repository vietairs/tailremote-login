import fs from 'node:fs';

// A small stand-in for the parts of a browser page that the viewer tests need.
class FakeNode {
  constructor(tag, id = '') {
    this.tagName = tag.toUpperCase();
    this.id = id;
    this.className = '';
    this.childNodes = [];
    this.attributes = {};
    this.dataset = {};
    this.hidden = false;
    this.disabled = false;
    this.open = false;
    this.parent = null;
    this.style = { setProperty() {}, removeProperty() {} };
    const names = () => this.className.split(' ').filter(Boolean);
    this.classList = {
      add: (name) => { if (!names().includes(name)) this.className = [...names(), name].join(' '); },
      remove: (name) => { this.className = names().filter((item) => item !== name).join(' '); },
      contains: (name) => names().includes(name),
      toggle: (name, on = !names().includes(name)) => this.classList[on ? 'add' : 'remove'](name),
    };
  }

  get isConnected() { return true; }
  get children() { return this.childNodes.filter((node) => node instanceof FakeNode); }
  get textContent() { return this.childNodes.map((node) => node.textContent ?? node).join(''); }
  set textContent(text) { this.childNodes = text ? [String(text)] : []; }

  append(...nodes) {
    for (const node of nodes) {
      if (node instanceof FakeNode) node.parent = this;
      this.childNodes.push(node);
    }
  }

  replaceChildren(...nodes) {
    this.childNodes = [];
    this.append(...nodes);
  }

  setAttribute(name, value) { this.attributes[name] = String(value); }
  getAttribute(name) { return this.attributes[name] ?? null; }
  removeAttribute(name) { delete this.attributes[name]; }
  addEventListener() {}
  contains(node) { return node === this || this.children.some((child) => child.contains(node)); }
  focus() {}
  reset() {}
  show() { this.open = true; }
  close() { this.open = false; }

  // Knows tags and classes, also below each other: 'button', '.updatePrimary', '.segmented button'.
  matches(selector) {
    const parts = selector.split(' ');
    const last = parts.pop();
    if (last.startsWith('.') ? !this.classList.contains(last.slice(1)) : this.tagName !== last.toUpperCase()) return false;
    if (!parts.length) return true;
    for (let node = this.parent; node; node = node.parent) if (node.matches(parts.join(' '))) return true;
    return false;
  }

  querySelectorAll(selector) {
    return this.children.flatMap((child) => [...(child.matches(selector) ? [child] : []), ...child.querySelectorAll(selector)]);
  }

  querySelector(selector) { return this.querySelectorAll(selector)[0] ?? null; }
}

// Every ID exists. An element is made when the viewer asks for it, hidden if index.html says so.
export function installFakePage() {
  const html = fs.readFileSync(new URL('../web/index.html', import.meta.url), 'utf8');
  const byId = new Map();
  const events = [];
  const body = new FakeNode('body');
  const $ = (id) => {
    if (!byId.has(id)) {
      byId.set(id, new FakeNode('div', id));
      byId.get(id).hidden = new RegExp(`<[^>]* id="${id}"[^>]* hidden[ >]`).test(html);
      body.append(byId.get(id));
    }
    return byId.get(id);
  };
  const stores = () => {
    const saved = new Map();
    return {
      getItem: (key) => saved.get(key) ?? null,
      setItem: (key, value) => saved.set(key, String(value)),
      removeItem: (key) => saved.delete(key),
      key: (index) => [...saved.keys()][index] ?? null,
      get length() { return saved.size; },
    };
  };
  const page = {
    localStorage: stores(),
    sessionStorage: stores(),
    window: { addEventListener() {}, removeEventListener() {}, dispatchEvent: (event) => events.push(event) },
    document: {
      documentElement: { lang: 'en' },
      visibilityState: 'visible',
      createElement: (tag) => new FakeNode(tag),
      getElementById: $,
      querySelectorAll: (selector) => (/^[.a-z][\w-]*$/i.test(selector) ? body.querySelectorAll(selector) : []),
      addEventListener() {},
      removeEventListener() {},
    },
    location: { protocol: 'https:', hostname: 'studio.example.ts.net', href: 'https://studio.example.ts.net/', reload() {} },
    CustomEvent: class { constructor(type, { detail } = {}) { this.type = type; this.detail = detail; } },
    MutationObserver: class { observe() {} },
  };
  for (const [name, value] of Object.entries(page)) {
    Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
  }
  return { $, body, events };
}
