import assert from 'node:assert/strict';
import test from 'node:test';

import { readClipboardPayload } from '../web/clipboard-data.js';

function makeItem(entries) {
  const types = Object.keys(entries);
  return {
    types,
    async getType(type) {
      const value = entries[type];
      if (value instanceof Blob) return value;
      return new Blob([value], { type });
    },
  };
}

test('readClipboardPayload reads text/plain from clipboard.read() without calling readText()', async () => {
  let readTextCalls = 0;
  const clipboard = {
    async read() {
      return [makeItem({ 'text/plain': 'hello from ios' })];
    },
    async readText() {
      readTextCalls++;
      throw new DOMException('NotAllowedError');
    },
  };
  const payload = await readClipboardPayload(clipboard);
  assert.deepEqual(payload, { kind: 'text', text: 'hello from ios' });
  assert.equal(readTextCalls, 0);
});

test('readClipboardPayload returns plain text for text/html without media without calling readText()', async () => {
  let readTextCalls = 0;
  const clipboard = {
    async read() {
      return [makeItem({ 'text/html': '<b>hello</b>', 'text/plain': 'hello' })];
    },
    async readText() {
      readTextCalls++;
      throw new DOMException('NotAllowedError');
    },
  };
  const payload = await readClipboardPayload(clipboard);
  assert.deepEqual(payload, { kind: 'text', text: 'hello' });
  assert.equal(readTextCalls, 0);
});

test('readClipboardPayload resolves text/plain across split ClipboardItems without calling readText()', async () => {
  let readTextCalls = 0;
  const clipboard = {
    async read() {
      return [
        makeItem({ 'text/html': '<b>split</b>' }),
        makeItem({ 'text/plain': 'split' }),
      ];
    },
    async readText() {
      readTextCalls++;
      throw new DOMException('NotAllowedError');
    },
  };
  const payload = await readClipboardPayload(clipboard);
  assert.deepEqual(payload, { kind: 'text', text: 'split' });
  assert.equal(readTextCalls, 0);
});

test('readClipboardPayload returns html when text/html contains media without calling readText()', async () => {
  let readTextCalls = 0;
  const clipboard = {
    async read() {
      return [makeItem({ 'text/html': '<img src="https://example.com/a.png">', 'text/plain': 'alt' })];
    },
    async readText() {
      readTextCalls++;
      throw new DOMException('NotAllowedError');
    },
  };
  const payload = await readClipboardPayload(clipboard);
  assert.deepEqual(payload, {
    kind: 'html',
    html: '<img src="https://example.com/a.png">',
    text: 'alt',
  });
  assert.equal(readTextCalls, 0);
});

test('readClipboardPayload scans later HTML media items before returning plain text', async () => {
  let readTextCalls = 0;
  const clipboard = {
    async read() {
      return [
        makeItem({ 'text/html': '<b>caption</b>', 'text/plain': 'caption' }),
        makeItem({ 'text/html': '<img src="https://example.com/pic.png">', 'text/plain': 'pic' }),
      ];
    },
    async readText() {
      readTextCalls++;
      throw new DOMException('NotAllowedError');
    },
  };
  const payload = await readClipboardPayload(clipboard);
  assert.deepEqual(payload, {
    kind: 'html',
    html: '<img src="https://example.com/pic.png">',
    text: 'pic',
  });
  assert.equal(readTextCalls, 0);
});

test('readClipboardPayload returns image file when clipboard.read() contains image/png', async () => {
  let readTextCalls = 0;
  const pngBlob = new Blob([new Uint8Array([137, 80, 78, 71])], { type: 'image/png' });
  const clipboard = {
    async read() {
      return [makeItem({ 'image/png': pngBlob, 'text/plain': 'ignored' })];
    },
    async readText() {
      readTextCalls++;
      throw new DOMException('NotAllowedError');
    },
  };
  const payload = await readClipboardPayload(clipboard);
  assert.equal(payload.kind, 'files');
  assert.equal(payload.files.length, 1);
  assert.equal(payload.files[0].type, 'image/png');
  assert.equal(readTextCalls, 0);
});

test('readClipboardPayload returns empty when clipboard.read() returns empty items and readText() rejects', async () => {
  const clipboard = {
    async read() {
      return [];
    },
    async readText() {
      throw new DOMException('NotAllowedError');
    },
  };
  const payload = await readClipboardPayload(clipboard);
  assert.deepEqual(payload, { kind: 'empty' });
});

test('readClipboardPayload falls back to readText() when clipboard.read() returns empty items', async () => {
  const clipboard = {
    async read() {
      return [];
    },
    async readText() {
      return 'plain fallback';
    },
  };
  const payload = await readClipboardPayload(clipboard);
  assert.deepEqual(payload, { kind: 'text', text: 'plain fallback' });
});

test('readClipboardPayload falls back to readText() only when clipboard.read is unavailable', async () => {
  const clipboard = {
    async readText() {
      return 'fallback text';
    },
  };
  const payload = await readClipboardPayload(clipboard);
  assert.deepEqual(payload, { kind: 'text', text: 'fallback text' });
});

test('readClipboardPayload returns null when clipboard is missing or unsupported', async () => {
  assert.equal(await readClipboardPayload(null), null);
  assert.equal(await readClipboardPayload({}), null);
});

const failing = (name) => async () => { throw new DOMException('refused', name); };

const refused = { kind: 'refused' };

test('readClipboardPayload does not read again when read() is refused', async () => {
  let readTextCalls = 0;
  const readText = async () => { readTextCalls++; return 'old text'; };
  assert.deepEqual(await readClipboardPayload({ read: failing('NotAllowedError'), readText }), refused);
  assert.equal(readTextCalls, 0);
  assert.deepEqual(await readClipboardPayload({ readText: failing('NotAllowedError') }), refused);
});

test('readClipboardPayload uses readText() when read() is not supported', async () => {
  const readText = async () => 'text';
  for (const name of ['NotSupportedError', 'TypeError']) {
    assert.deepEqual(await readClipboardPayload({ read: failing(name), readText }), { kind: 'text', text: 'text' });
    assert.equal(await readClipboardPayload({ read: failing(name) }), null);
    assert.equal(await readClipboardPayload({ read: failing(name), readText: failing(name) }), null);
    assert.deepEqual(await readClipboardPayload({ read: failing(name), readText: failing('NotAllowedError') }), refused);
  }
});

test('readClipboardPayload does not read again when the items hold no text', async () => {
  let readTextCalls = 0;
  const clipboard = {
    read: async () => [makeItem({ 'web application/x': 'x' }), makeItem({ 'text/plain': '' })],
    readText: async () => { readTextCalls++; return 'other'; },
  };
  assert.deepEqual(await readClipboardPayload(clipboard), { kind: 'empty' });
  assert.equal(readTextCalls, 0);
});

test('a text that read() names but cannot give comes from readText(), or the person is asked', async () => {
  const lost = { types: ['text/plain'], getType: failing('NotFoundError') };
  const lostWithHtml = {
    types: ['text/html', 'text/plain'],
    getType: async (type) => {
      if (type === 'text/plain') throw new DOMException('gone', 'NotFoundError');
      return new Blob(['<b>x</b>'], { type });
    },
  };
  for (const item of [lost, lostWithHtml]) {
    const read = async () => [item];
    assert.deepEqual(await readClipboardPayload({ read, readText: async () => 'text' }), { kind: 'text', text: 'text' });
    assert.deepEqual(await readClipboardPayload({ read, readText: failing('NotAllowedError') }), refused);
    assert.deepEqual(await readClipboardPayload({ read }), refused);
  }
});
