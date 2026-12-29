import test from 'node:test';
import assert from 'node:assert/strict';

let asked = 0;
const requests = [];

globalThis.window = {
  addEventListener() {},
  removeEventListener() {},
  dispatchEvent: (event) => { if (event.type === 'tailremote-sign-in') ++asked; },
};
globalThis.document = {
  documentElement: { lang: 'en' },
  getElementById: () => null,
  querySelectorAll: () => [],
  addEventListener() {},
  removeEventListener() {},
};
globalThis.requestAnimationFrame = (work) => setTimeout(work, 0);
globalThis.XMLHttpRequest = class {
  upload = {};
  aborted = false;
  open() {}
  setRequestHeader() {}
  send() { requests.push(this); }
  abort() {
    if (this.status || this.aborted) return;
    this.aborted = true;
    this.onabort();
  }
  answer(status, body) {
    this.status = status;
    this.responseText = JSON.stringify(body);
    this.onload();
  }
};

const { createTransferQueue } = await import('../web/transfer-queue.js');
const settle = () => new Promise((done) => setTimeout(done, 5));
const files = (count) => Array.from({ length: count }, (_, n) => ({ file: { name: `${n}.txt` }, name: `${n}.txt`, size: 5, status: 'pending', uploadedBytes: 0 }));

test('the first refused file ends every waiting upload and asks once to sign in', async () => {
  const enqueue = createTransferQueue(() => {}, async () => false);
  const first = files(20);
  const second = files(20);
  enqueue(first, [{ name: 'a' }, { name: 'b' }], 'downloads');
  enqueue(second, [{ name: 'c' }, { name: 'd' }], 'desktop');
  assert.equal(requests.length, 2);
  requests[0].answer(401, { error: 'x', code: 'login-ended', authRequired: true });
  await settle();
  assert.equal(requests.length, 2);
  assert.equal(requests[1].aborted, true);
  assert.equal(asked, 1);
  assert.ok([...first, ...second].every((item) => item.status === 'error'));

  // Uploads work again after signing in.
  const later = files(3);
  enqueue(later, [{ name: 'e' }, { name: 'f' }], 'downloads');
  for (let n = 2; n < 5; ++n) {
    requests[n].answer(200, { name: 'ok' });
    await settle();
  }
  assert.ok(later.every((item) => item.status === 'done'));
  assert.equal(asked, 1);
});

test('any other refusal fails only its own file', async () => {
  requests.length = asked = 0;
  const items = files(2);
  createTransferQueue(() => {}, async () => false)(items, [{ name: 'a' }, { name: 'b' }], 'downloads');
  requests[0].answer(507, { error: 'Disk full' });
  requests[1].answer(200, { name: 'ok' });
  await settle();
  assert.deepEqual(items.map((item) => item.status), ['error', 'done']);
  assert.equal(asked, 0);
});
