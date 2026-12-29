import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { inputSender } from '../web/input-sender.js';

const { cases } = JSON.parse(
  readFileSync(new URL('../contract/vectors/input-frames.json', import.meta.url), 'utf8'),
);

// Runs the viewer's own sender with two channels that only write down what they are given.
function sentByViewer({ events, mouseChannelOpen = true }) {
  const sent = [];
  const channel = (name, open) => ({
    readyState: open ? 'open' : 'connecting',
    bufferedAmount: 0,
    addEventListener() {},
    send(data) {
      sent.push(
        typeof data === 'string'
          ? { channel: name, text: data }
          : { channel: name, bytes: Buffer.from(ArrayBuffer.isView(data) ? data : new Uint8Array(data)).toString('hex') },
      );
    },
  });
  const send = inputSender(channel('input', true), channel('mouse', mouseChannelOpen));
  for (const event of events) send(event);
  send.cancelPending(); // the viewer repeats a hover position later; those timers must not outlive the test
  return sent;
}

for (const item of cases) {
  test(`viewer input: ${item.name}`, (t) => {
    const expected = item.sent.map(({ means, ...message }) => message);
    const actual = sentByViewer(item);
    if (item.differsOn?.viewer) {
      t.diagnostic(`known difference: ${item.differsOn.viewer}`);
      assert.notDeepEqual(actual, expected, 'the viewer now agrees: remove "differsOn" from this case');
    } else {
      assert.deepEqual(actual, expected);
    }
  });
}

test('the file covers every kind of input message', () => {
  const kinds = new Set(cases.flatMap(({ sent }) => sent.map(({ bytes }) => bytes?.slice(0, 2))));
  for (const kind of ['01', '02', '03', '04', '05', '06', '07', '08']) assert.ok(kinds.has(kind), `kind ${kind}`);
});
