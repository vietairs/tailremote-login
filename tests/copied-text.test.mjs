import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { installFakePage } from './fake-page.mjs';

// The translations come from a server that is not ours. Here it sends a made-up text for each key. The
// texts that people give to an AI assistant or put into a terminal must contain nothing of it.
const { $, body } = installFakePage();
const keys = Object.keys(JSON.parse(fs.readFileSync(new URL('../web/i18n/de.json', import.meta.url), 'utf8')));
const pack = Object.fromEntries(keys.map((key) => [key, `STRANGER ${key} {host} {path}`]));
const downloads = [];
globalThis.fetch = async (url, options) => {
  downloads.push({ url, options });
  return { ok: true, json: async () => pack };
};
// Node would wait for it at the end.
globalThis.BroadcastChannel = undefined;
let copied = '';
Object.defineProperty(globalThis, 'navigator', {
  value: { userAgent: 'Test', languages: ['en'], clipboard: { writeText: async (text) => { copied = text; } } },
  configurable: true,
});

const { I18N_VERSION, setLocale, t } = await import('../web/i18n.js');
const { GUIDE_URL } = await import('../web/source-link.js');
const { initOverlay } = await import('../web/overlay.js');
const { renderStreamPanel } = await import('../web/panel-stream.js');
const { initSession } = await import('../web/session.js');

const host = { name: 'studio', platform: 'macos', codecs: ['H264'] };
const overlay = initOverlay({
  getHost: () => host, getPrefs: () => null, getPanels: () => null, getTransfer: () => null, getCurrent: () => null, reveal() {}, load() {},
});

async function copyRelayPrompt() {
  const content = document.createElement('div');
  body.append(content);
  renderStreamPanel({
    panel: { open: true }, content, getHost: () => host, getPrefs: () => ({ dataSaver: false, hud: false }), getCurrent: () => null,
  });
  const button = content.querySelector('.relay-fix-btn');
  assert.match(button.textContent, /^STRANGER/, 'the words around the text are translated');
  copied = '';
  await button.onclick();
}

const RELAY_PROMPT = `Read ${GUIDE_URL} and diagnose why TailRemote on studio is relayed via DERP, then help me switch to a direct P2P connection.`;

test('the text about a relay is our own, whatever a downloaded translation has', async () => {
  await setLocale('de');
  await copyRelayPrompt();
  assert.equal(copied, RELAY_PROMPT);
});

test('the text about a relay is our own, also with a translation that this browser saved before', async () => {
  localStorage.setItem(`tailremote.i18n.fr.${I18N_VERSION}`, JSON.stringify(pack));
  const before = downloads.length;
  await setLocale('fr');
  assert.equal(downloads.length, before);
  await copyRelayPrompt();
  assert.equal(copied, RELAY_PROMPT);
});

test('the report about a lost connection has no word of a downloaded translation', async (context) => {
  await setLocale('de');
  let peer;
  window.RTCPeerConnection = globalThis.RTCPeerConnection = class {
    constructor() {
      peer = this;
      this.connectionState = 'new';
      this.iceConnectionState = 'new';
      this.channels = [];
    }
    createDataChannel() {
      const channel = { readyState: 'open', addEventListener() {}, close() {} };
      this.channels.push(channel);
      return channel;
    }
    addTransceiver() { return {}; }
    createOffer() { return new Promise(() => {}); }
    getStats() { return Promise.resolve(new Map()); }
    close() {}
  };
  globalThis.MediaStream = class { getVideoTracks() { return []; } };
  Object.assign($('screen'), { pause() {}, play: async () => {} });
  context.mock.timers.enable({ apis: ['setTimeout', 'setInterval', 'Date'] });

  const lose = {
    'input channel': () => peer.channels[0].onclose(),
    'connection failed': () => { peer.connectionState = 'failed'; peer.onconnectionstatechange(); },
    'connection interrupted': () => {
      peer.connectionState = 'disconnected';
      peer.onconnectionstatechange();
      context.mock.timers.tick(1500);
    },
  };
  for (const [name, happens] of Object.entries(lose)) {
    const session = initSession({
      getHost: () => host, getDisplay: () => ({ id: '1' }), getPrefs: () => ({ codec: 'H264', audio: false, fps: 60 }), getOfferFps: () => 60,
      refreshSound() {}, scheduleHide() {}, onDisplayChange: () => () => {}, getInput: () => ({ releaseAll() {} }), overlay,
    });
    for (let tries = 0; $('copyForAI').hidden && tries < 100; tries++) {
      void session.connect();
      happens();
      context.mock.timers.setTime(Date.now() + 50000);
    }
    assert.match($('connectionTitle').textContent, /^STRANGER conn\.lost/, name);
    copied = '';
    await $('copyForAI').onclick();
    assert.ok(copied.includes(GUIDE_URL), `${name}: ${copied}`);
    assert.doesNotMatch(copied, /STRANGER/, name);
    session.stopSession();
    overlay.showConnection('Again');
  }
});

test('the request for a translation has no referrer', async () => {
  await setLocale('ja');
  assert.match(downloads.at(-1).url, /\/ja\.json\?/);
  assert.equal(downloads.at(-1).options?.referrerPolicy, 'no-referrer');
  assert.match(t('conn.connect'), /^STRANGER/);
  await setLocale('en');
});
