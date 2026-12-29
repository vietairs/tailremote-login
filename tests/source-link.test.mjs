import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { installFakePage } from './fake-page.mjs';

const { $, body } = installFakePage();
const read = (path) => fs.readFileSync(new URL(path, import.meta.url), 'utf8');

// As in a package: the other languages come from the network, and here they are missing at first.
let packs = false;
globalThis.fetch = async (url) => {
  const language = /\/([\w-]+)\.json\?/.exec(url)?.[1];
  return packs && language ? { ok: true, json: async () => JSON.parse(read(`../web/i18n/${language}.json`)) } : { ok: false };
};
let copied = '';
Object.defineProperty(globalThis, 'navigator', {
  value: { userAgent: 'Test', languages: ['en'], clipboard: { writeText: async (text) => { copied = text; } } },
  configurable: true,
});

const { setLocale, SUPPORTED_LOCALES } = await import('../web/i18n.js');
const { GUIDE_URL, SOURCE_STRINGS, SOURCE_URL, sourceAddress } = await import('../web/source-link.js');
const { loginState } = await import('../web/login.js');
const { initOverlay } = await import('../web/overlay.js');
const { renderStreamPanel } = await import('../web/panel-stream.js');

const WORDS = {
  en: 'Source code',
  'zh-Hans': '源代码',
  'zh-Hant': '原始碼',
  ja: 'ソースコード',
  ko: '소스 코드',
  de: 'Quellcode',
  fr: 'Code source',
  es: 'Código fuente',
  pt: 'Código-fonte',
};

const cardLink = document.createElement('a');
cardLink.className = 'sourceLink';
body.append(cardLink);

const host = { name: 'studio', platform: 'macos', update: { current: '2.5.1-login.2' } };
const overlay = initOverlay({
  getHost: () => host,
  getPrefs: () => null,
  getPanels: () => null,
  getTransfer: () => null,
  getCurrent: () => null,
  reveal() {},
  load() {},
});

function streamPanel() {
  const content = document.createElement('div');
  body.append(content);
  renderStreamPanel({
    panel: { open: true },
    content,
    getHost: () => host,
    getPrefs: () => ({ dataSaver: false, hud: false }),
    getCurrent: () => null,
  });
  return content;
}

test('the source of a version of ours is its tag, and else the repository', () => {
  assert.equal(sourceAddress('2.5.1-login.2'), `${SOURCE_URL}/tree/v2.5.1-login.2`);
  assert.equal(sourceAddress('2.5.1-login.10'), `${SOURCE_URL}/tree/v2.5.1-login.10`);
  for (const version of [undefined, null, '', '2.0.0', 'v2.5.1-login.2', '2.5.1-login.2/../..', '2.5.1-login.2-test', '2.5.1-login.2\n', 7]) {
    assert.equal(sourceAddress(version), SOURCE_URL, String(version));
  }
});

test('the addresses are those that the hosts use', () => {
  const rules = read('../shared/update_core.c');
  const address = (name) => new RegExp(`${name}\\(void\\) \\{ return "(https://[^"]+)"; \\}`).exec(rules)?.[1];
  assert.equal(`${SOURCE_URL}/releases`, address('update_release_url'));
  assert.equal(GUIDE_URL, address('update_guide_url'));
});

test('the page offers the source at the end of the card with the sign-in, before any script runs', () => {
  const html = read('../web/index.html');
  const card = /<div class="connectionCard">[\s\S]*?<div class="connectionActions">[\s\S]*?<\/div>\s*(<a [^>]*>)([^<]*)<\/a>\s*<\/div>/.exec(html);
  assert.ok(card, 'no link at the end of the card');
  for (const part of ['class="sourceLink"', `href="${SOURCE_URL}"`, 'target="_blank"', 'rel="noopener noreferrer"']) assert.ok(card[1].includes(part), part);
  assert.equal(card[2], WORDS.en);
});

test('the link has its word in every language with login off, also without translations from the network', async () => {
  assert.deepEqual(SOURCE_STRINGS, WORDS);
  assert.deepEqual(Object.keys(WORDS).sort(), [...SUPPORTED_LOCALES].sort());
  assert.equal(loginState(), null);
  packs = false;
  const open = streamPanel().querySelector('.sourceLink');
  for (const language of [...SUPPORTED_LOCALES, 'en']) {
    await setLocale(language);
    assert.equal(cardLink.textContent, WORDS[language], language);
    assert.equal(open.textContent, WORDS[language], language);
    assert.equal(streamPanel().querySelector('.sourceLink').textContent, WORDS[language], language);
  }
});

test('the Stream panel ends with a link to the source of the running version', () => {
  const link = streamPanel().children.at(-1);
  assert.equal(link.href, `${SOURCE_URL}/tree/v2.5.1-login.2`);
  assert.equal(link.target, '_blank');
  assert.equal(link.rel, 'noopener noreferrer');
});

test('every prompt for an AI agent names our guide in all languages', async () => {
  packs = true;
  for (const language of SUPPORTED_LOCALES) {
    await setLocale(language);
    copied = '';
    await streamPanel().querySelector('.relay-fix-btn').onclick();
    assert.ok(copied.includes(GUIDE_URL) && copied.includes('studio'), `${language}: ${copied}`);
    assert.ok(!copied.includes('tailremote.com'), `${language}: ${copied}`);

    overlay.showConnection('Failed', true, { context: 'Test', error: 'Test' });
    copied = '';
    await $('copyForAI').onclick();
    assert.ok(copied.includes(GUIDE_URL), `${language}: ${copied}`);
    assert.ok(!copied.includes('tailremote.com'), `${language}: ${copied}`);
  }
  await setLocale('en');
});
