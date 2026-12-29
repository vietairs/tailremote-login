import assert from 'node:assert/strict';
import { test } from 'node:test';

const { SUPPORTED_LOCALES } = await import('../web/i18n.js');
const { HOME_SCREEN_STRINGS } = await import('../web/full-screen-panel.js');

test('every language has every Home Screen text', () => {
  assert.deepEqual(Object.keys(HOME_SCREEN_STRINGS).sort(), [...SUPPORTED_LOCALES].sort());
  for (const [language, strings] of Object.entries(HOME_SCREEN_STRINGS)) {
    assert.deepEqual(Object.keys(strings), Object.keys(HOME_SCREEN_STRINGS.en), language);
    for (const [key, text] of Object.entries(strings)) assert.ok(text.trim(), `${language} ${key}`);
  }
});
