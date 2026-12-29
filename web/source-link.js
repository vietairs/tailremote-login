import { getLanguage, onLanguageChange } from './i18n.js';

// The licence asks for an offer of the source code to everybody who uses this program over a network.
// Both addresses are also in shared/update_core.c. A test compares them.
export const SOURCE_URL = 'https://github.com/vietairs/tailremote-login';
export const GUIDE_URL = SOURCE_URL + '/blob/main/SKILL.md';

// These words are here because packages do not contain web/i18n/, and login-strings.js is loaded
// only while login is on. Not yet checked by native speakers.
export const SOURCE_STRINGS = {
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

const sourceText = () => SOURCE_STRINGS[getLanguage()] || SOURCE_STRINGS.en;

// The source of exactly this version if it is one of our releases, else the repository.
export function sourceAddress(version) {
  return /^\d+\.\d+\.\d+-login\.\d+$/.test(version) ? `${SOURCE_URL}/tree/v${version}` : SOURCE_URL;
}

export function sourceLink(version) {
  const link = document.createElement('a');
  link.className = 'sourceLink';
  link.href = sourceAddress(version);
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  link.textContent = sourceText();
  return link;
}

// The link on the sign-in card is part of index.html. It names no version, because that card is
// shown to people who have not signed in.
export function initSourceLinks() {
  const translate = () => {
    for (const link of document.querySelectorAll('.sourceLink')) link.textContent = sourceText();
  };
  translate();
  onLanguageChange(translate);
}

// The texts of the original project name a guide that installs a version without the login.
export const withOurGuide = (text) => text.replaceAll('https://tailremote.com/SKILL.md', GUIDE_URL);
