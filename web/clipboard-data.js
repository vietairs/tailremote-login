export const hasHtmlMedia = (html) => /<(?:img|svg|picture|canvas|video|object)\b|data:image\//i.test(html);

export function mimeToExt(type) {
  const sub = String(type || '').toLowerCase().split('/')[1]?.split(';')[0]?.split('+')[0] || '';
  if (sub === 'jpeg') return 'jpg';
  if (/^[a-z0-9]+$/.test(sub)) return sub;
  return 'png';
}

export function extractClipboardData(dt) {
  if (!dt) return { kind: 'empty' };
  const rawFiles = Array.from(dt.files || []);
  if (!rawFiles.length && dt.items) {
    for (const item of dt.items) {
      if (item.kind === 'file') {
        const f = item.getAsFile();
        if (f) rawFiles.push(f);
      }
    }
  }
  if (rawFiles.length) {
    const ts = Date.now();
    const files = rawFiles.map((file, i) => {
      if (file.name && file.name.trim()) return file;
      const ext = mimeToExt(file.type);
      const suffix = rawFiles.length > 1 ? `-${i + 1}` : '';
      return new File([file], `clipboard-${ts}${suffix}.${ext}`, {
        type: file.type,
        lastModified: file.lastModified,
      });
    });
    return { kind: 'files', files };
  }
  const html = dt.getData('text/html');
  const text = dt.getData('text/plain');
  if (html && (hasHtmlMedia(html) || !text)) return { kind: 'html', html, text };
  if (text) return { kind: 'text', text };
  return { kind: 'empty' };
}

// Empty if the item holds no text, null if the browser names one but cannot give it.
async function plainTextOf(item) {
  if (!item?.types.includes('text/plain')) return '';
  try { return await (await item.getType('text/plain')).text(); } catch { return null; }
}

// How a browser says that it does not have a function at all.
const isUnsupported = (err) => err?.name === 'NotSupportedError' || err?.name === 'TypeError';

/**
 * What the clipboard of this device holds. Null: this browser has no way to read it, as every browser on plain HTTP.
 * `refused`: it has one, but not now. The person said No, or the page has no focus or no recent touch. Browsers give
 * the same error for all of these, so nobody can tell them apart, and only the next paste shows if it lasts.
 * One paste reads the clipboard once: WebKit refuses a second read after the same tap or key. So
 * readText() is only for a browser whose read() is missing, not supported, or gave nothing usable.
 */
export async function readClipboardPayload(clipboard) {
  if (!clipboard) return null;
  const refused = { kind: 'refused' };
  try {
    let items = null;
    if (typeof clipboard.read === 'function') {
      try {
        items = await clipboard.read();
      } catch (err) {
        if (!isUnsupported(err)) return refused;
      }
    }
    let text = null;
    if (items) {
      for (const item of items) {
        const imgType =
          item.types.find((type) => type === 'image/png') ||
          item.types.find((type) => type === 'image/jpeg') ||
          item.types.find((type) => type.startsWith('image/'));
        if (imgType) {
          const blob = await item.getType(imgType);
          const ext = mimeToExt(imgType);
          const file = new File([blob], `clipboard-${Date.now()}.${ext}`, { type: imgType });
          return { kind: 'files', files: [file] };
        }
      }
      let sharedText;
      const textFor = async (item) => {
        if (item?.types.includes('text/plain')) return plainTextOf(item);
        if (sharedText === undefined) {
          sharedText = await plainTextOf(items.find((other) => other.types.includes('text/plain')));
        }
        return sharedText;
      };
      let firstText = '';
      for (const item of items) {
        if (!item.types.includes('text/html')) continue;
        const html = await (await item.getType('text/html')).text();
        const own = await textFor(item);
        if (html && (hasHtmlMedia(html) || own === '')) return { kind: 'html', html, text: own || '' };
        firstText ||= own;
      }
      text = firstText || await textFor();
      if (!items.length) {
        try { text = await clipboard.readText(); } catch {}
      }
    }
    if (text === null) {
      const none = items ? refused : null;
      if (typeof clipboard.readText !== 'function') return none;
      try {
        text = await clipboard.readText();
      } catch (err) {
        return isUnsupported(err) ? none : refused;
      }
    }
    return text ? { kind: 'text', text } : { kind: 'empty' };
  } catch {
    return refused;
  }
}

export function copyTextViaExecCommand(text) {
  if (typeof document === 'undefined' || typeof document.execCommand !== 'function' || typeof document.createElement !== 'function') {
    return false;
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute?.('readonly', '');
  ta.style.cssText = 'position:fixed;left:-9999px;top:0;width:1px;height:1px;opacity:0;pointer-events:none;font-size:16px';
  document.body.append(ta);
  ta.focus?.({ preventScroll: true });
  ta.select?.();
  ta.setSelectionRange?.(0, text.length);
  let ok = false;
  try {
    // Without the focus, the browser would copy something else and still report success.
    ok = document.activeElement === ta && Boolean(document.execCommand('copy'));
  } catch {}
  ta.value = '';
  ta.remove?.();
  return ok;
}

/**
 * Copies a text of the page itself after a tap. True only if it is on the clipboard of this device.
 * An app that shows this page answers writeText(). It may refuse, and offer the new text in place of an older one of the
 * computer that the page has forgotten already. So writeText() is only for a browser that cannot copy without it.
 */
export async function copyTextToClipboard(text) {
  const button = document.activeElement;
  let focusVisible;
  // An old browser does not know this selector and throws.
  try { focusVisible = Boolean(button?.matches?.(':focus-visible')); } catch {}
  const copied = copyTextViaExecCommand(text);
  button?.focus?.({ preventScroll: true, focusVisible });
  if (copied) return true;
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}
