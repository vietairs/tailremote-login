import { api } from './api.js';
import { copyTextViaExecCommand, extractClipboardData, readClipboardPayload } from './clipboard-data.js';
import { t } from './i18n.js';
import { formatBytes, uploadPastedFiles } from './transfer-queue.js';

export { extractClipboardData };

const CLIPBOARD_POST_TIMEOUT_MS = 5000;
const CLIPBOARD_GET_TIMEOUT_MS = 10000;
const PASTE_UPLOAD_STALL_TIMEOUT_MS = 10000;
const COPY_OFFER_MS = 8000;
// The computer has this long to tell of something new after a copy shortcut. After that, nothing was copied.
const COPY_NEWS_MS = 1500;
// Some Linux computers do not tell when their clipboard changes. The page reads their text this long after the shortcut.
const LINUX_COPY_READ_MS = 300;

const isInFront = () =>
  !document.hidden && (typeof document.hasFocus !== 'function' || document.hasFocus());

function linkAbort(parentSignal, timeoutMs = 0) {
  const controller = new AbortController();
  let timedOut = false;
  let timer = null;
  const onParentAbort = () => controller.abort(parentSignal.reason);
  if (parentSignal) {
    if (parentSignal.aborted) controller.abort(parentSignal.reason);
    else parentSignal.addEventListener('abort', onParentAbort, { once: true });
  }
  if (timeoutMs > 0 && !controller.signal.aborted) {
    timer = setTimeout(() => { timedOut = true; controller.abort('timeout'); }, timeoutMs);
  }
  return {
    controller,
    isTimedOut: () => timedOut,
    cleanup() {
      if (timer) { clearTimeout(timer); timer = null; }
      if (parentSignal) parentSignal.removeEventListener('abort', onParentAbort);
    },
  };
}

export function installClipboard({
  getCurrent,
  getHostName,
  getPlatform,
  showTransferToast,
  hideTransferToast,
  showClipboardSurface,
  restoreStageFocus,
}) {
  let lastLocalSig = null;
  let remoteOwnsClipboard = false;
  let leftSinceRemoteOwnership = false;
  // The computer has what this device had when the page last saw it, and the person did not leave the page since then.
  // Then a paste needs only the keys, also if the page may not read the clipboard of this device.
  let hasSameContent = false;
  // Counts how often the person left the page. What was on its way then may be older than a new copy on this device.
  let timesLeft = 0;
  let remoteClipboardVersion = 0;
  let localSnapshot = Promise.resolve();
  let localSnapshotId = 0;
  // From a copy shortcut until it is known if it copied something: what was true before the shortcut.
  let copyWait = null;
  // The last text that the page knows to be on the clipboard of the computer.
  let computerSig = null;
  let clipboardGetInFlight = null;
  let clipboardGetDirty = false;
  let clipboardGetAbort = null;
  let clipboardPostAbort = null;
  let clipboardPostChain = Promise.resolve();
  let clipboardPostInFlight = 0;
  let clipboardPostSessionKey = null;
  let inFlightPostSig = null;
  let inFlightPostEchoConsumed = false;
  const pendingEchoes = [];
  let pendingRemoteAfterPost = false;
  let pendingRemoteAfterPostSessionKey = null;
  let pendingRemoteAfterPostVersion = 0;
  let clipboardWriteInFlight = null;
  let clipboardWriteTimer = null;
  let pendingClipboardWrite = null;
  let lastSessionKey = null;
  let clipboardToastActive = false;
  let pasteHintShown = false;
  // Only the newest paste may show the offer to paste. An offer that the person took or closed ends its paste.
  let newestPaste = 0;
  // The text of an offer to copy, until the person took it or saw the offer in front for its full time.
  // It is out of date as soon as `remoteClipboardVersion` is another one.
  let keptText = null;
  let keptTextTimer = null;

  function dropKeptText() {
    clearTimeout(keptTextTimer);
    keptText = null;
  }

  function keepText(text, version, sessKey) {
    dropKeptText();
    keptText = { text, version, sessKey, away: !isInFront() };
    if (!keptText.away) keptTextTimer = setTimeout(dropKeptText, COPY_OFFER_MS);
  }

  function clearActiveClipboardToast(restoreFocus = false) {
    if (!clipboardToastActive) return;
    clipboardToastActive = false;
    hideTransferToast({ restoreFocus });
  }

  function isPostInFlightFor(sessKey) {
    return clipboardPostInFlight > 0 && clipboardPostSessionKey === sessKey;
  }

  function prunePendingEchoes(now = performance.now()) {
    for (let i = pendingEchoes.length - 1; i >= 0; i--) {
      if (pendingEchoes[i].expiresAt <= now) pendingEchoes.splice(i, 1);
    }
  }

  function clearPendingEchoes() {
    pendingEchoes.length = 0;
  }

  function expectPostEcho(sig) {
    if (!sig) return;
    const now = performance.now();
    prunePendingEchoes(now);
    pendingEchoes.push({ sig, expiresAt: now + 500 });
    if (pendingEchoes.length > 16) pendingEchoes.shift();
  }

  function consumeExpectedEcho(sig, sessKey) {
    if (isPostInFlightFor(sessKey) && !inFlightPostEchoConsumed && sig === inFlightPostSig) {
      inFlightPostEchoConsumed = true;
      return true;
    }
    const now = performance.now();
    prunePendingEchoes(now);
    const idx = pendingEchoes.findIndex((entry) => entry.sig === sig);
    if (idx !== -1) {
      pendingEchoes.splice(idx, 1);
      return true;
    }
    return false;
  }

  function cancelPendingClipboardWrite() {
    if (clipboardWriteTimer) {
      clearTimeout(clipboardWriteTimer);
      clipboardWriteTimer = null;
    }
    pendingClipboardWrite = null;
  }

  function drainClipboardWrites() {
    if (clipboardWriteInFlight) return clipboardWriteInFlight;
    const run = (async () => {
      while (pendingClipboardWrite && !clipboardWriteTimer) {
        const next = pendingClipboardWrite;
        pendingClipboardWrite = null;
        await applyRemoteClipboardText(next.text, next.version, next.sessKey, next);
      }
    })();
    clipboardWriteInFlight = run;
    run.finally(() => {
      if (clipboardWriteInFlight === run) {
        clipboardWriteInFlight = null;
        if (pendingClipboardWrite && !clipboardWriteTimer) {
          void drainClipboardWrites();
        }
      }
    });
    return run;
  }

  async function flushPendingClipboardWrite(sessKey) {
    if (clipboardWriteTimer) {
      clearTimeout(clipboardWriteTimer);
      clipboardWriteTimer = null;
    }
    if (
      pendingClipboardWrite &&
      (pendingClipboardWrite.sessKey !== sessKey || pendingClipboardWrite.version !== remoteClipboardVersion)
    ) {
      pendingClipboardWrite = null;
    }
    if (clipboardWriteInFlight || pendingClipboardWrite) {
      await drainClipboardWrites();
    }
  }

  function sessionKey(sess) {
    if (!sess) return null;
    return sess.id !== undefined ? sess.id : sess;
  }

  function abortClipboardGet() {
    clipboardGetDirty = false;
    try { clipboardGetAbort?.abort(); } catch {}
  }

  function claimRemoteOwnership({ clearEchoes = false } = {}) {
    cancelPendingClipboardWrite();
    clearActiveClipboardToast(true);
    if (clearEchoes) clearPendingEchoes();
    pendingRemoteAfterPost = false;
    pendingRemoteAfterPostSessionKey = null;
    abortClipboardGet();
    snapshotLocalForRemoteOwnership(++remoteClipboardVersion);
  }

  /** `copied` says if the shortcut copied something. If not, everything is as before it. */
  function endCopyWait(copied) {
    if (!copyWait) return;
    const wait = copyWait;
    copyWait = null;
    clearTimeout(wait.newsTimer);
    clearTimeout(wait.readTimer);
    if (!copied) {
      localSnapshotId++;
      localSnapshot = Promise.resolve();
      lastLocalSig = wait.sig;
      remoteOwnsClipboard = wait.owned;
      leftSinceRemoteOwnership = wait.owned && (wait.left || leftSinceRemoteOwnership);
    }
    wait.end();
  }

  function startCopyWait(sessKey) {
    // A second shortcut starts the time again. Before it is still before the first one.
    const wait = copyWait || { owned: remoteOwnsClipboard, left: leftSinceRemoteOwnership, sig: lastLocalSig };
    if (!copyWait) wait.ended = new Promise((resolve) => { wait.end = resolve; });
    clearTimeout(wait.newsTimer);
    clearTimeout(wait.readTimer);
    claimRemoteOwnership();
    copyWait = wait;
    wait.newsTimer = setTimeout(() => endCopyWait(false), COPY_NEWS_MS);
    if (getPlatform?.() === 'linux') {
      const version = remoteClipboardVersion;
      wait.readTimer = setTimeout(() => void lookForCopy(version, sessKey), LINUX_COPY_READ_MS);
    }
  }

  async function readComputerSig() {
    const data = await fetchClipboardJson('GET', undefined, { timeoutMs: CLIPBOARD_GET_TIMEOUT_MS });
    return typeof data?.text === 'string' && data.text ? textSig(data.text) : '';
  }

  /** Compares the text of a Linux computer with the one that the page knows. */
  async function lookForCopy(version, sessKey) {
    let sig = null;
    try { sig = await readComputerSig(); } catch {}
    if (activeSessionKey() !== sessKey || version !== remoteClipboardVersion) return;
    if (sig === null || (sig && sig === computerSig)) {
      endCopyWait(false);
      return;
    }
    if (sig) computerSig = sig;
    // An empty text stands for something without a text, or for a secret.
    if (copyWait) endCopyWait(true);
    else if (sig) claimRemoteOwnership();
  }

  /** What a Linux computer has now is old. Without it, the page could not see later that nothing was copied. */
  async function sessionOpened() {
    const sessKey = activeSessionKey();
    if (!sessKey || getPlatform?.() !== 'linux') return;
    const version = remoteClipboardVersion;
    let sig = '';
    try { sig = await readComputerSig(); } catch {}
    if (sig && activeSessionKey() === sessKey && version === remoteClipboardVersion && computerSig === null) computerSig = sig;
  }

  function resetClipboardState(nextKey = null) {
    lastSessionKey = nextKey;
    endCopyWait(false);
    computerSig = null;
    remoteClipboardVersion++;
    remoteOwnsClipboard = false;
    leftSinceRemoteOwnership = false;
    hasSameContent = false;
    cancelPendingClipboardWrite();
    dropKeptText();
    clearPendingEchoes();
    inFlightPostEchoConsumed = false;
    pendingRemoteAfterPost = false;
    pendingRemoteAfterPostSessionKey = null;
    pasteHintShown = false;
    clearActiveClipboardToast();
    abortClipboardGet();
    try { clipboardPostAbort?.abort(); } catch {}
  }

  function activeSessionKey() {
    const key = sessionKey(typeof getCurrent === 'function' ? getCurrent() : null);
    if (key !== lastSessionKey) {
      resetClipboardState(key);
    }
    return key;
  }

  function resetSession() {
    resetClipboardState(null);
  }

  function onLeave() {
    pasteHintShown = false;
    hasSameContent = false;
    timesLeft++;
    if (remoteOwnsClipboard) leftSinceRemoteOwnership = true;
    if (keptText) {
      keptText.away = true;
      clearTimeout(keptTextTimer);
    }
  }

  function onReturn() {
    if (!keptText?.away || !isInFront()) return;
    const { text, version, sessKey } = keptText;
    dropKeptText();
    if (activeSessionKey() !== sessKey || version !== remoteClipboardVersion) return;
    pendingClipboardWrite = { text, version, sessKey, again: true };
    void drainClipboardWrites();
  }

  window.addEventListener('blur', onLeave);
  window.addEventListener('focus', onReturn);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) onLeave();
    else onReturn();
  });

  // Browsers change line ends and fixed spaces when they write a text to the clipboard. It is still the same text.
  const textSig = (text) => `text:${text.replace(/\r\n?/g, '\n').replace(/\u00a0/g, ' ')}`;
  const htmlSig = (html, text) => `html:${html.length}:${html}|${text.length}:${text}`;
  const filesSig = (files) => 'files:' + files.map((f) => `${f.name}:${f.size}:${f.lastModified}`).join('|');

  async function imageSig(blob, type) {
    const head = new Uint8Array(await blob.slice(0, 64).arrayBuffer());
    const tail = new Uint8Array(await blob.slice(Math.max(0, blob.size - 64)).arrayBuffer());
    let hex = '';
    for (const b of head) hex += b.toString(16).padStart(2, '0');
    hex += ':';
    for (const b of tail) hex += b.toString(16).padStart(2, '0');
    return `image:${type}:${blob.size}:${hex}`;
  }

  async function readLocalClipboard() {
    const payload = await readClipboardPayload(navigator.clipboard);
    if (!payload || payload.kind === 'refused') return payload;
    if (payload.kind === 'files') {
      const [file] = payload.files;
      return { kind: 'files', files: payload.files, sig: await imageSig(file, file.type) };
    }
    if (payload.kind === 'html') {
      return { kind: 'html', html: payload.html, text: payload.text, sig: htmlSig(payload.html, payload.text) };
    }
    if (payload.kind === 'text') {
      return { kind: 'text', text: payload.text, sig: textSig(payload.text) };
    }
    return { kind: 'empty', sig: '' };
  }

  async function fetchClipboardJson(method = 'GET', body, { signal, timeoutMs = 0 } = {}) {
    const { controller, isTimedOut, cleanup } = linkAbort(signal, timeoutMs);
    const makeAbortErr = () => (isTimedOut()
      ? Object.assign(new Error(t('transfer.networkError')), { timedOut: true })
      : Object.assign(new Error(t('transfer.cancelled')), { name: 'AbortError', aborted: true }));
    if (controller.signal.aborted) {
      cleanup();
      throw makeAbortErr();
    }
    let onAbort;
    const abortPromise = new Promise((_, reject) => {
      onAbort = () => reject(makeAbortErr());
      controller.signal.addEventListener('abort', onAbort, { once: true });
    });
    try {
      return await Promise.race([
        api('/api/clipboard', method, body, { signal: controller.signal }),
        abortPromise,
      ]);
    } catch (err) {
      if (isTimedOut() && !err?.timedOut) throw makeAbortErr();
      throw err;
    } finally {
      controller.signal.removeEventListener('abort', onAbort);
      cleanup();
    }
  }

  async function commitDroppedFiles(files, autoPaste, stageInteractionSeq) {
    const payload = { files };
    const commitSess = activeSessionKey();
    const sameSession = Boolean(
      commitSess && autoPaste?.sessionKey && commitSess === autoPaste.sessionKey,
    );
    const interacted = Boolean(
      autoPaste && stageInteractionSeq !== autoPaste.interactionSeq,
    );
    const windowTrack = autoPaste?.windowTrack || null;
    if (autoPaste && sameSession && (!interacted || windowTrack)) {
      payload.paste = true;
      payload.x = autoPaste.x;
      payload.y = autoPaste.y;
      if (autoPaste.display) payload.display = autoPaste.display;
      if (windowTrack) {
        payload.windowId = windowTrack.windowId;
        payload.relX = windowTrack.relX;
        payload.relY = windowTrack.relY;
        payload.winW = windowTrack.winW;
        payload.winH = windowTrack.winH;
        payload.interacted = interacted;
      }
    }
    endCopyWait(true);
    const commitVersion = ++remoteClipboardVersion;
    const timesLeftBefore = timesLeft;
    cancelPendingClipboardWrite();
    pendingRemoteAfterPost = false;
    pendingRemoteAfterPostSessionKey = null;
    abortClipboardGet();
    const commitRes = await api('/api/clipboard', 'POST', payload);
    if (commitSess && activeSessionKey() === commitSess && commitVersion === remoteClipboardVersion) {
      remoteOwnsClipboard = false;
      leftSinceRemoteOwnership = false;
      hasSameContent = isInFront() && timesLeft === timesLeftBefore;
    }
    return Boolean(commitRes?.pasted || commitRes?.dropped || commitRes?.pending);
  }

  /** What the person pastes: `pastedPayload` if the browser gave it with the paste, else the clipboard of this device. */
  async function localContent(pastedPayload) {
    if (pastedPayload === undefined) return readLocalClipboard();
    if (pastedPayload?.kind === 'files' && pastedPayload.files?.length > 0) {
      const { files } = pastedPayload;
      const sig =
        files.length === 1 && files[0].type?.startsWith('image/')
          ? await imageSig(files[0], files[0].type)
          : filesSig(files);
      return { kind: 'files', files, sig };
    }
    if (pastedPayload?.kind === 'html' && pastedPayload.html) {
      const text = pastedPayload.text || '';
      return { kind: 'html', html: pastedPayload.html, text, sig: htmlSig(pastedPayload.html, text) };
    }
    if (pastedPayload?.kind === 'text' && pastedPayload.text) {
      return { kind: 'text', text: pastedPayload.text, sig: textSig(pastedPayload.text) };
    }
    return { kind: 'empty', sig: '' };
  }

  /** Offers a field to paste into, for when the page could not read the clipboard of this device. */
  function offerPaste(sessKey) {
    if (!showClipboardSurface) return;
    clipboardToastActive = 'paste';
    const label = t('transfer.pasteTo', { name: getHostName() });
    showTransferToast(label, {
      actionLabel: t('transfer.paste'),
      onDismiss: () => { newestPaste++; },
      onAction: () => {
        newestPaste++;
        if (activeSessionKey() !== sessKey) {
          clearActiveClipboardToast();
          return;
        }
        clipboardToastActive = true;
        showClipboardSurface({
          mode: 'paste',
          label,
          placeholder: t('transfer.paste'),
          onPaste: async (dt) => {
            clipboardToastActive = false;
            hideTransferToast();
            restoreStageFocus?.();
            if (activeSessionKey() !== sessKey) return;
            const payload = extractClipboardData(dt);
            if (payload.kind === 'empty') return;
            const ok = await syncClipboardBeforePaste(payload, { force: true });
            if (ok && activeSessionKey() === sessKey) {
              showTransferToast(t('transfer.copiedToClipboard'), { autoHideMs: 2500 });
            }
          },
          onClose: () => {
            clipboardToastActive = false;
            restoreStageFocus?.();
          },
        });
      },
      autoHideMs: 8000,
    });
  }

  /**
   * Brings the newest content of this device to the computer before the keys of a paste. False: do not send the keys.
   * The browser or the app may ask the person before it gives the content. `slow` fires when the input stops waiting
   * for the answer. `resume` says if the person still expects the paste when the content is there.
   *
   * If the browser refuses, the keys stay away, because they would paste an old text of the computer. The page offers
   * the paste instead. Only what was copied or pasted there since the person came to the page needs no reading. For
   * anything older, the person uses the menu of the program on the computer.
   */
  async function syncClipboardBeforePaste(pastedPayload, { force = false, signal, slow, resume, keepAlive } = {}) {
    const sessKey = activeSessionKey();
    if (!sessKey || signal?.aborted) return false;
    const id = ++newestPaste;
    const timesLeftBefore = timesLeft;
    const offer = () => {
      if (activeSessionKey() === sessKey && id === newestPaste) offerPaste(sessKey);
    };
    const isExpected = () => {
      const replaced = slow?.aborted && id !== newestPaste;
      if (replaced || (resume && !resume())) {
        offer();
        return false;
      }
      if (clipboardToastActive === 'paste') clearActiveClipboardToast(true);
      return true;
    };
    slow?.addEventListener('abort', offer, { once: true });
    if (typeof pastedPayload?.then === 'function') {
      pastedPayload = await pastedPayload;
      if (signal?.aborted || activeSessionKey() !== sessKey) return false;
      if (pastedPayload?.cancelled) return false;
    }
    await localSnapshot;
    if (signal?.aborted || activeSessionKey() !== sessKey) return false;
    let local;
    if (!force && copyWait && (!copyWait.owned || copyWait.left || leftSinceRemoteOwnership)) {
      // A browser may allow the reading only right after the tap, so it comes before the waiting.
      local = await localContent(pastedPayload);
      if (activeSessionKey() !== sessKey) return false;
      const isKnown = local?.kind === 'empty' || (local?.sig && local.sig === copyWait?.sig);
      if (!signal?.aborted && copyWait && !isKnown) {
        await copyWait.ended;
        if (signal?.aborted || activeSessionKey() !== sessKey) return false;
      }
    }
    if (!force && remoteOwnsClipboard && !leftSinceRemoteOwnership) {
      if (!isExpected()) return false;
      await flushPendingClipboardWrite(sessKey);
      if (signal?.aborted || activeSessionKey() !== sessKey) return false;
      return true;
    }
    cancelPendingClipboardWrite();
    if (local === undefined) local = await localContent(pastedPayload);
    if (activeSessionKey() !== sessKey) return false;
    const isRefused = local?.kind === 'refused';
    if (slow?.aborted ? isRefused || local === null : isRefused && !hasSameContent) {
      offer();
      return false;
    }
    if (!isExpected()) return false;
    if (signal?.aborted) return false;
    if (local === null) {
      if (!pasteHintShown) {
        pasteHintShown = true;
        offerPaste(sessKey);
      }
      return true;
    }
    if (isRefused || local.kind === 'empty') return true;
    if (!force && remoteOwnsClipboard && !leftSinceRemoteOwnership) return true;
    if (!force && lastLocalSig !== null && local.sig === lastLocalSig) return true;

    const runPost = async () => {
      if (signal?.aborted || activeSessionKey() !== sessKey) return false;
      await localSnapshot;
      if (clipboardWriteInFlight) {
        try { await clipboardWriteInFlight; } catch {}
      }
      if (signal?.aborted || activeSessionKey() !== sessKey) return false;
      if (!force && remoteOwnsClipboard && !leftSinceRemoteOwnership) return true;
      if (!force && lastLocalSig !== null && local.sig === lastLocalSig) return true;

      endCopyWait(true);
      const postVersion = ++remoteClipboardVersion;
      cancelPendingClipboardWrite();
      pendingRemoteAfterPost = false;
      pendingRemoteAfterPostSessionKey = null;
      abortClipboardGet();
      const postLink = linkAbort(signal);
      const postCtrl = postLink.controller;
      clipboardPostAbort = postCtrl;
      inFlightPostSig = local.sig;
      inFlightPostEchoConsumed = false;
      clipboardPostSessionKey = sessKey;
      clipboardPostInFlight++;
      try {
        if (local.kind === 'files') {
          await uploadPastedFiles(local.files, { signal: postCtrl.signal, timeoutMs: PASTE_UPLOAD_STALL_TIMEOUT_MS, keepAlive });
        } else if (local.kind === 'html') {
          await fetchClipboardJson('POST', { html: local.html, text: local.text }, { signal: postCtrl.signal, timeoutMs: CLIPBOARD_POST_TIMEOUT_MS });
        } else if (local.kind === 'text') {
          await fetchClipboardJson('POST', { text: local.text }, { signal: postCtrl.signal, timeoutMs: CLIPBOARD_POST_TIMEOUT_MS });
        }
        if (signal?.aborted || postCtrl.signal.aborted || activeSessionKey() !== sessKey) return false;
        if (postVersion === remoteClipboardVersion) {
          remoteOwnsClipboard = false;
          leftSinceRemoteOwnership = false;
          hasSameContent = isInFront() && timesLeft === timesLeftBefore;
          lastLocalSig = local.sig;
          computerSig = local.kind === 'text' ? local.sig : null;
          if (!inFlightPostEchoConsumed) expectPostEcho(local.sig);
        }
        return true;
      } catch (err) {
        const silentCancel = !err?.timedOut && (err?.aborted || err?.name === 'AbortError' || signal?.aborted || postCtrl.signal.aborted);
        if (!silentCancel && activeSessionKey() === sessKey) {
          showTransferToast(err.message, { autoHideMs: 4000 });
        }
        return false;
      } finally {
        postLink.cleanup();
        if (clipboardPostAbort === postCtrl) clipboardPostAbort = null;
        if (inFlightPostSig === local.sig) {
          inFlightPostSig = null;
          inFlightPostEchoConsumed = false;
        }
        clipboardPostInFlight--;
        if (clipboardPostInFlight === 0) {
          clipboardPostSessionKey = null;
          if (pendingRemoteAfterPost) {
            const targetSess = pendingRemoteAfterPostSessionKey;
            const targetVersion = pendingRemoteAfterPostVersion;
            pendingRemoteAfterPost = false;
            pendingRemoteAfterPostSessionKey = null;
            if (targetSess && activeSessionKey() === targetSess && targetVersion === remoteClipboardVersion) {
              void scheduleClipboardGet(targetSess);
            }
          }
        }
      }
    };

    const next = clipboardPostChain.then(runPost, runPost);
    clipboardPostChain = next.then(() => {}, () => {});
    return next;
  }

  function snapshotLocalForRemoteOwnership(version) {
    remoteOwnsClipboard = true;
    leftSinceRemoteOwnership = !isInFront();
    const id = ++localSnapshotId;
    localSnapshot = (async () => {
      const local = await readLocalClipboard();
      if (id === localSnapshotId && version === remoteClipboardVersion && local?.sig) {
        lastLocalSig = local.sig;
      }
    })();
  }

  function scheduleRemoteClipboardWrite(text, version, sessKey) {
    cancelPendingClipboardWrite();
    const cur = activeSessionKey();
    if (!cur || (sessKey && cur !== sessKey)) return;
    if (version !== remoteClipboardVersion || typeof text !== 'string') return;
    if (isPostInFlightFor(cur)) return;
    const sig = textSig(text);
    computerSig = sig;
    if (consumeExpectedEcho(sig, cur)) return;
    endCopyWait(true);
    clearPendingEchoes();
    remoteOwnsClipboard = true;
    leftSinceRemoteOwnership = !isInFront();
    pendingClipboardWrite = { text, version, sessKey: cur };
    clipboardWriteTimer = setTimeout(() => {
      clipboardWriteTimer = null;
      if (activeSessionKey() !== cur) {
        pendingClipboardWrite = null;
        return;
      }
      void drainClipboardWrites();
    }, 25);
  }

  async function applyRemoteClipboardText(text, version, sessKey, { fromUserGesture = false, again = false } = {}) {
    const cur = activeSessionKey();
    if (!cur || (sessKey && cur !== sessKey)) return;
    if (version !== remoteClipboardVersion || typeof text !== 'string') return;
    if (isPostInFlightFor(cur)) return;
    const sig = textSig(text);
    const label = t('transfer.copiedOn', { name: getHostName() });
    const markCopied = () => {
      remoteOwnsClipboard = false;
      leftSinceRemoteOwnership = false;
      hasSameContent = isInFront();
      lastLocalSig = sig;
      dropKeptText();
    };
    const openCopySurface = () => {
      if (!showClipboardSurface || !text) return;
      dropKeptText();
      clipboardToastActive = true;
      showClipboardSurface({
        mode: 'copy',
        label,
        text,
        onCopied: () => {
          if (activeSessionKey() === cur && version === remoteClipboardVersion) {
            markCopied();
          }
          clipboardToastActive = false;
          hideTransferToast();
          restoreStageFocus?.();
        },
        onClose: () => {
          clipboardToastActive = false;
          restoreStageFocus?.();
        },
      });
    };
    const showCopyToast = () => {
      if (!text) return;
      keepText(text, version, cur);
      clipboardToastActive = true;
      showTransferToast(label, {
        actionLabel: t('transfer.copy'),
        onDismiss: dropKeptText,
        onAction: () => {
          if (activeSessionKey() !== cur || version !== remoteClipboardVersion) {
            clearActiveClipboardToast();
            return;
          }
          cancelPendingClipboardWrite();
          if (!navigator.clipboard?.writeText) {
            if (copyTextViaExecCommand(text)) {
              markCopied();
              clipboardToastActive = false;
              hideTransferToast();
              restoreStageFocus?.();
            } else {
              openCopySurface();
            }
            return;
          }
          pendingClipboardWrite = { text, version, sessKey: cur, fromUserGesture: true };
          void drainClipboardWrites();
        },
        autoHideMs: COPY_OFFER_MS,
      });
    };
    if (again && lastLocalSig !== null) {
      // The person may have copied something here while the page was away. Only a tap may replace that.
      const known = lastLocalSig;
      const local = await readLocalClipboard();
      if (activeSessionKey() !== cur || version !== remoteClipboardVersion) return;
      if (local?.sig && local.sig !== known && local.sig !== sig) {
        showCopyToast();
        return;
      }
    }
    if (
      !navigator.clipboard?.writeText ||
      (!fromUserGesture && !isInFront())
    ) {
      // What the person copied here while the page was away must still count as new.
      if (!again) snapshotLocalForRemoteOwnership(version);
      showCopyToast();
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      if (activeSessionKey() === cur && version === remoteClipboardVersion) {
        markCopied();
        if (fromUserGesture) {
          clipboardToastActive = false;
          hideTransferToast();
          restoreStageFocus?.();
        } else if (again) {
          clearActiveClipboardToast(true);
        }
      }
    } catch (err) {
      if (activeSessionKey() !== cur || version !== remoteClipboardVersion) return;
      if (!again) snapshotLocalForRemoteOwnership(version);
      if (err?.textIsOffered === true) {
        // An app that shows this page keeps the text and offers it with a button of its own. No browser says this.
        dropKeptText();
        if (clipboardToastActive !== 'paste') clearActiveClipboardToast(true);
      } else if (fromUserGesture) {
        openCopySurface();
      } else {
        showCopyToast();
      }
    }
  }

  function scheduleClipboardGet(sessKey) {
    const cur = sessKey || activeSessionKey();
    if (!cur) return Promise.resolve();
    if (clipboardGetInFlight) {
      clipboardGetDirty = true;
      return clipboardGetInFlight;
    }
    const run = (async () => {
      while (true) {
        if (activeSessionKey() !== cur) break;
        clipboardGetDirty = false;
        const version = remoteClipboardVersion;
        const controller = new AbortController();
        clipboardGetAbort = controller;
        let data;
        try {
          data = await fetchClipboardJson('GET', undefined, { signal: controller.signal, timeoutMs: CLIPBOARD_GET_TIMEOUT_MS });
        } catch (err) {
          if (err?.name !== 'AbortError' && activeSessionKey() === cur && version === remoteClipboardVersion) {
            showTransferToast(err.message, { autoHideMs: 4000 });
          }
          if (!clipboardGetDirty || activeSessionKey() !== cur) break;
          continue;
        } finally {
          if (clipboardGetAbort === controller) clipboardGetAbort = null;
        }
        if (activeSessionKey() !== cur) break;
        if (clipboardGetDirty) continue;
        if (version === remoteClipboardVersion && typeof data?.text === 'string') {
          // Without a text, the computer has something else by now, or a secret. The clipboard of this device stays.
          if (data.text) scheduleRemoteClipboardWrite(data.text, version, cur);
          else claimRemoteOwnership();
        }
        if (!clipboardGetDirty) break;
      }
    })();
    clipboardGetInFlight = run;
    run.finally(() => {
      if (clipboardGetInFlight === run) {
        clipboardGetInFlight = null;
        if (clipboardGetDirty && activeSessionKey()) {
          void scheduleClipboardGet();
        }
      }
    });
    return run;
  }

  async function handleRemoteMessage(msg) {
    const sessKey = activeSessionKey();
    if (!sessKey) return;
    if (msg.type === 'clipboard-rich') {
      endCopyWait(true);
      claimRemoteOwnership({ clearEchoes: true });
      return;
    }
    if (msg.type === 'clipboard-text') {
      if (msg.text === '') return;
      if (isPostInFlightFor(sessKey)) {
        if (typeof msg.text !== 'string' || !consumeExpectedEcho(textSig(msg.text), sessKey)) {
          pendingRemoteAfterPost = true;
          pendingRemoteAfterPostSessionKey = sessKey;
          pendingRemoteAfterPostVersion = remoteClipboardVersion;
        }
        return;
      }
      cancelPendingClipboardWrite();
      clearActiveClipboardToast(true);
      const version = ++remoteClipboardVersion;
      if (msg.fetch === true && typeof msg.text !== 'string') {
        endCopyWait(true);
        // The message alone says that the computer has the newest, also while the text is on its way or if it never comes.
        remoteOwnsClipboard = true;
        leftSinceRemoteOwnership = !isInFront();
        await scheduleClipboardGet(sessKey);
        return;
      }
      abortClipboardGet();
      scheduleRemoteClipboardWrite(msg.text, version, sessKey);
      return;
    }
    if (msg.type === 'clipboard-file') {
      endCopyWait(true);
      claimRemoteOwnership({ clearEchoes: true });
      const rawFiles = Array.isArray(msg.files) && msg.files.length > 0 ? msg.files : [msg];
      const files = rawFiles
        .filter((f) => f && typeof f.token === 'string' && f.token && typeof f.name === 'string' && f.name)
        .slice(0, 32);
      if (!files.length) return;
      const totalSize = files.reduce((sum, f) => sum + (Number(f.size) || 0), 0);
      const label = files.length === 1
        ? t('transfer.downloadLabel', { name: files[0].name, size: formatBytes(files[0].size) })
        : `${t('transfer.download')} · ${t('transfer.fileCount', { count: files.length })} (${formatBytes(totalSize)})`;
      clipboardToastActive = true;
      showTransferToast(label, {
        actionLabel: t('transfer.download'),
        onAction: () => {
          clipboardToastActive = false;
          hideTransferToast();
          if (activeSessionKey() !== sessKey) return;
          for (const file of files) {
            const link = document.createElement('a');
            link.href = '/api/files/download?token=' + encodeURIComponent(file.token);
            link.download = file.name;
            document.body.append(link);
            link.click();
            link.remove();
          }
        },
        autoHideMs: 12000,
      });
    }
  }

  function noteRemoteClipboardAction() {
    const sessKey = activeSessionKey();
    if (sessKey) startCopyWait(sessKey);
  }

  return { activeSessionKey, sessionOpened, resetSession, commitDroppedFiles, syncClipboardBeforePaste, noteRemoteClipboardAction, handleRemoteMessage };
}
