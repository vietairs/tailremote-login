import { installKeyBar } from './key-bar.js';

const $ = (id) => document.getElementById(id);

export function installMobileUI({
  touchViewer,
  zoom,
  input,
  getHost,
  getPrefs,
  save,
  closePanel,
  restoreStageFocus,
}) {
  const mouseDock = $('mouseDock');
  const dockKeyboard = $('dockKeyboard');
  const mouseButton = $('mouseButton');
  const keyBar = $('keyBar');
  const softKeyboard = $('softKeyboard');

  function setClass(node, name, on) {
    if (!node?.classList) return;
    if (on) node.classList.add(name);
    else node.classList.remove(name);
  }

  function setDockHidden(node, hidden) {
    if (!node) return;
    setClass(node, 'dock-hidden', hidden);
    node.setAttribute?.('aria-hidden', String(hidden));
    if ('inert' in node) node.inert = hidden;
  }

  let draggingCount = 0;

  function refreshTouchMode() {
    if (!touchViewer) {
      mouseDock.hidden = true;
      if (dockKeyboard) dockKeyboard.hidden = true;
      return;
    }
    const prefs = getPrefs();
    if (!prefs) return;
    const mouseOn = prefs.touch !== 'direct';
    const kbOpen = !keyBar.hidden;
    if (draggingCount === 0) {
      mouseDock.style.transition = '';
      mouseDock.style.transform = '';
    }
    setDockHidden(mouseDock, !mouseOn || kbOpen);
    mouseDock.hidden = false;
    if (dockKeyboard) {
      setClass(dockKeyboard, 'dock-solo', !mouseOn);
      setDockHidden(dockKeyboard, kbOpen);
      dockKeyboard.setAttribute('aria-pressed', String(kbOpen));
      dockKeyboard.hidden = false;
    }
    mouseButton.setAttribute('aria-pressed', String(mouseOn));
    if (mouseOn) input.showCursor();
    else input.syncCursor();
  }

  mouseButton.addEventListener('pointerdown', () => {
    input.flushPendingTap?.();
  });

  mouseButton.onclick = () => {
    input.flushPendingTap?.();
    const prefs = getPrefs();
    if (!prefs) return;
    prefs.touch = prefs.touch === 'direct' ? 'mouse' : 'direct';
    save();
    refreshTouchMode();
    restoreStageFocus?.(mouseButton);
  };

  for (const btn of mouseDock.querySelectorAll('[data-mouse-btn]')) {
    const code = Number(btn.dataset.mouseBtn);
    let activeDrag = null;
    const release = (e) => {
      if (activeDrag && e?.pointerId != null && e.pointerId !== activeDrag.id) return;
      const wasMoved = Boolean(activeDrag?.moved);
      activeDrag = null;
      if (wasMoved) {
        draggingCount = Math.max(0, draggingCount - 1);
        if (draggingCount === 0) {
          mouseDock.classList.remove('dragging');
          mouseDock.style.transition = 'transform 0.28s cubic-bezier(0.22, 1, 0.36, 1)';
          mouseDock.style.transform = '';
        }
      }
      if (!btn.classList.contains('held')) return;
      btn.classList.remove('held');
      if (e?.pointerId != null && btn.hasPointerCapture?.(e.pointerId)) {
        btn.releasePointerCapture(e.pointerId);
      }
      input.mouseButtonUp(code);
    };
    btn.addEventListener('pointerdown', (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (activeDrag) return;
      btn.classList.add('held');
      try { btn.setPointerCapture?.(e.pointerId); } catch {}
      activeDrag = {
        id: e.pointerId,
        startX: e.clientX,
        startY: e.clientY,
        lastX: e.clientX,
        lastY: e.clientY,
        moved: false,
      };
      input.mouseButtonDown(code);
    });
    btn.addEventListener('pointermove', (e) => {
      if (!activeDrag || e.pointerId !== activeDrag.id) return;
      e.preventDefault();
      e.stopPropagation();
      const ox = e.clientX - activeDrag.startX;
      const oy = e.clientY - activeDrag.startY;
      if (!activeDrag.moved) {
        if (Math.hypot(ox, oy) < 8) return;
        activeDrag.moved = true;
        activeDrag.lastX = e.clientX;
        activeDrag.lastY = e.clientY;
        draggingCount += 1;
        mouseDock.classList.add('dragging');
      }
      const tx = (14 * Math.tanh(ox / 60)).toFixed(2);
      const ty = ((oy < 0 ? 6 : 2) * Math.tanh(oy / 50)).toFixed(2);
      mouseDock.style.transition = 'none';
      mouseDock.style.transform = `translate3d(calc(-50% + ${tx}px), ${ty}px, 0) scale(var(--dock-scale, 1))`;
      const dx = e.clientX - activeDrag.lastX;
      const dy = e.clientY - activeDrag.lastY;
      activeDrag.lastX = e.clientX;
      activeDrag.lastY = e.clientY;
      if (dx || dy) input.dragMouse(dx, dy);
    });
    btn.addEventListener('pointerup', release);
    btn.addEventListener('pointercancel', release);
    btn.addEventListener('lostpointercapture', release);
  }

  const mouseWheel = $('mouseWheel');
  if (mouseWheel) {
    let wheelDrag = null;
    let wheelOffset = 0;
    const wheelAccel = (speedPxPerMs) => {
      const t = Math.max(0, Math.min(1, (speedPxPerMs - 0.18) / 1.32));
      return 1 + 1.4 * t * t * (3 - 2 * t);
    };
    const tickWheelHold = (now) => {
      if (!wheelDrag) return;
      const dt = Math.min(0.05, Math.max(0, (now - wheelDrag.lastTickAt) / 1000));
      wheelDrag.lastTickAt = now;
      const offset = wheelDrag.currentY - wheelDrag.startY;
      const absOffset = Math.abs(offset) * (offset > 0 ? 1.35 : 1);
      if (absOffset >= 20 && now - wheelDrag.lastMoveAt >= 280 && dt > 0) {
        const excess = Math.min(48, absOffset - 20);
        const speed = 110 + excess * 9;
        const step = Math.sign(offset) * speed * dt;
        wheelOffset = (wheelOffset + step * 0.45) % 600;
        mouseWheel.style.setProperty('--wheel-offset', wheelOffset.toFixed(1) + 'px');
        input.scroll(0, step);
      }
      wheelDrag.autoRaf = requestAnimationFrame(tickWheelHold);
    };
    const endWheel = (e, triggerTap) => {
      if (!wheelDrag || (e && wheelDrag.id !== e.pointerId)) return;
      const wasScrolled = wheelDrag.scrolled;
      if (wheelDrag.autoRaf) cancelAnimationFrame(wheelDrag.autoRaf);
      if (e?.pointerId != null && mouseWheel.hasPointerCapture?.(e.pointerId)) {
        mouseWheel.releasePointerCapture(e.pointerId);
      }
      mouseWheel.classList.remove('held', 'scrolling');
      wheelDrag = null;
      if (triggerTap && !wasScrolled) {
        input.mouseButtonDown(1);
        input.mouseButtonUp(1);
      }
    };
    mouseWheel.addEventListener('pointerdown', (e) => {
      e.preventDefault();
      e.stopPropagation();
      try { mouseWheel.setPointerCapture?.(e.pointerId); } catch {}
      mouseWheel.classList.add('held');
      const now = performance.now();
      wheelDrag = {
        id: e.pointerId,
        startY: e.clientY,
        lastY: e.clientY,
        currentY: e.clientY,
        scrolled: false,
        lastMoveAt: now,
        lastEventAt: now,
        lastTickAt: now,
        velEma: 0,
        autoRaf: 0,
      };
    });
    mouseWheel.addEventListener('pointermove', (e) => {
      if (!wheelDrag || wheelDrag.id !== e.pointerId) return;
      e.preventDefault();
      e.stopPropagation();
      const now = performance.now();
      const dy = e.clientY - wheelDrag.lastY;
      wheelDrag.currentY = e.clientY;
      if (!wheelDrag.scrolled) {
        if (Math.abs(e.clientY - wheelDrag.startY) < 4) return;
        wheelDrag.scrolled = true;
        mouseWheel.classList.remove('held');
        mouseWheel.classList.add('scrolling');
        wheelDrag.lastTickAt = now;
        wheelDrag.autoRaf = requestAnimationFrame(tickWheelHold);
      }
      const gapMs = now - wheelDrag.lastEventAt;
      wheelDrag.lastEventAt = now;
      if (gapMs > 90) {
        wheelDrag.velEma = 0;
      }
      if (Math.abs(dy) >= 0.5) {
        wheelDrag.lastMoveAt = now;
        const dtMs = Math.max(4, Math.min(80, gapMs));
        const instSpeed = Math.abs(dy) / dtMs;
        wheelDrag.velEma = wheelDrag.velEma > 0 ? wheelDrag.velEma * 0.6 + instSpeed * 0.4 : instSpeed;
      }
      wheelDrag.lastY = e.clientY;
      wheelOffset = (wheelOffset + dy) % 600;
      mouseWheel.style.setProperty('--wheel-offset', wheelOffset.toFixed(1) + 'px');
      const dirGain = dy > 0 ? 1.45 : 1;
      const accel = wheelAccel(wheelDrag.velEma);
      input.scroll(0, dy * 2.2 * dirGain * accel);
    });
    mouseWheel.addEventListener('pointerup', (e) => endWheel(e, true));
    mouseWheel.addEventListener('pointercancel', (e) => endWheel(e, false));
    mouseWheel.addEventListener('lostpointercapture', (e) => endWheel(e, false));
  }

  const keys = installKeyBar({
    bar: keyBar,
    input,
    getPlatform: () => getHost()?.platform,
    onHide(button) {
      resetKeyboardUi({ closeInput: true });
      if (input.isAndroidProxy?.()) button.blur?.();
      else restoreStageFocus?.(button);
    },
  });

  const KB_DISMISS_DEBOUNCE_MS = 300;
  const unobstructedHeightByWidth = new Map();
  let hadVisibleKeyboard = false;
  let fullViewportHeight = window.visualViewport?.height || window.innerHeight || 0;
  if (window.innerWidth > 0 && fullViewportHeight > 0) {
    unobstructedHeightByWidth.set(window.innerWidth, fullViewportHeight);
  }
  let kbOpenWidth = 0;
  let kbBaselineHeight = 0;
  let kbMinHeight = 0;
  let kbDismissTimer = 0;
  let kbClosedAt = -Infinity;

  function cancelKbDismissTimer() {
    if (kbDismissTimer) {
      clearTimeout(kbDismissTimer);
      kbDismissTimer = 0;
    }
  }

  function currentKeyboardMetrics() {
    const vv = window.visualViewport;
    const currentWidth = window.innerWidth || 0;
    const currentHeight = vv ? vv.height : (window.innerHeight || 0);
    const kbOffset = vv ? Math.max(0, window.innerHeight - vv.height - vv.offsetTop) : 0;
    return { currentWidth, currentHeight, kbOffset };
  }

  /** Lifts the messages at the bottom above everything that covers the lower part of the page. */
  function liftMessages(coveredHeight) {
    $('transferStack')?.style?.setProperty?.('--covered', coveredHeight + 'px');
  }

  function resetKeyboardUi({ closeInput = false, force = true } = {}) {
    cancelKbDismissTimer();
    hadVisibleKeyboard = false;
    kbClosedAt = performance.now();
    if (closeInput) input.closeSoftKeyboard();
    // Without the bar nobody sees or can let go of a held key.
    keys.stopPresses();
    input.releaseModifiers();
    if (force || !keyBar.hidden) {
      keyBar.hidden = true;
      zoom?.setKeyboardInset?.(0);
      liftMessages(currentKeyboardMetrics().kbOffset);
      refreshTouchMode();
    }
  }

  function dismissStaleSoftKeyboard() {
    resetKeyboardUi({ closeInput: true, force: false });
  }

  function syncKeyBarPosition() {
    if (window.scrollY !== 0 || window.scrollX !== 0) window.scrollTo(0, 0);
    const { currentWidth, currentHeight, kbOffset } = currentKeyboardMetrics();
    keyBar.style.setProperty('--kb-offset', kbOffset + 'px');
    if (keyBar.hidden) {
      cancelKbDismissTimer();
      fullViewportHeight = currentHeight;
      if (currentWidth > 0 && currentHeight > 0) {
        const prev = unobstructedHeightByWidth.get(currentWidth) || 0;
        const closing = performance.now() - kbClosedAt < 700;
        if (!closing || currentHeight >= prev) {
          unobstructedHeightByWidth.set(currentWidth, currentHeight);
        }
      }
    } else {
      if (currentWidth !== kbOpenWidth) {
        const prevWidth = kbOpenWidth;
        const prevBaseline = kbBaselineHeight;
        kbOpenWidth = currentWidth;
        kbMinHeight = currentHeight;
        const known = unobstructedHeightByWidth.get(currentWidth);
        if (known != null) {
          kbBaselineHeight = known;
        } else {
          const sw = window.screen?.width || 0;
          const sh = window.screen?.height || 0;
          const prevScreenH = prevWidth > 0 && sw > 0 && sh > 0
            ? (Math.abs(prevWidth - sw) <= Math.abs(prevWidth - sh) ? sh : sw)
            : 0;
          const chromeInset = prevScreenH > prevBaseline && prevBaseline > 0
            ? Math.min(120, prevScreenH - prevBaseline)
            : 0;
          kbBaselineHeight = Math.max(currentHeight, prevWidth - chromeInset);
        }
      } else if (currentHeight > 0) {
        if (kbMinHeight === 0 || currentHeight < kbMinHeight) {
          kbMinHeight = currentHeight;
        }
        if (currentHeight > kbBaselineHeight) {
          kbBaselineHeight = currentHeight;
          if (currentWidth > 0) unobstructedHeightByWidth.set(currentWidth, currentHeight);
        }
        if (kbMinHeight > 0 && currentHeight - kbMinHeight >= 80) {
          hadVisibleKeyboard = true;
        }
      }
      const layoutShrink = Math.max(0, kbBaselineHeight - currentHeight);
      const effectiveKbHeight = Math.max(kbOffset, layoutShrink);
      if (effectiveKbHeight >= 80) {
        hadVisibleKeyboard = true;
        cancelKbDismissTimer();
      } else if (hadVisibleKeyboard && effectiveKbHeight < 75 && !kbDismissTimer) {
        kbDismissTimer = setTimeout(() => {
          kbDismissTimer = 0;
          if (keyBar.hidden) return;
          const m = currentKeyboardMetrics();
          const shrink = Math.max(0, kbBaselineHeight - m.currentHeight);
          if (Math.max(m.kbOffset, shrink) < 75) {
            dismissStaleSoftKeyboard();
          }
        }, KB_DISMISS_DEBOUNCE_MS);
      }
    }
    keys.updateEdges();
    const barHeight = keyBar.offsetHeight || 57;
    const rowHeight = keyBar.firstElementChild?.offsetHeight || 46;
    const rowMargin = rowHeight + 4;
    const inset = keyBar.hidden ? 0 : kbOffset + barHeight;
    liftMessages(inset || kbOffset);
    zoom?.setKeyboardInset?.(inset, input.getAnchorClientY?.(), rowMargin);
  }
  if (touchViewer) {
    window.addEventListener('resize', syncKeyBarPosition);
    window.visualViewport?.addEventListener('resize', syncKeyBarPosition);
    window.visualViewport?.addEventListener('scroll', syncKeyBarPosition);
    $('stage')?.addEventListener?.('touchstart', () => {
      if (kbDismissTimer) dismissStaleSoftKeyboard();
    }, { capture: true, passive: true });
  }

  function onSoftKeyboardOpened() {
    if (!touchViewer) return;
    cancelKbDismissTimer();
    hadVisibleKeyboard = false;
    const currentWidth = window.innerWidth || 0;
    const currentHeight = window.visualViewport?.height || window.innerHeight || 0;
    kbOpenWidth = currentWidth;
    kbMinHeight = currentHeight;
    kbBaselineHeight = unobstructedHeightByWidth.get(currentWidth) ?? (fullViewportHeight || currentHeight);
    keys.open();
    keyBar.hidden = false;
    refreshTouchMode();
    syncKeyBarPosition();
    setTimeout(syncKeyBarPosition, 120);
  }
  // An attached keyboard can move the focus from the field into the bar and back.
  const staysInKeyboard = (target) => Boolean(target) && (target === softKeyboard || keyBar.contains(target));
  keyBar.addEventListener('focusout', (event) => {
    if (!keyBar.hidden && !staysInKeyboard(event.relatedTarget)) resetKeyboardUi({ closeInput: true });
  });
  if (input.isAndroidProxy?.()) {
    input.setOnSoftKeyboardStateChange?.((open) => {
      if (open) onSoftKeyboardOpened();
      else resetKeyboardUi();
    });
  } else {
    softKeyboard.addEventListener('focus', onSoftKeyboardOpened);
    softKeyboard.addEventListener('blur', (event) => {
      if (!staysInKeyboard(event.relatedTarget)) resetKeyboardUi();
    });
  }

  const toggleSoftKeyboard = () => {
    input.flushPendingTap?.();
    closePanel();
    if (input.isSoftKeyboardOpen()) {
      input.closeSoftKeyboard();
    } else {
      input.openSoftKeyboard();
    }
  };
  if (dockKeyboard) {
    dockKeyboard.onclick = (e) => {
      e.stopPropagation();
      toggleSoftKeyboard();
    };
  }

  return { refreshTouchMode };
}
