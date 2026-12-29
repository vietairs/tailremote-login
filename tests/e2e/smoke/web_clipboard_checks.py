"""Checks that the clipboard messages stay visible on a phone, in Chrome with a made-up on-screen keyboard."""

from __future__ import annotations

import struct
from typing import Any

from .web_checks import _desktop_status
from .web_desktop_checks import DIRECT_TOUCH_INIT_SCRIPT
from .web_harness import close_cdp_target, open_cdp_target

# The keyboard covers the lower part of the page without changing its size, as on an iPhone.
# The clipboard refuses, so a paste asks the person.
PHONE_INIT_SCRIPT = """(() => {
  const view = new EventTarget();
  let keyboard = 0;
  Object.defineProperties(view, {
    height: { get: () => window.innerHeight - keyboard }, width: { get: () => window.innerWidth },
    offsetTop: { value: 0 }, offsetLeft: { value: 0 }, scale: { value: 1 },
  });
  Object.defineProperty(window, 'visualViewport', { configurable: true, value: view });
  window.__keyboard = (height) => { keyboard = height; view.dispatchEvent(new Event('resize')); };
  const refuse = async () => { throw new DOMException('refused', 'NotAllowedError'); };
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true, value: { read: refuse, readText: refuse, writeText: refuse },
  });
})()"""


# Keeps what a tap on a button of a message starts, and if the browser counts it as an act of the person.
RECORD_ACTIONS = """(() => {
  window.__actions = [];
  const note = (what) => window.__actions.push(`${what} ${navigator.userActivation.isActive}`);
  // From now on the clipboard takes a text. Before, it refused, so that the page had to ask.
  window.__allowWrite = () => { navigator.clipboard.writeText = async (text) => { note('write ' + text); }; };
  document.addEventListener('click', (event) => {
    if (!event.target.download) return;
    event.preventDefault();
    note('download ' + event.target.download);
  }, true);
})()"""


def run_message_tap_check(cdp: Any, base_url: str, status_state: dict[str, Any], wait_until: Any) -> None:
    """One touch on the button of a message does its work while the on-screen keyboard is open."""
    previous = dict(status_state)
    status_state.clear()
    status_state.update(_desktop_status('message-tap'))
    try:
        # The page uses another way to open and close the keyboard on Android.
        for user_agent, platform in [
            ('Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148', 'iPhone'),
            ('Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 Chrome/140 Mobile', 'Linux armv8l'),
        ]:
            target, sid = open_cdp_target(cdp)
            try:
                _check_message_taps(cdp, sid, base_url, wait_until, user_agent, platform)
            finally:
                close_cdp_target(cdp, target, sid, clear_touch=True)
    finally:
        status_state.clear()
        status_state.update(previous)


def _check_message_taps(cdp: Any, sid: str, base_url: str, wait_until: Any, user_agent: str, platform: str) -> None:
    cdp.call('Emulation.setUserAgentOverride', {'userAgent': user_agent, 'platform': platform}, session_id=sid)
    cdp.call('Emulation.setTouchEmulationEnabled', {'enabled': True, 'maxTouchPoints': 5}, session_id=sid)
    cdp.call('Emulation.setEmulatedMedia', {'features': [{'name': 'prefers-reduced-motion', 'value': 'reduce'}]}, session_id=sid)
    cdp.call('Emulation.setDeviceMetricsOverride', {'width': 390, 'height': 844, 'deviceScaleFactor': 2, 'mobile': True}, session_id=sid)
    for source in (DIRECT_TOUCH_INIT_SCRIPT, PHONE_INIT_SCRIPT):
        cdp.call('Page.addScriptToEvaluateOnNewDocument', {'source': source}, session_id=sid)
    cdp.call('Page.addScriptToEvaluateOnNewDocument', {'source': RECORD_ACTIONS}, session_id=sid)
    cdp.call('Page.navigate', {'url': f'{base_url}/display/message-tap'}, session_id=sid)
    wait_until(lambda: cdp.evaluate('window.__directInputOpen === true', sid), 'Phone input did not open')

    def tap(selector: str) -> None:
        # A finger that moves nothing: the message has to stay where it is until the finger is up.
        wait_until(lambda: cdp.evaluate(f"""(() => {{
          const box = document.querySelector('{selector}').getBoundingClientRect();
          const at = [box.left + box.width / 2, box.top + box.height / 2];
          const still = JSON.stringify(at) === window.__at;
          window.__at = JSON.stringify(at);
          return still && document.elementFromPoint(...at) === document.querySelector('{selector}');
        }})()""", sid), f'{platform}: {selector} cannot be touched')
        x, y = cdp.evaluate('JSON.parse(window.__at)', sid)
        cdp.call('Input.dispatchTouchEvent', {'type': 'touchStart', 'touchPoints': [{'x': x, 'y': y, 'id': 1}]}, session_id=sid)
        cdp.call('Input.dispatchTouchEvent', {'type': 'touchEnd', 'touchPoints': []}, session_id=sid)

    def message(content: bytes) -> None:
        cdp.evaluate(f'void window.__directInputCh.onmessage({{ data: new Uint8Array({list(content)}).buffer }})', sid)

    def keyboard_open() -> bool:
        return cdp.evaluate("document.activeElement.id === 'softKeyboard' && !document.getElementById('keyBar').hidden", sid)

    cdp.evaluate("document.getElementById('dockKeyboard').click()", sid)
    cdp.evaluate('window.__keyboard(336)', sid)
    text = b'from the computer'
    for name, start, done in [
        ('Paste', lambda: cdp.evaluate('document.querySelector(\'#keyBar [data-key="paste"]\').click()', sid), None),
        ('Copy', lambda: message(b'\x12\0' + struct.pack('<I', len(text)) + text), 'write from the computer true'),
        ('Download', lambda: message(b'\x13' + struct.pack('<HQH1sH5s', 1, 3, 1, b'a', 5, b'a.txt')), 'download a.txt true'),
    ]:
        wait_until(keyboard_open, f'{platform}: the keyboard is not open before {name}')
        start()
        wait_until(lambda: cdp.evaluate(f"""document.getElementById('transferToast').classList.contains('visible') &&
          document.getElementById('transferToastAction').textContent === '{name}'""", sid), f'{platform}: no message {name}')
        if name == 'Copy':
            cdp.evaluate('window.__allowWrite()', sid)
        cdp.evaluate('window.__actions.length = 0', sid)
        tap('#transferToastAction')
        if done is None:
            wait_until(lambda: cdp.evaluate("document.activeElement.classList.contains('toastPasteField')", sid),
                       f'{platform}: one tap on {name} did not open the field to paste into')
            tap('#transferToastDismiss')
            wait_until(lambda: cdp.evaluate("document.getElementById('transferToast').hidden", sid), f'{platform}: the field did not close')
            cdp.evaluate("document.getElementById('dockKeyboard').click()", sid)
        else:
            wait_until(lambda: cdp.evaluate('window.__actions', sid) == [done],
                       lambda: f"{platform}: one tap on {name} did nothing: {cdp.evaluate('window.__actions', sid)!r}")
            if not keyboard_open():
                raise RuntimeError(f'{platform}: the tap on {name} closed the keyboard')

    # A quick second tap on a message that fades out does nothing: not again on the button, and not on the computer below.
    message(b'\x13' + struct.pack('<HQH1sH5s', 1, 3, 1, b'a', 5, b'a.txt'))
    wait_until(lambda: cdp.evaluate("document.getElementById('transferToast').classList.contains('visible')", sid), f'{platform}: no message')
    second = cdp.evaluate("""(() => {
      window.__actions.length = 0;
      const button = document.getElementById('transferToastAction');
      const box = button.getBoundingClientRect();
      button.click();
      const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
      hit.click();
      return { onMessage: document.getElementById('transferToast').contains(hit), actions: window.__actions.length };
    })()""", sid)
    if second != {'onMessage': True, 'actions': 1}:
        raise RuntimeError(f'{platform}: a second tap on a message that fades out: {second!r}')


def run_clipboard_message_check(cdp: Any, base_url: str, status_state: dict[str, Any], wait_until: Any) -> None:
    previous = dict(status_state)
    status_state.clear()
    status_state.update(_desktop_status('clipboard-message'))
    target, sid = open_cdp_target(cdp)
    try:
        cdp.call('Emulation.setTouchEmulationEnabled', {'enabled': True, 'maxTouchPoints': 5}, session_id=sid)
        cdp.call('Emulation.setEmulatedMedia', {'features': [{'name': 'prefers-reduced-motion', 'value': 'reduce'}]}, session_id=sid)
        for source in (DIRECT_TOUCH_INIT_SCRIPT, PHONE_INIT_SCRIPT):
            cdp.call('Page.addScriptToEvaluateOnNewDocument', {'source': source}, session_id=sid)

        def check(what: str, limit: str) -> None:
            """The message is visible, and its lower edge is not below `limit`. On a busy computer it takes some frames to get there."""
            state: dict[str, Any] = {}

            def in_place() -> bool:
                state.update(cdp.evaluate(f"""(() => {{
                  const toast = document.getElementById('transferToast');
                  const box = toast.getBoundingClientRect();
                  const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
                  return {{ shown: toast.classList.contains('visible'), hit: toast.contains(hit),
                    moving: document.getElementById('viewer').getAnimations({{ subtree: true }}).some((a) => a instanceof CSSTransition),
                    top: box.top, bottom: box.bottom, limit: {limit} }};
                }})()""", sid))
                return (state['shown'] and state['hit'] and not state['moving']
                        and state['top'] >= 0 and state['bottom'] <= state['limit'])

            wait_until(in_place, lambda: f'Clipboard message is covered ({width}x{height}, {what}): {state!r}')

        for width, height, keyboard in [(390, 844, 336), (844, 390, 200)]:
            cdp.call('Emulation.setDeviceMetricsOverride', {
                'width': width, 'height': height, 'deviceScaleFactor': 2, 'mobile': True,
            }, session_id=sid)
            cdp.call('Page.navigate', {'url': f'{base_url}/display/clipboard-message'}, session_id=sid)
            wait_until(lambda: cdp.evaluate('window.__directInputOpen === true', sid), 'Phone input did not open')
            cdp.evaluate("document.getElementById('dockKeyboard').click()", sid)
            wait_until(lambda: cdp.evaluate("!document.getElementById('keyBar').hidden", sid), 'The row of keys did not open')
            cdp.evaluate(f"""(() => {{
              window.__keyboard({keyboard});
              document.querySelector('#keyBar [data-key="paste"]').click();
            }})()""", sid)
            wait_until(lambda: cdp.evaluate("document.getElementById('transferToast').classList.contains('visible')", sid),
                       'The page did not ask to paste')
            check('row of keys', "document.getElementById('keyBar').getBoundingClientRect().top")

            # The field to paste into takes the focus: the row of keys closes, the keyboard stays.
            cdp.evaluate("document.getElementById('transferToastAction').click()", sid)
            wait_until(lambda: cdp.evaluate("document.getElementById('keyBar').hidden", sid), 'The row of keys did not close')
            check('keyboard', f'innerHeight - {keyboard}')

            cdp.evaluate('window.__keyboard(0)', sid)
            check('no keyboard', 'innerHeight')
            covered = cdp.evaluate("getComputedStyle(document.getElementById('transferStack')).getPropertyValue('--covered')", sid)
            if covered.strip() != '0px':
                raise RuntimeError(f'The message did not go back down after the keyboard closed: {covered!r}')
    finally:
        close_cdp_target(cdp, target, sid, clear_touch=True)
        status_state.clear()
        status_state.update(previous)


def run_refused_paste_check(cdp: Any, port: int, status_state: dict[str, Any], wait_until: Any) -> None:
    """The browser itself says No, or has no clipboard at all: only in the second case the computer gets the keys."""
    previous = dict(status_state)
    status_state.clear()
    status_state.update(_desktop_status('refused-paste'))
    origin = f'http://127.0.0.1:{port}'

    def permit(setting: str) -> None:
        cdp.call('Browser.setPermission', {'origin': origin, 'permission': {'name': 'clipboard-read'}, 'setting': setting})

    permit('denied')
    try:
        for base_url, wanted, keys in [
            (origin, 'denied', 0),
            # Plain HTTP from another computer.
            (f'http://tailremote.test:{port}', 'missing', 2),
        ]:
            target, sid = open_cdp_target(cdp)
            try:
                cdp.call('Emulation.setTouchEmulationEnabled', {'enabled': True, 'maxTouchPoints': 5}, session_id=sid)
                cdp.call('Page.addScriptToEvaluateOnNewDocument', {'source': DIRECT_TOUCH_INIT_SCRIPT}, session_id=sid)
                cdp.call('Page.navigate', {'url': f'{base_url}/display/refused-paste'}, session_id=sid)
                wait_until(lambda: cdp.evaluate('window.__directInputOpen === true', sid), f'{wanted}: the page did not open')
                # Without this, the page would read the real clipboard of the person who runs the test.
                clipboard = cdp.evaluate("""(async () => navigator.clipboard
                  ? (await navigator.permissions.query({ name: 'clipboard-read' })).state : 'missing')()""", sid)
                if clipboard != wanted:
                    raise RuntimeError(f'The clipboard of {base_url} is {clipboard!r} and not {wanted!r}')
                cdp.evaluate("document.getElementById('dockKeyboard').click()", sid)
                wait_until(lambda: cdp.evaluate("!document.getElementById('keyBar').hidden", sid), f'{wanted}: no row of keys')
                cdp.evaluate("document.querySelector('#keyBar [data-key=\"paste\"]').click()", sid)
                wait_until(lambda: cdp.evaluate("""document.getElementById('transferToast').classList.contains('visible') &&
                  document.getElementById('transferToastAction').textContent === 'Paste'""", sid), f'{wanted}: no offer to paste')
                pressed = cdp.evaluate('window.__directInputEvents.filter((event) => event.op === 5).length', sid)
                if pressed != keys:
                    raise RuntimeError(f'The clipboard is {wanted}, and the computer got {pressed} keys and not {keys}')
            finally:
                close_cdp_target(cdp, target, sid, clear_touch=True)
    finally:
        permit('prompt')
        status_state.clear()
        status_state.update(previous)
