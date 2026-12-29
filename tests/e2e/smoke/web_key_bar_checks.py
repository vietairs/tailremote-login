"""Checks the row of keys above the on-screen keyboard with real touches, in Chrome with a made-up on-screen keyboard."""

from __future__ import annotations

import time
from typing import Any

from .web_checks import _desktop_status
from .web_clipboard_checks import PHONE_INIT_SCRIPT
from .web_desktop_checks import DIRECT_TOUCH_INIT_SCRIPT
from .web_harness import close_cdp_target, open_cdp_target

# Keeps the keys that the computer gets, for example "+Tab" and "-Tab".
RECORD_KEYS = """(() => {
  window.__keys = [];
  const channel = window.__directInputCh;
  const send = channel.send;
  channel.send = (data) => {
    const bytes = new Uint8Array(data.buffer || data, data.byteOffset || 0, data.byteLength);
    if (bytes[0] === 5 || bytes[0] === 6) {
      window.__keys.push((bytes[0] === 5 ? '+' : '-') + new TextDecoder().decode(bytes.subarray(4)));
    }
    return send(data);
  };
})()"""


def open_key_bar(cdp: Any, sid: str, base_url: str, size: tuple[int, int, int], wait_until: Any, *, query: str = '') -> None:
    """Opens the viewer of a phone of this width and height, with a keyboard of the third size."""
    width, height, keyboard = size
    cdp.call('Emulation.setDeviceMetricsOverride', {
        'width': width, 'height': height, 'deviceScaleFactor': 2, 'mobile': True,
    }, session_id=sid)
    cdp.call('Page.navigate', {'url': f'{base_url}/display/key-bar{query}'}, session_id=sid)
    wait_until(lambda: cdp.evaluate('window.__directInputOpen === true', sid), 'Phone input did not open')
    cdp.evaluate(RECORD_KEYS, sid)
    cdp.evaluate("document.getElementById('dockKeyboard').click()", sid)
    wait_until(lambda: cdp.evaluate("!document.getElementById('keyBar').hidden", sid), 'The row of keys did not open')
    cdp.evaluate(f'window.__keyboard({keyboard})', sid)
    wait_until(lambda: cdp.evaluate(f"Math.abs(document.getElementById('keyBar').getBoundingClientRect().bottom - innerHeight + {keyboard}) < 1", sid),
               'The row of keys is not above the keyboard')


def prepare_phone(cdp: Any, sid: str, *, android: bool = False) -> None:
    if android:
        cdp.call('Emulation.setUserAgentOverride', {
            'userAgent': 'Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 Chrome/140 Mobile', 'platform': 'Linux armv8l',
        }, session_id=sid)
    cdp.call('Emulation.setTouchEmulationEnabled', {'enabled': True, 'maxTouchPoints': 5}, session_id=sid)
    cdp.call('Emulation.setEmulatedMedia', {'features': [{'name': 'prefers-reduced-motion', 'value': 'reduce'}]}, session_id=sid)
    for source in (DIRECT_TOUCH_INIT_SCRIPT, PHONE_INIT_SCRIPT):
        cdp.call('Page.addScriptToEvaluateOnNewDocument', {'source': source}, session_id=sid)


def run_key_bar_check(cdp: Any, base_url: str, status_state: dict[str, Any], wait_until: Any) -> None:
    # The page uses another way to open and close the keyboard on Android.
    for android in (False, True):
        try:
            _check_phone(cdp, base_url, status_state, wait_until, android=android)
        except RuntimeError as error:
            raise RuntimeError(f"{'Android' if android else 'iPhone'}: {error}") from error


def _check_phone(cdp: Any, base_url: str, status_state: dict[str, Any], wait_until: Any, *, android: bool) -> None:
    previous = dict(status_state)
    status_state.clear()
    status_state.update(_desktop_status('key-bar'))
    target, sid = open_cdp_target(cdp)

    def touch(kind: str, *points: tuple[float, float, int]) -> None:
        cdp.call('Input.dispatchTouchEvent', {
            'type': kind, 'touchPoints': [{'x': x, 'y': y, 'id': number} for x, y, number in points],
        }, session_id=sid)

    def place(key: str) -> tuple[float, float]:
        box = cdp.evaluate(f"""(() => {{
          const box = document.querySelector('#keyBar [data-key="{key}"]').getBoundingClientRect();
          return [box.left + box.width / 2, box.top + box.height / 2];
        }})()""", sid)
        return box[0], box[1]

    def tap(key: str) -> None:
        touch('touchStart', (*place(key), 1))
        touch('touchEnd')

    def swipe(key: str, dx: float, dy: float) -> None:
        x, y = place(key)
        touch('touchStart', (x, y, 1))
        for step in range(1, 9):
            touch('touchMove', (x + dx * step / 8, y + dy * step / 8, 1))
            time.sleep(0.02)
        touch('touchEnd')

    def expect(keys: list[str], what: str) -> None:
        seen: list[str] = []

        def done() -> bool:
            seen[:] = cdp.evaluate('window.__keys', sid)
            return len(seen) >= len(keys)

        wait_until(done, lambda: f'{what}: {seen!r}')
        time.sleep(0.1)  # A second key, for example from the click after the finger, would come now.
        seen = cdp.evaluate('window.__keys.splice(0)', sid)
        if seen != keys:
            raise RuntimeError(f'{what}: expected {keys!r}, got {seen!r}')
        if cdp.evaluate('document.activeElement.id', sid) != 'softKeyboard':
            raise RuntimeError(f'{what}: the text field lost the focus, so a phone closes its keyboard')

    scroll = "document.querySelector('.keyBarRow').scrollLeft"
    try:
        prepare_phone(cdp, sid, android=android)
        open_key_bar(cdp, sid, base_url, (393, 852, 336), wait_until)

        tap('Tab')
        expect(['+Tab', '-Tab'], 'One tap')
        tap('ShiftLeft')
        tap('ShiftLeft')
        expect(['+ShiftLeft'], 'Shift stays held')
        cdp.call('Input.insertText', {'text': 'a'}, session_id=sid)
        expect(['+KeyA', '-KeyA'], 'A letter with shift held')

        x, y = place('Escape')
        x2, y2 = place('Tab')
        touch('touchStart', (x, y, 1))
        touch('touchStart', (x, y, 1), (x2, y2, 2))
        touch('touchEnd', (x2, y2, 2))  # The second finger leaves first.
        touch('touchEnd')
        expect(['+Tab', '-Tab', '+Escape', '-Escape'], 'Two fingers on two keys')

        swipe('MetaLeft', -150, 3)
        moved = cdp.evaluate(scroll, sid)
        if moved < 60:
            raise RuntimeError(f'A sideways swipe did not scroll the row of keys: {moved!r}')
        expect([], 'A sideways swipe')
        # A finger that stops the glide is not a tap.
        cdp.evaluate(f'{scroll} = 0', sid)
        time.sleep(0.3)
        x, y = place('MetaLeft')
        touch('touchStart', (x, y, 1))
        for step in range(1, 5):
            touch('touchMove', (x - 30 * step, y, 1))
            time.sleep(0.012)
        touch('touchEnd')
        touch('touchStart', (150, y, 2))
        time.sleep(0.05)
        touch('touchEnd')
        expect([], 'A finger that stops the gliding row')

        time.sleep(0.5)  # The row glides on, more or less far. From here all keys of this check are in view.
        moved = cdp.evaluate(f'{scroll} = 120', sid)
        time.sleep(0.3)

        swipe('ArrowDown', 1, -40)
        expect(['+PageDown', '-PageDown'], 'A swipe up on an arrow')

        touch('touchStart', (*place('ArrowUp'), 1))
        time.sleep(0.9)
        touch('touchEnd')
        time.sleep(0.1)
        held = cdp.evaluate('window.__keys.splice(0)', sid)
        time.sleep(0.4)
        if len(held) < 4 or set(held) != {'+ArrowUp', '-ArrowUp'} or held[-1] != '-ArrowUp':
            raise RuntimeError(f'A held arrow does not repeat: {held!r}')
        expect([], 'After a held arrow')

        tap('MetaLeft')
        expect(['+MetaLeft'], 'Command held once')
        if abs(cdp.evaluate(scroll, sid) - moved) > 1:
            raise RuntimeError('The row of keys moved when its keys changed')
        tap('MetaLeft+KeyS')
        expect(['+KeyS', '-KeyS', '-MetaLeft'], 'A shortcut')

        # An attached keyboard moves the focus into the bar and presses a key there.
        cdp.evaluate("document.querySelector('#keyBar [data-key=\"Enter\"]').focus()", sid)
        for kind in ('keyDown', 'keyUp'):
            cdp.call('Input.dispatchKeyEvent', {
                'type': kind, 'key': 'Enter', 'code': 'Enter', 'windowsVirtualKeyCode': 13, **({'text': '\r'} if kind == 'keyDown' else {}),
            }, session_id=sid)
        cdp.evaluate("document.getElementById('softKeyboard').focus()", sid)
        expect(['+Enter', '-Enter'], 'A key of the bar with an attached keyboard')
        if cdp.evaluate("document.getElementById('keyBar').hidden", sid):
            raise RuntimeError('The row of keys closed when the focus moved into it')

        tap('hide')
        wait_until(lambda: cdp.evaluate("document.getElementById('keyBar').hidden", sid), 'The row of keys did not close')
        wait_until(lambda: cdp.evaluate("window.__keys.join() === '-ShiftLeft'", sid),
                   lambda: f"Shift is still held after the keyboard closed: {cdp.evaluate('window.__keys', sid)!r}")

        # With an attached keyboard the bar lies over the button that opens it.
        open_key_bar(cdp, sid, base_url, (320, 568, 0), wait_until)
        cdp.evaluate("document.getElementById('connection').hidden = true", sid)
        tap('hide')
        wait_until(lambda: cdp.evaluate("document.getElementById('keyBar').hidden", sid), 'The row of keys did not close on a small phone')
        time.sleep(0.5)  # The click after the finger would open it again.
        if not cdp.evaluate("document.getElementById('keyBar').hidden", sid):
            raise RuntimeError('One tap closed the row of keys and opened it again')

        # The focus goes from the bar to another place of the page.
        open_key_bar(cdp, sid, base_url, (393, 852, 336), wait_until)
        tap('ShiftLeft')
        tap('ShiftLeft')
        expect(['+ShiftLeft'], 'Shift stays held')
        cdp.evaluate("document.querySelector('#keyBar [data-key=\"Enter\"]').focus()", sid)
        cdp.evaluate("document.getElementById('stage').focus()", sid)
        wait_until(lambda: cdp.evaluate("document.getElementById('keyBar').hidden", sid), 'The row of keys did not close when the focus left it')
        wait_until(lambda: cdp.evaluate("window.__keys.join() === '-ShiftLeft'", sid),
                   lambda: f"Shift is still held after the focus left the row of keys: {cdp.evaluate('window.__keys', sid)!r}")
    finally:
        close_cdp_target(cdp, target, sid, clear_touch=True)
        status_state.clear()
        status_state.update(previous)
