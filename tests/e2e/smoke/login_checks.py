"""Sign-in card checks invoked from tests/web_smoke.py."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .login_host import ACCOUNT_PASSWORD, CODE, PASSWORD, LoginHost, LoginPage, login_page
from .web_harness import Diagnostics

WRONG = "That password or code is not right."
SOURCE = "https://github.com/vietairs/tailremote-login"
ENDED = "You were signed out. Sign in to continue."
UNLOCK_WARNING = {
    "en-US": "This connection is not encrypted. Someone on this network could capture the password of this computer account. "
             "Unlock over Tailscale if you can.",
    "de-DE": "Diese Verbindung ist nicht verschlüsselt. Jemand in diesem Netzwerk könnte das Passwort dieses Computerkontos mitlesen. "
             "Entsperre nach Möglichkeit über Tailscale.",
}


def expect(condition: Any, message: str, found: Any = None) -> None:
    if not condition:
        raise RuntimeError(f"{message}: {found!r}")


def run_login_checks(cdp: Any, web_dir: Path, diag: Diagnostics, wait_until: Any) -> None:
    def page(host: LoginHost, language: str = "en-US", name: str = "localhost") -> Any:
        return login_page(cdp, web_dir, diag, wait_until, host, language, name)

    with page(old_host()) as p:
        check_access_code_form(p)
    off = LoginHost("direct")
    off.login = False
    with page(off) as p:
        check_access_code_form(p)
    changing = LoginHost("direct")
    changing.login = False
    with page(changing) as p:
        check_login_turned_on_meanwhile(p)
    with page(LoginHost()) as p:
        check_unlock_needs_a_sign_in(p)
    for language, warning in UNLOCK_WARNING.items():
        with page(locked_host(), language, "tailremote.test") as p:
            check_unlock_warning(cdp, p, warning)
    with page(LoginHost()) as p:
        check_tailscale_password_and_keyboard(p)
        check_devices_and_update(p)
        check_signed_out_while_in_use(p)
    with page(LoginHost("direct")) as p:
        check_direct_network(p)
    with page(LoginHost("direct")) as p:
        check_update_on_the_local_network(p)
    with page(LoginHost("direct")) as p:
        check_sign_in_link(p)
    with page(LoginHost()) as p:
        check_waiting_busy_and_damaged(p)
    with page(LoginHost("direct"), "de-DE") as p:
        check_other_language(p)
    with page(LoginHost("direct")) as p:
        check_many_files_after_sign_out(p)
    with page(LoginHost()) as p:
        check_unreachable_state(p)
    with page(LoginHost("direct")) as p:
        check_unreachable_state_keeps_the_code(p)
    with page(LoginHost()) as p:
        check_host_tells_that_login_is_on(p)
        check_slow_removal_and_other_panel(p)
    with page(LoginHost()) as p:
        check_damaged_card_can_try_again(p)
    with page(LoginHost("direct")) as p:
        check_small_screens(cdp, p)


def old_host() -> LoginHost:
    host = LoginHost("direct")
    host.has_state_route = False
    return host


def check_access_code_form(p: LoginPage) -> None:
    p.open("/display/disp-2")
    card = p.wait_card(connectionTitle="Access code", accessCode=True, field=None, focus="authToken")
    hidden = ("connectionSub", "passkeyButton", "loginSubmit", "loginLabel", "loginWarning", "loginChange", "loginLost", "loginHint", "loginInfo", "loginError")
    expect(not any(card.get(key) for key in hidden) and not card["failed"], "The access code form shows login parts", card)
    check_source_link(p)
    # A request that finds out late must not empty the form.
    p.type("AB")
    p.js("window.dispatchEvent(new CustomEvent('tailremote-sign-in', { detail: { status: 401 } }))")
    p.js("new Promise((done) => setTimeout(done, 200))")
    expect(p.js("document.getElementById('authDigit2').value") == "B", "A late request emptied the access code form")
    p.type("XXXX")
    p.wait_until(lambda: p.js("document.getElementById('authForm').classList.contains('invalid')"), "The wrong code was not refused")
    p.wait_card(accessCode=True, focus="authToken")
    p.type(CODE)
    p.wait_desktop(1)
    expect(p.host.typed == ["ABXXXX", CODE], "Unexpected access codes were sent", p.host.typed)
    expect(p.js("document.getElementById('devicesButton').hidden"), "The device list is offered without a login")


def check_login_turned_on_meanwhile(p: LoginPage) -> None:
    p.open()
    p.wait_card(connectionTitle="Access code", accessCode=True, focus="authToken")
    p.host.login = True
    p.type("ABCDEF")
    p.wait_card(connectionTitle="Sign in", accessCode=False, loginLabel="Sign-in code", field="text one-time-code", focus="loginField")


def check_unlock_needs_a_sign_in(p: LoginPage) -> None:
    locked = {"login": True, "sessionLocked": True, "canUnlock": True}
    p.host.status_extra = locked
    p.open()
    card = p.wait_card(connectionTitle="Sign in", field="password current-password", focus="loginField")
    expect(not card.get("unlockSubmit"), "The unlock form is shown without a sign-in", card)
    status = p.js("fetch('/api/unlock', { method: 'POST', body: JSON.stringify({ password: 'x' }) }).then((r) => r.status)")
    expect(status == 401 and not p.host.unlocks, "The computer can be unlocked without a sign-in", (status, p.host.unlocks))
    p.type(PASSWORD)
    p.press("Enter", 13)
    p.wait_card(passkeySkip="Not now")
    p.click("#passkeySkip")
    p.wait_card(connectionTitle="Unlock your desktop", unlockSubmit="Unlock", unlockWarning=None, field=None, accessCode=False,
                focus="unlockInput")
    p.type("wrong")
    p.press("Enter", 13)
    p.wait_until(lambda: p.js("document.getElementById('unlockForm').classList.contains('invalid')"), "The wrong password was not refused")
    p.wait_card(connectionTitle="Unlock your desktop", unlockSubmit="Unlock", field=None, focus="unlockInput")

    # The sign-in ends while the form is open.
    p.host.cookies.clear()
    p.type(ACCOUNT_PASSWORD)
    p.press("Enter", 13)
    p.wait_card(connectionTitle="Sign in", loginInfo=ENDED, unlockSubmit=None, focus="loginField")
    expect(p.host.unlocks == ["wrong"], "The host used a password without a sign-in", p.host.unlocks)
    p.type(PASSWORD)
    p.press("Enter", 13)
    p.wait_card(connectionTitle="Unlock your desktop", focus="unlockInput")
    expect(p.js("document.getElementById('unlockInput').value") == "", "The account password stayed in the page")
    expect(p.host.offers == 0, "A locked computer was asked for its desktop", p.host.offers)
    p.type(ACCOUNT_PASSWORD)
    p.press("Enter", 13)
    p.wait_desktop(1)
    expect(p.host.unlocks == ["wrong", ACCOUNT_PASSWORD], "Unexpected account passwords were sent", p.host.unlocks)


def locked_host() -> LoginHost:
    host = LoginHost("direct")
    host.login = False
    host.status_extra = {"sessionLocked": True, "canUnlock": True}
    return host


def check_unlock_warning(cdp: Any, p: LoginPage, warning: str) -> None:
    p.open()
    card = p.wait_card(accessCode=True, focus="authToken")
    expect(not card.get("unlockWarning"), "The access code form warns about the account password", card)
    check_source_link(p, "Quellcode" if warning == UNLOCK_WARNING["de-DE"] else "Source code")
    p.type(CODE)
    p.wait_card(accessCode=False, unlockWarning=warning, focus="unlockInput")
    expect(p.js("document.getElementById('unlockInput').value") == "", "Something was typed before the warning")
    field = cdp.call("Runtime.evaluate", {"expression": "document.getElementById('unlockInput')"}, session_id=p.sid)["result"]["objectId"]
    nodes = cdp.call("Accessibility.getPartialAXTree", {"objectId": field, "fetchRelatives": False}, session_id=p.sid)["nodes"]
    expect(nodes[0]["description"]["value"] == warning, "A screen reader does not read the warning with the field", nodes[0])

    for scheme in ("light", "dark"):
        cdp.call("Emulation.setEmulatedMedia", {"features": [{"name": "prefers-color-scheme", "value": scheme}]}, session_id=p.sid)
        for width, height in ((320, 568), (390, 844), (390, 440), (1280, 900)):
            cdp.call("Emulation.setDeviceMetricsOverride",
                     {"width": width, "height": height, "deviceScaleFactor": 2, "mobile": width < 1000}, session_id=p.sid)
            found = p.js(
                """new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => {
                  const [warning, field, button] = ['unlockWarning', 'unlockInput', 'unlockSubmit']
                    .map((id) => document.getElementById(id).getBoundingClientRect());
                  // Text on the warning's own colour, over the card and a white page behind it.
                  const parts = (color) => { const [r, g, b, a = 1] = color.match(/[\\d.]+/g).map(Number); return [r, g, b, a]; };
                  const over = (top, below) => below.map((value, i) => top[i] * top[3] + value * (1 - top[3]));
                  const light = (color) => color.map((v) => v / 255).map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4))
                    .reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);
                  const node = document.getElementById('unlockWarning');
                  const card = over(parts(getComputedStyle(node.closest('.connectionCard')).backgroundColor), [255, 255, 255]);
                  const behind = over(parts(getComputedStyle(node).backgroundColor), card);
                  const [low, high] = [light(behind), light(over(parts(getComputedStyle(node).color), behind))].sort((a, b) => a - b);
                  done({
                    fits: warning.left >= 8 && warning.right <= innerWidth - 8 && node.scrollWidth <= node.clientWidth,
                    order: warning.bottom <= field.top && field.bottom <= button.top,
                    visible: warning.top >= 0 && button.bottom <= innerHeight,
                    contrast: (high + 0.05) / (low + 0.05),
                  });
                })))"""
            )
            expect(found["fits"] and found["order"] and found["visible"] and found["contrast"] >= 4.5,
                   f"The warning cannot be read in {width}x{height}, {scheme}", found)

    check_unlock_above_the_keyboard(cdp, p)

    # The warning stays after a wrong password, and unlocking works as before.
    p.js("document.getElementById('unlockInput').focus()")
    p.type("wrong")
    p.press("Enter", 13)
    p.wait_until(lambda: p.js("document.getElementById('unlockForm').classList.contains('invalid')"), "The wrong password was not refused")
    p.wait_card(unlockWarning=warning, focus="unlockInput")
    # On a low screen the toolbar makes room for the form, but only as long as the form is there.
    toolbar = "getComputedStyle(document.getElementById('toolbar')).visibility"
    cdp.call("Emulation.setDeviceMetricsOverride", {"width": 667, "height": 200, "deviceScaleFactor": 2, "mobile": True}, session_id=p.sid)
    p.wait_until(lambda: p.js(toolbar) == "hidden", "The toolbar lies over the form")
    p.type(ACCOUNT_PASSWORD)
    p.press("Enter", 13)
    p.wait_desktop(1)
    p.wait_until(lambda: p.js(toolbar) == "visible", "The toolbar stays away after unlocking")
    expect(p.host.unlocks == ["wrong", ACCOUNT_PASSWORD], "Unexpected account passwords were sent", p.host.unlocks)


def check_unlock_above_the_keyboard(cdp: Any, p: LoginPage) -> None:
    """The visible part of the page is low while a phone shows its keyboard, or lies on its side."""
    def cut_off() -> list[str]:
        return p.js(
            """new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => {
              const { offsetTop, height } = window.visualViewport;
              const card = document.querySelector('.connectionCard').getBoundingClientRect();
              const top = Math.max(offsetTop, card.top) - 1, bottom = Math.min(offsetTop + height, card.bottom) + 1;
              done(['unlockWarning', 'unlockInput', 'unlockSubmit'].filter((id) => {
                const box = document.getElementById(id).getBoundingClientRect();
                return box.top < top || box.bottom > bottom;
              }));
            })))"""
        )

    def taps_elsewhere() -> list[str]:
        """Taps on the field and the button that would reach something else, for example the toolbar above them."""
        return p.js(
            """new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => {
              const missed = [];
              for (const id of ['unlockInput', 'unlockSubmit']) {
                const node = document.getElementById(id), box = node.getBoundingClientRect();
                for (const x of [0.05, 0.25, 0.5, 0.75, 0.95]) for (const y of [0.1, 0.5, 0.9]) {
                  const hit = document.elementFromPoint(box.left + box.width * x, box.top + box.height * y);
                  if (hit !== node) missed.push(`${id} ${x} ${y}: ${hit?.closest('[id]')?.id}`);
                }
              }
              done(missed);
            })))"""
        )

    def check_form(where: str) -> None:
        found = cut_off()
        expect("unlockInput" not in found and "unlockSubmit" not in found, f"The keyboard covers the form {where}", found)
        found = taps_elsewhere()
        expect(not found, f"Something lies over the form {where}", found)

    p.js("document.getElementById('unlockInput').focus()")
    # Android makes the page itself lower. The sizes are phones with a keyboard, upright and on their side.
    for width, height in ((375, 300), (320, 260), (667, 200), (844, 180), (667, 150)):
        cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": height, "deviceScaleFactor": 2, "mobile": True}, session_id=p.sid)
        check_form(f"in {width}x{height}")

    # An iPhone keeps the page as high as before, covers its lower part and can move it up.
    cdp.call("Emulation.setDeviceMetricsOverride", {"width": 375, "height": 667, "deviceScaleFactor": 2, "mobile": True}, session_id=p.sid)
    p.js("""window.keptViewport = window.visualViewport;
            window.visualViewport = { width: 375, height: 300, offsetTop: 90, offsetLeft: 0, scale: 1 };
            window.dispatchEvent(new Event('resize'))""")
    check_form("on an iPhone")

    # The same on its side: here the page does not know from its own height that there is little room.
    cdp.call("Emulation.setDeviceMetricsOverride", {"width": 667, "height": 375, "deviceScaleFactor": 2, "mobile": True}, session_id=p.sid)
    p.js("""window.visualViewport = { width: 667, height: 150, offsetTop: 0, offsetLeft: 0, scale: 1 };
            window.dispatchEvent(new Event('resize'))""")
    check_form("on an iPhone on its side")
    cdp.call("Emulation.setDeviceMetricsOverride", {"width": 375, "height": 667, "deviceScaleFactor": 2, "mobile": True}, session_id=p.sid)
    p.js("""window.visualViewport = { width: 375, height: 300, offsetTop: 90, offsetLeft: 0, scale: 1 };
            window.dispatchEvent(new Event('resize'))""")

    # A finger can bring the warning back. These are single touches, because the scroll gesture of Chrome moves nothing on some systems.
    expect("unlockWarning" in cut_off(), "The warning is in view already, so nothing shows that a finger can scroll")
    for kind, y in [("touchStart", 240), *(("touchMove", 240 + 10 * step) for step in range(1, 13)), ("touchEnd", None)]:
        points = [] if y is None else [{"x": 187, "y": y}]
        cdp.call("Input.dispatchTouchEvent", {"type": kind, "touchPoints": points}, session_id=p.sid)
    p.wait_until(lambda: "unlockWarning" not in cut_off(), lambda: f"The warning cannot be scrolled back: {cut_off()!r}")
    p.js("window.visualViewport = window.keptViewport; delete window.keptViewport")
    cdp.call("Emulation.setDeviceMetricsOverride", {"width": 1280, "height": 900, "deviceScaleFactor": 1, "mobile": False}, session_id=p.sid)
    p.js("window.dispatchEvent(new Event('resize'))")
    expect(not cut_off(), "The form is cut off on a large screen", cut_off())
    expect(not taps_elsewhere(), "Something lies over the form on a large screen", taps_elsewhere())
    expect(p.js("document.getElementById('toolbar').contains(document.elementFromPoint(innerWidth / 2, 35))"), "The toolbar did not come back")


def check_tailscale_password_and_keyboard(p: LoginPage) -> None:
    p.open("/display/disp-2")
    card = p.wait_card(connectionTitle="Sign in", connectionSub="localhost", loginLabel="Password or sign-in code",
                       loginSubmit="Sign in", field="password current-password", focus="loginField")
    for key in ("passkeyButton", "loginWarning", "loginChange", "loginHint", "loginInfo", "loginError", "toolbar"):
        expect(card.get(key) is None, f"{key} should not be shown", card)
    expect(not card["failed"], "Being asked to sign in looks like a failure", card)
    page = p.js("document.title + document.documentElement.outerHTML")
    for private in ("secret-host-name", "Built-in Display", "disp-1"):
        expect(private not in page, "The page shows host details before sign-in", private)
    details = p.js(
        """(() => {
          const user = document.querySelector('#loginForm input[autocomplete=username]');
          const card = document.getElementById('connection');
          return {
            user: Boolean(user?.hidden),
            size: getComputedStyle(document.getElementById('loginField')).fontSize,
            alert: document.getElementById('loginError').getAttribute('role'),
            group: card.getAttribute('role') + ' ' + document.getElementById(card.getAttribute('aria-labelledby'))?.textContent,
          };
        })()"""
    )
    expect(details == {"user": True, "size": "16px", "alert": "alert", "group": "group Sign in"}, "Wrong form details", details)

    p.type("wrong password here")
    p.press("Enter", 13)
    p.wait_card(loginError=WRONG, focus="loginField", loginSubmit="Sign in")
    for target in ("loginSubmit", "SUMMARY"):
        p.press("Tab", 9)
        focus = p.js("document.activeElement.id || document.activeElement.tagName")
        expect(focus == target, f"Tab did not reach {target}", focus)
    p.press("Enter", 13)
    p.wait_card(loginLost="Lost your password? | Open TailRemote on the computer and choose Change password. This cannot be done from here.")
    p.press("Tab", 9, modifiers=8)
    p.press("Tab", 9, modifiers=8)
    p.js("document.getElementById('loginField').select()")
    p.type(PASSWORD)
    p.press("Enter", 13)
    # The browser has passkey support, so the page offers to save one, once.
    p.wait_card(connectionTitle="Save a passkey on this device?", passkeyButton="Save passkey", passkeySkip="Not now", field=None)
    p.click("#passkeySkip")
    p.wait_desktop(1)
    expect(p.js("location.pathname") == "/display/disp-2", "The link to a display was lost", p.js("location.href"))
    expect(p.js("document.getElementById('loginField').value") == "", "The password stayed in the page")
    expect(p.host.typed == ["wrong password here", PASSWORD], "Unexpected passwords were sent", p.host.typed)


def check_devices_and_update(p: LoginPage) -> None:
    p.wait_until(lambda: p.js("!document.getElementById('devicesButton').hidden"), "The device list button never appeared")
    p.click("#devicesButton")
    p.wait_until(lambda: p.js("document.querySelectorAll('#panel .deviceRow').length") == 2, "The device list never appeared")
    text = p.js("document.getElementById('panel').innerText")
    for part in ("Chrome on Mac", "This device · Password · 100.64.0.2", "Safari on iPhone", "Sign-in code · 192.168.1.20", "Added Dec", "Last used Dec"):
        expect(part in text, f"The device list does not show {part!r}", text)
    p.js("document.querySelector('#panel .devicesPanel').id = 'before'")
    p.click("#panel .deviceRow .deviceAction")
    p.wait_until(lambda: p.js("!document.getElementById('before')"), "The device list was not drawn again")
    expect(p.host.deleted == ["/api/auth/devices/b2"], "The wrong sign-in was removed", p.host.deleted)

    p.host.recent = False
    p.click("#panel .passkeySave")
    p.wait_until(lambda: p.js("document.querySelector('#panel [role=alert]').innerText").startswith("Sign in again to change this."),
                 "An old sign-in was not explained")
    p.host.recent = True
    p.click("#panel [role=alert] button")
    p.wait_card(connectionTitle="Sign in", loginInfo="Sign in again to change this.", toolbar=None)
    expect(not p.js("document.getElementById('panel').open"), "The device list stayed open over the sign-in card")
    offers = p.host.offers
    p.type(PASSWORD)
    p.press("Enter", 13)
    p.wait_desktop(offers + 1)

    # The page explains an old sign-in, also before it knows that login is on.
    p.host.recent = False
    for remembered in (True, False):
        open_update_card(p, remembered)
        p.click("#panel .updatePrimary")
        p.wait_until(lambda: "Sign in again to change this." in p.js("document.getElementById('panel').innerText"), "An old sign-in was not explained")
        expect(p.js("!document.querySelector('#panel .updatePrimary')"), "The refused update is still offered")
    p.host.recent = True
    p.click("#panel .updateError button")
    p.wait_card(connectionTitle="Sign in", loginInfo="Sign in again to change this.", toolbar=None)
    offers = p.host.offers
    p.type(PASSWORD)
    p.press("Enter", 13)
    p.wait_desktop(offers + 1)

    # The host is away for some seconds and comes back with the new version. Sign-ins outlast that.
    typed = list(p.host.typed)
    p.js("window.__before = true")
    p.click("#updateButton")
    p.click("#panel .updatePrimary")
    p.wait_card(connectionTitle="Updating host to v2.5.1-login.2…", connectionSub="Reconnecting automatically once the host restarts.")
    p.host.away = True
    p.js("new Promise((done) => setTimeout(done, 3000))")
    expect(p.js("window.__before") and not p.card()["failed"], "The page did not wait for the host", p.card())
    offers = p.host.offers
    p.host.update = {"current": "2.5.1-login.2", "state": "idle"}
    p.host.away = False
    p.wait_desktop(offers + 1)
    expect(p.js("!window.__before && document.getElementById('login').hidden"), "The page did not load again without a sign-in", p.card())
    expect(p.host.typed == typed, "The page asked for a password after the update", p.host.typed)
    p.host.update = None


def open_update_card(p: LoginPage, remembered: bool) -> None:
    """Opens the card of a new version. If not remembered, the page does not know yet that login is on."""
    p.host.update = {"current": "2.5.1-login.1", "available": "2.5.1-login.2", "state": "available"}
    if not remembered:
        p.js("localStorage.removeItem('tailremote.loginOn')")
    p.js("window.__before = true")
    p.open("/")
    p.wait_until(lambda: p.js("!window.__before && location.pathname.startsWith('/display/') && !document.getElementById('updateButton')?.hidden"
                              f" && document.getElementById('devicesButton')?.hidden === {json.dumps(not remembered)}"),
                 "The update button never appeared")
    p.click("#updateButton")


def check_update_on_the_local_network(p: LoginPage) -> None:
    explained = "Open the Tailscale address to update this computer."
    p.open(f"/#code={CODE}")
    p.wait_desktop(1)
    for remembered in (True, False):
        open_update_card(p, remembered)
        if not remembered:
            p.click("#panel .updatePrimary")
        p.wait_until(lambda: explained in p.js("document.getElementById('panel').innerText"), "The page does not say how to update")
        expect(p.js("!document.querySelector('#panel .updatePrimary')"), "The local network can start an update")
    expect(p.host.update["state"] == "available", "The local network started an update", p.host.update)

    p.click("#qualityButton")
    link = p.js("(({ href, target, rel, textContent }) => ({ href, target, rel, textContent }))(document.querySelector('#panel .sourceLink'))")
    expect(link == {"href": SOURCE + "/tree/v2.5.1-login.1", "target": "_blank", "rel": "noopener noreferrer", "textContent": "Source code"},
           "The Stream panel does not offer the source of this version", link)


def check_source_link(p: LoginPage, word: str = "Source code") -> None:
    """The card offers the source, and tells no version to somebody who has not signed in."""
    link = p.js(
        """(() => {
          const node = document.querySelector('.connectionCard > .sourceLink:last-child');
          node.scrollIntoView({ block: 'nearest' });
          const box = node.getBoundingClientRect();
          return {
            text: node.innerText, href: node.getAttribute('href'), target: node.target, rel: node.rel,
            seen: box.height > 20 && box.top >= 0 && box.bottom <= innerHeight && document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2) === node,
          };
        })()"""
    )
    expect(link == {"text": word, "href": SOURCE, "target": "_blank", "rel": "noopener noreferrer", "seen": True},
           "The card does not offer the source", link)


def check_signed_out_while_in_use(p: LoginPage) -> None:
    # An app that shows this page hears when the session is over, but not when the page only connects again.
    p.js("window.__over = 0; window.addEventListener('tailremote-session-over', () => { window.__over++; })")
    offers = p.host.offers
    p.click("#reconnect")
    p.wait_desktop(offers + 1)
    expect(p.js("window.__over") == 0, "The page ended its session only to connect again")
    offers = p.host.offers
    p.host.cookies.clear()
    p.wait_card(connectionTitle="Sign in", loginInfo=ENDED, toolbar=None, failed=False)
    expect(p.js("window.__over") > 0, "The page did not say that its session is over")
    p.type(PASSWORD)
    p.press("Enter", 13)
    p.wait_desktop(offers + 1)

    # Stop the page from reconnecting by itself, so that only the upload can find out.
    p.js(
        """(() => {
          RTCPeerConnection.prototype.createOffer = () => new Promise(() => { window.__waiting = true; });
          document.getElementById('reconnect').click();
        })()"""
    )
    p.wait_until(lambda: p.js("window.__waiting === true"), "The page never tried to reconnect")
    p.wait_until(lambda: p.js("document.getElementById('login').hidden"), "The sign-in card came back too early")
    p.host.cookies.clear()
    p.js(
        """(() => {
          const event = new Event('drop', { bubbles: true, cancelable: true });
          const file = new File(['hello'], 'file.txt');
          Object.defineProperty(event, 'dataTransfer', { value: { types: ['Files'], items: [], files: [file] } });
          document.getElementById('stage').dispatchEvent(event);
        })()"""
    )
    p.wait_until(lambda: p.host.uploads == 1, "The file was never sent")
    p.wait_card(connectionTitle="Sign in", loginInfo=ENDED, toolbar=None)
    expect(p.js("document.title") == "TailRemote", "The title still names the host", p.js("document.title"))

    p.type(PASSWORD)
    p.press("Enter", 13)
    p.wait_until(lambda: p.js("!document.getElementById('devicesButton').hidden && document.getElementById('login').hidden"), "Signing in again failed")
    p.click("#devicesButton")
    p.wait_until(lambda: p.js("Boolean(document.querySelector('#panel .signOut'))"), "Sign out is not in the device list")
    p.click("#panel .signOut")
    p.wait_card(connectionTitle="Sign in", loginInfo=ENDED, toolbar=None)
    expect(not p.host.cookies, "Sign out did not reach the host", p.host.cookies)


def check_direct_network(p: LoginPage) -> None:
    p.host.passkeys = [{"id": "k1", "credential": "AAAA", "name": "Mac"}]
    p.open()
    card = p.wait_card(loginLabel="Sign-in code", field="text one-time-code", focus="loginField", loginChange="Use password instead",
                       loginHint="Have Tailscale on both devices? Open the Tailscale address to use a passkey.")
    for key in ("passkeyButton", "loginWarning", "loginLost"):
        expect(card.get(key) is None, f"{key} should not be shown with the code", card)
    p.type("half typed")
    p.click("#loginChange")
    p.wait_card(loginLabel="Password", field="password current-password", focus="loginField", loginChange="Use a sign-in code", loginHint=None,
                loginWarning="This connection is not encrypted. Someone on this network could capture your password. A sign-in code is safer.")
    expect(p.js("document.getElementById('loginField').value") == "", "The code moved into the password field")
    p.type(PASSWORD)
    p.press("Enter", 13)
    p.wait_desktop(1)
    expect(p.js("document.getElementById('login').hidden"), "Direct Network offers to save a passkey")
    p.wait_until(lambda: p.js("!document.getElementById('devicesButton').hidden"), "The device list button never appeared")
    p.click("#devicesButton")
    p.wait_until(lambda: p.js("document.querySelectorAll('#panel .deviceRow').length") == 3, "The device list never appeared")
    actions = p.js("[...document.querySelectorAll('#panel button')].map((b) => b.textContent)")
    expect(actions == ["Sign out"], "Direct Network may only sign itself out", actions)


def check_sign_in_link(p: LoginPage) -> None:
    p.open(f"/display/disp-2#code={CODE}")
    p.wait_desktop(1)
    where = p.js("location.pathname + location.search + location.hash")
    expect(where == "/display/disp-2", "The code stayed in the address bar", where)
    expect(p.host.typed == [CODE], "The code was not used exactly once", p.host.typed)
    p.open("/#code=UNUSED")
    p.wait_desktop(2)
    expect(p.host.typed == [CODE], "A signed-in page used up a code", p.host.typed)

    p.host.cookies.clear()
    p.open(f"/?again#code={CODE}")
    p.wait_card(loginError="This sign-in code no longer works. Create a new one on the computer.", field="text one-time-code")
    p.host.code = CODE
    p.js(f"location.hash = 'code={CODE}'")
    p.wait_desktop(3)
    expect("code=" not in p.js("location.href"), "The code stayed in the address bar", p.js("location.href"))


def check_waiting_busy_and_damaged(p: LoginPage) -> None:
    p.open()
    p.wait_card(focus="loginField")
    p.host.next_error = (429, {"code": "login-wait", "retryAfter": 2})
    p.type(PASSWORD)
    p.press("Enter", 13)
    p.wait_card(loginError="Too many tries. Try again in 2 seconds.")
    expect(p.js("document.getElementById('loginSubmit').disabled"), "Another try is possible while waiting")
    p.wait_card(loginError="Too many tries. Try again in 1 seconds.")
    p.wait_card(loginError=None)
    p.host.next_error = (503, {"code": "login-busy", "retryAfter": 1})
    p.press("Enter", 13)
    p.wait_card(loginError="The computer is busy. Try again in a moment.")
    p.host.old_name = True
    p.open("/?renamed")
    p.wait_card(loginInfo="This computer was renamed. Sign in with your password, then save a new passkey.", passkeyButton=None, focus="loginField")
    p.host.damaged = True
    p.open("/?damaged")
    card = p.wait_card(loginInfo="Sign-in is not available. Reset login on the computer.", field=None, passkeyButton=None)
    expect(not card.get("reconnect") and not card["failed"], "A damaged login looks like a lost connection", card)


def check_other_language(p: LoginPage) -> None:
    p.open()
    p.wait_card(connectionTitle="Anmelden", loginLabel="Anmeldecode", loginSubmit="Anmelden", loginChange="Stattdessen Passwort verwenden")
    p.type("nope")
    p.press("Enter", 13)
    p.wait_card(loginError="Passwort oder Code ist falsch.")
    check_source_link(p, "Quellcode")


def drop_files(p: LoginPage, count: int) -> None:
    p.js(
        f"""(() => {{
          const files = Array.from({{ length: {count} }}, (_, n) => new File(['hello'], n + '.txt'));
          const event = new Event('drop', {{ bubbles: true, cancelable: true }});
          Object.defineProperty(event, 'dataTransfer', {{ value: {{ types: ['Files'], items: [], files }} }});
          document.getElementById('stage').dispatchEvent(event);
        }})()"""
    )


def check_many_files_after_sign_out(p: LoginPage) -> None:
    p.open()
    p.wait_card(loginLabel="Sign-in code", focus="loginField")
    p.host.code = CODE
    p.type(CODE)
    p.press("Enter", 13)
    p.wait_desktop(1)
    p.js("window.__asked = 0; window.addEventListener('tailremote-sign-in', () => { ++window.__asked; })")
    # Stop the page from reconnecting by itself, so that only the uploads can find out.
    p.js("RTCPeerConnection.prototype.createOffer = () => new Promise(() => { window.__waiting = true; });"
         "document.getElementById('reconnect').click()")
    p.wait_until(lambda: p.js("window.__waiting === true"), "The page never tried to reconnect")
    p.host.cookies.clear()
    drop_files(p, 40)
    p.wait_card(loginLabel="Sign-in code", loginInfo=ENDED, focus="loginField")
    expect(p.host.uploads <= 2 and p.js("window.__asked") == 1, "Files were still sent after the sign-in ended", p.host.uploads)
    p.wait_until(lambda: p.js("Boolean(document.querySelector('#transferQueue .status-error')) && !document.querySelector('#transferQueue .status-running')"),
                 "The files are not shown as failed")

    # Another request that finds out late changes nothing on the open card.
    late = "window.dispatchEvent(new CustomEvent('tailremote-sign-in', { detail: { status: 401, code: 'login-ended' } }))"
    p.click("#loginChange")
    p.wait_card(loginLabel="Password", focus="loginField")
    p.type("correct ")
    reads = p.host.state_reads
    p.js(late)
    p.js("new Promise((done) => setTimeout(done, 300))")
    card = p.card()
    typed = p.js("document.getElementById('loginField').value")
    expect(card["loginLabel"] == "Password" and card["field"] == "password current-password" and card.get("loginWarning")
           and typed == "correct " and p.host.state_reads == reads, "A late request changed the open card", card)
    p.host.slow["/api/auth"] = 0.5
    p.type(PASSWORD.removeprefix("correct "))
    offers = p.host.offers
    p.press("Enter", 13)
    p.wait_card(loginSubmit="Signing in…")
    p.js(late)
    p.wait_until(lambda: p.host.cookies and p.js("document.getElementById('login').hidden"), lambda: f"The sign-in was ignored: {p.card()!r}")
    expect(p.host.offers == offers, "The page should still wait for its own connection", p.host.offers)

    # A new sign-in link does replace the card, and nothing typed before may show up in it.
    p.host.slow.clear()
    p.host.cookies.clear()
    p.js(late)
    p.wait_card(loginLabel="Sign-in code", loginInfo=ENDED, focus="loginField")
    p.click("#loginChange")
    p.wait_card(loginLabel="Password", focus="loginField")
    p.type("half typed")
    p.host.code = None
    p.js(f"location.hash = 'code={CODE}'")
    p.wait_card(loginLabel="Sign-in code", loginError="This sign-in code no longer works. Create a new one on the computer.")
    typed = p.js("document.getElementById('loginField').value")
    expect(typed == "", "A typed password is readable in the code field", typed)


def check_unreachable_state(p: LoginPage) -> None:
    p.open()
    p.wait_card(focus="loginField")
    p.type(PASSWORD)
    p.press("Enter", 13)
    p.wait_card(passkeySkip="Not now")
    p.click("#passkeySkip")
    p.wait_desktop(1)
    p.wait_until(lambda: p.js("!document.getElementById('devicesButton').hidden"), "The device list button never appeared")
    p.host.state_down = True
    reads = p.host.state_reads
    p.open("/?down")
    p.wait_until(lambda: p.host.state_reads > reads, "The page never asked for the login state")
    p.wait_desktop(2)
    p.host.state_down = False
    p.open("/?up")
    p.wait_until(lambda: p.js("location.search === '?up' && document.getElementById('devicesButton')?.hidden === false"),
                 "One lost connection hid the device list for good")
    # Losing the state of a page that is already open changes nothing.
    p.host.state_down = True
    p.js("window.dispatchEvent(new PopStateEvent('popstate'))")
    p.wait_desktop(4)
    expect(not p.js("document.getElementById('devicesButton').hidden"), "A lost connection hid the device list")


def check_unreachable_state_keeps_the_code(p: LoginPage) -> None:
    p.host.state_down = True
    p.open(f"/#code={CODE}")
    p.wait_until(lambda: p.host.state_reads == 1, "The page never asked for the login state")
    expect(p.card()["field"] is None, "An unknown login state shows a form", p.card())
    p.wait_card(connectionTitle="Couldn’t connect to the remote desktop.", reconnect="Reconnect", field=None, failed=True)
    expect(p.host.state_reads == 4 and not p.host.typed, "Wrong number of tries", (p.host.state_reads, p.host.typed))
    p.click("#reconnect")
    p.wait_until(lambda: p.host.state_reads == 5, "Reconnect did not try again")
    p.host.state_down = False
    p.wait_desktop(1)
    expect(p.host.typed == [CODE], "The code of the link was lost", p.host.typed)


def check_host_tells_that_login_is_on(p: LoginPage) -> None:
    p.open("/?first")
    p.wait_card(focus="loginField")
    p.type(PASSWORD)
    p.press("Enter", 13)
    p.wait_card(passkeySkip="Not now")
    p.click("#passkeySkip")
    p.wait_desktop(1)
    # As after a sign-in link that never showed the card: the cookie is there, nothing is remembered.
    p.host.status_extra = {"login": True}
    p.js("localStorage.clear()")
    p.open("/?told")
    p.wait_until(lambda: p.js("location.search === '?told' && document.getElementById('devicesButton')?.hidden === false"),
                 "The device list is missing although the host says that login is on")


def check_slow_removal_and_other_panel(p: LoginPage) -> None:
    p.wait_until(lambda: p.js("document.getElementById('updateButton') && location.pathname.startsWith('/display/')"), "The desktop never opened")
    p.click("#devicesButton")
    p.wait_until(lambda: p.js("document.querySelectorAll('#panel .deviceRow').length") == 2, "The device list never appeared")
    p.host.slow["DELETE"] = 0.4
    p.click("#panel .deviceRow .deviceAction")
    p.click("#displayButton")
    expect(p.js("!document.querySelector('#panel .devicesPanel')"), "The other panel did not open")
    p.wait_until(lambda: p.host.deleted, "The sign-in was not removed")
    p.js("new Promise((done) => setTimeout(done, 400))")
    expect(p.js("document.getElementById('panel').open && !document.querySelector('#panel .devicesPanel')"),
           "The device list replaced another panel", p.js("document.getElementById('panel').innerText"))


def check_damaged_card_can_try_again(p: LoginPage) -> None:
    info = "Sign-in is not available. Reset login on the computer."
    p.host.damaged = True
    p.open()
    p.wait_card(loginInfo=info, passkeySkip="Reconnect", focus="passkeySkip", field=None)
    reads = p.host.state_reads
    p.press("Enter", 13)
    p.wait_until(lambda: p.host.state_reads > reads, "The button did not ask again")
    p.wait_card(loginInfo=info, passkeySkip="Reconnect", focus="passkeySkip")
    expect(p.js("localStorage.getItem('tailremote.passkeyOffered')") is None, "Trying again also answered the passkey offer")
    p.host.damaged = False
    p.press("Enter", 13)
    p.wait_card(connectionTitle="Sign in", loginInfo=None, passkeySkip=None, focus="loginField")
    p.host.damaged = True
    p.type(PASSWORD)
    p.open("/?again")
    p.wait_card(loginInfo=info)
    p.host.damaged = False
    p.js("document.dispatchEvent(new Event('visibilitychange'))")
    p.wait_card(loginInfo=None, focus="loginField")


def check_small_screens(cdp: Any, p: LoginPage) -> None:
    p.open()
    p.wait_card(focus="loginField")
    p.click("#loginChange")
    p.wait_card(loginLabel="Password", focus="loginField")
    # 390x440 is about what an on-screen keyboard leaves of a phone screen.
    for width, height in ((320, 568), (390, 844), (390, 440)):
        cdp.call("Emulation.setDeviceMetricsOverride", {"width": width, "height": height, "deviceScaleFactor": 2, "mobile": True}, session_id=p.sid)
        found = p.js(
            """new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => {
              const button = document.getElementById('loginSubmit').getBoundingClientRect();
              const card = document.getElementById('connection');
              done({
                fits: card.scrollWidth <= card.clientWidth && button.left >= 16 && button.right <= innerWidth - 16,
                visible: button.top >= 0 && button.bottom <= innerHeight,
                height: button.height,
              });
            })))"""
        )
        expect(found["fits"] and found["visible"] and found["height"] >= 44, f"The card does not fit in {width}x{height}", found)
        check_source_link(p)
