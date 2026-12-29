"""Passkey checks with Chrome's virtual authenticator, invoked from tests/web_smoke.py."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .login_checks import expect
from .login_host import PASSWORD, LoginHost, login_page
from .web_harness import Diagnostics

CANCELLED = "Passkey sign-in was cancelled. Try again, or use your password."


def run_passkey_checks(cdp: Any, web_dir: Path, diag: Diagnostics, wait_until: Any) -> None:
    host = LoginHost()
    with login_page(cdp, web_dir, diag, wait_until, host) as p:
        cdp.call("WebAuthn.enable", session_id=p.sid)
        authenticator = cdp.call("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True,
            "isUserVerified": True, "automaticPresenceSimulation": True,
        }}, session_id=p.sid)["authenticatorId"]

        def verify_person(yes: bool) -> None:
            cdp.call("WebAuthn.setUserVerified", {"authenticatorId": authenticator, "isUserVerified": yes}, session_id=p.sid)

        def panel_text() -> str:
            return p.js("document.getElementById('panel').innerText")

        def sign_out() -> None:
            host.cookies.clear()
            p.open("/?signed-out")

        # Save one from the offer after the first sign-in, after cancelling once.
        p.open()
        p.wait_card(focus="loginField", passkeyButton=None)
        p.type(PASSWORD)
        p.press("Enter", 13)
        p.wait_card(connectionTitle="Save a passkey on this device?", focus="passkeyButton", loginError=None)
        verify_person(False)
        p.press("Enter", 13)
        p.wait_card(loginError="The passkey was not saved. You can try again.", passkeyButton="Save passkey", focus="passkeyButton")
        verify_person(True)
        p.press("Enter", 13)
        p.wait_desktop(1)
        expect(len(host.passkeys) == 1 and host.passkeys[0]["name"].endswith("Chrome"), "The passkey was not saved", host.passkeys)

        # Sign in with it, after cancelling once. The prompt never opens by itself.
        sign_out()
        p.wait_card(connectionTitle="Sign in", passkeyButton="Use a passkey", field="password current-password", focus="passkeyButton")
        expect(not host.cookies, "The passkey prompt opened without a press")
        verify_person(False)
        p.press("Enter", 13)
        p.wait_card(loginError=CANCELLED, focus="loginField", passkeyButton="Use a passkey")
        verify_person(True)
        offers = host.offers
        p.click("#passkeyButton")
        p.wait_desktop(offers + 1)
        expect(len(host.cookies) == 1, "Signing in with the passkey failed", host.cookies)

        # Saving again on the same device is refused by the browser and explained.
        p.wait_until(lambda: p.js("!document.getElementById('devicesButton').hidden"), "The device list button never appeared")
        p.click("#devicesButton")
        p.wait_until(lambda: "Save passkey" in panel_text(), "The device list never appeared")
        p.click("#panel .passkeySave")
        p.wait_until(lambda: "This device already has a passkey for this computer." in panel_text(), lambda: f"No explanation: {panel_text()!r}")
        sign_out()
        p.wait_card(focus="passkeyButton")
        p.js("localStorage.removeItem('tailremote.passkeyOffered'); document.getElementById('loginField').focus()")
        p.type(PASSWORD)
        p.press("Enter", 13)
        p.wait_card(connectionTitle="Save a passkey on this device?")
        p.click("#passkeyButton")
        p.wait_card(loginInfo="This device already has a passkey for this computer. Use it next time.", passkeyButton=None,
                    passkeySkip="Continue", loginError=None, focus="passkeySkip")
        offers = host.offers
        p.click("#passkeySkip")
        p.wait_desktop(offers + 1)

        # Remove it. The host then no longer knows it.
        saved = list(host.passkeys)
        p.wait_until(lambda: p.js("!document.getElementById('devicesButton').hidden"), "The device list button never appeared")
        p.click("#devicesButton")
        p.wait_until(lambda: "Remove" in panel_text(), "The passkey is not in the device list")
        p.js("[...document.querySelectorAll('#panel .deviceAction')].find((b) => b.textContent === 'Remove').click()")
        p.wait_until(lambda: "Remove" not in panel_text(), "The passkey stayed in the device list")
        expect(host.deleted == ["/api/auth/passkeys/k1"] and not host.passkeys, "The wrong passkey was removed", host.deleted)
        host.passkeys = [{**saved[0], "credential": "AAAA"}]
        sign_out()
        p.wait_card(focus="passkeyButton")
        p.click("#passkeyButton")
        p.wait_card(loginError="This passkey is not registered here. It may have been removed.", focus="loginField")

        # A device that makes only RS256 keys, as Windows Hello does on some PCs.
        cdp.call("WebAuthn.clearCredentials", {"authenticatorId": authenticator}, session_id=p.sid)
        host.passkeys, host.algorithms = [], [-257]
        p.js("localStorage.removeItem('tailremote.passkeyOffered')")
        sign_out()
        p.wait_card(focus="loginField", passkeyButton=None)
        offers = host.offers
        p.type(PASSWORD)
        p.press("Enter", 13)
        p.wait_card(connectionTitle="Save a passkey on this device?", focus="passkeyButton")
        p.press("Enter", 13)
        p.wait_desktop(offers + 1)
        expect(len(host.passkeys) == 1, "The RS256 passkey was not saved", host.passkeys)
        sign_out()
        p.wait_card(focus="passkeyButton")
        offers = host.offers
        p.click("#passkeyButton")
        p.wait_desktop(offers + 1)
        expect(len(host.cookies) == 1, "Signing in with the RS256 passkey failed", host.cookies)
