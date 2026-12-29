"""Mock host with a login, for the sign-in checks of web_smoke.py."""

from __future__ import annotations

import base64
import contextlib
import functools
import hashlib
import http.server
import json
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Iterator

from .web_harness import Diagnostics, SmokeHTTPHandler, close_cdp_target

PASSWORD = "correct horse battery"
CODE = "7K3M9Q"
ACCOUNT_PASSWORD = "account password"
NOW = 1_766_570_000
# The public keys that a host accepts have exactly these bytes around their numbers.
ES256_START = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
RS256_START = bytes.fromhex("30820122300d06092a864886f70d01010105000382010f003082010a0282010100")
RS256_END = bytes.fromhex("0203010001")


def decode(text: str) -> bytes:
    if "=" in text or "+" in text or "/" in text:
        raise ValueError(f"Not base64url without padding: {text!r}")
    return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)


def encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


class LoginHost:
    """What the mock host knows. A check changes the fields between steps."""

    def __init__(self, listener: str = "tailscale") -> None:
        self.listener = listener
        self.login = True
        self.has_state_route = True
        self.damaged = False
        self.old_name = False
        self.recent = True
        self.code: str | None = CODE
        self.next_error: tuple[int, dict[str, Any]] | None = None
        self.cookies: set[str] = set()
        self.passkeys: list[dict[str, Any]] = []
        self.algorithms = [-7, -257]
        self.challenge = ""
        self.typed: list[str] = []
        self.offers = 0
        self.deleted: list[str] = []
        self.uploads = 0
        self.refused: list[str] = []
        self.update: dict[str, Any] | None = None
        self.status_extra: dict[str, Any] = {}
        self.away = False
        self.state_down = False
        self.state_reads = 0
        self.slow: dict[str, float] = {}
        self.unlocks: list[str] = []
        self.origin = ""

    def state(self, signed_in: bool) -> dict[str, Any]:
        if not self.login:
            return {"login": False, "damaged": False, "signedIn": signed_in, "recent": False, "listener": self.listener,
                    "methods": ["accessCode"] if self.listener == "direct" else [], "passkeys": False, "passkeyOldName": False}
        tailscale = self.listener == "tailscale"
        methods = ["password", "code"] if tailscale else ["code", "password"]
        if tailscale and self.passkeys and not self.old_name:
            methods.insert(0, "passkey")
        return {"login": True, "damaged": self.damaged, "signedIn": signed_in, "recent": signed_in and self.recent,
                "listener": self.listener, "methods": [] if self.damaged else methods, "passkeys": tailscale,
                "passkeyOldName": self.old_name}


class LoginHTTPHandler(SmokeHTTPHandler):
    host: LoginHost

    def signed_in(self) -> bool:
        cookies = [part.strip().partition("=")[2] for part in (self.headers.get("Cookie") or "").split(";")]
        return any(value in self.host.cookies for value in cookies)

    def refuse(self, status: int, code: str | None, **extra: Any) -> None:
        payload: dict[str, Any] = {"error": "Text from the host.", **extra}
        if code:
            payload["code"] = code
        if status == 401:
            payload["authRequired"] = True
        self.host.refused.append(f"{self.command} {self.path} {status}")
        self._send_json(payload, status)

    def start_sign_in(self) -> None:
        value = f"cookie-{time.monotonic_ns()}"
        self.host.cookies.add(value)
        body = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Set-Cookie", f"mock_session={value}; HttpOnly; SameSite=Strict; Path=/")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def gate(self) -> bool:
        """True if the request may go on. Otherwise the refusal has been sent."""
        if self.host.damaged:
            self.refuse(503, "login-damaged")
        elif not self.signed_in():
            self.refuse(401, "login-ended" if self.headers.get("Cookie") else None)
        else:
            return True
        return False

    def is_away(self) -> bool:
        """True while the host does not answer, as during an update."""
        if self.host.away:
            self.close_connection = True
        return self.host.away

    def do_GET(self) -> None:
        if self.is_away():
            return
        path = urllib.parse.urlsplit(self.path).path
        if path == "/api/auth/state":
            self.host.state_reads += 1
            if self.host.state_down:
                self.close_connection = True
                return
            if self.host.has_state_route:
                self._send_json(self.host.state(self.signed_in()))
            else:
                self.refuse(404, None)
            return
        if path.startswith("/mock-i18n/"):
            self._send_json(json.loads((Path(__file__).resolve().parents[3] / "web" / "i18n" / Path(path).name).read_text("utf-8")))
            return
        if path.startswith("/api/"):
            if not self.gate():
                return
            if path == "/api/status":
                self._send_json({**self.status_state, **self.host.status_extra, "update": self.host.update})
                return
            if path == "/api/auth/devices":
                self._send_json({
                    "signIns": [
                        {"id": "a1", "name": "Chrome on Mac", "listener": "tailscale", "method": "password", "address": "100.64.0.2",
                         "createdAt": NOW, "lastUsedAt": NOW + 60, "current": True},
                        {"id": "b2", "name": "Safari on iPhone", "listener": "direct", "method": "code", "address": "192.168.1.20",
                         "createdAt": NOW - 86400, "lastUsedAt": NOW - 3600, "current": False},
                    ],
                    "passkeys": [{"id": p["id"], "name": p["name"], "createdAt": NOW, "currentName": True} for p in self.host.passkeys],
                })
                return
        super().do_GET()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if self.is_away():
            return
        path = urllib.parse.urlsplit(self.path).path
        host = self.host
        if path == "/api/files/upload":
            host.uploads += 1
            if self.gate():
                self._send_json({"name": "file.txt", "path": "file.txt"})
            return
        body = json.loads(raw) if raw else {}
        if path == "/api/auth":
            host.typed.append(body["token"])
            time.sleep(host.slow.get(path, 0))
            if host.next_error:
                status, payload = host.next_error
                host.next_error = None
                self.refuse(status, **payload)
            elif not host.has_state_route or not host.login:
                if body["token"] == CODE:
                    self.start_sign_in()
                else:
                    self._send_json({"error": "Incorrect passcode.", "authRequired": True}, 401)
            elif body["token"] == PASSWORD:
                self.start_sign_in()
            elif body["token"] == CODE and host.code:
                host.code = None
                self.start_sign_in()
            elif body["token"] == CODE:
                self.refuse(403, "login-code-expired")
            else:
                self.refuse(401, "login-wrong")
            return
        if path in ("/api/auth/passkey/options", "/api/auth/passkeys/options"):
            save = path.startswith("/api/auth/passkeys")
            if save and not self.gate():
                return
            if save and not host.recent:
                self.refuse(403, "login-recent")
                return
            host.challenge = encode(hashlib.sha256(str(time.monotonic_ns()).encode()).digest())
            options: dict[str, Any] = {"challenge": host.challenge, "timeout": 300000}
            if save:
                options.update({
                    "rp": {"id": "localhost", "name": "smoke-host"},
                    "user": {"id": encode(b"0123456789abcdef"), "name": "smoke-host", "displayName": "smoke-host"},
                    "pubKeyCredParams": [{"type": "public-key", "alg": number} for number in host.algorithms],
                    "excludeCredentials": [{"type": "public-key", "id": p["credential"]} for p in host.passkeys],
                    "authenticatorSelection": {"residentKey": "required", "requireResidentKey": True, "userVerification": "required"},
                    "attestation": "none",
                })
            else:
                options.update({"rpId": "localhost", "userVerification": "required"})
            self._send_json(options)
            return
        if path == "/api/auth/passkey":
            self.check_client(body, "webauthn.get")
            signature = decode(body["signature"])
            if not (signature[0] == 0x30 if host.algorithms[0] == -7 else len(signature) == 256) or decode(body["userHandle"]) != b"0123456789abcdef":
                raise ValueError(f"Bad signature or user ID: {body!r}")
            if any(p["credential"] == body["id"] for p in host.passkeys):
                self.start_sign_in()
            else:
                self.refuse(403, "passkey-unknown")
            return
        if not self.gate():
            return
        if path == "/api/auth/passkeys":
            self.check_client(body, "webauthn.create")
            key = decode(body["publicKey"])
            es256 = len(key) == 91 and key.startswith(ES256_START)
            rs256 = len(key) == 294 and key.startswith(RS256_START) and key.endswith(RS256_END)
            if body["algorithm"] != host.algorithms[0] or not {-7: es256, -257: rs256}[body["algorithm"]]:
                raise ValueError(f"Not the expected public key: {body!r}")
            host.passkeys.append({"id": f"k{len(host.passkeys) + 1}", "credential": body["id"], "name": body["name"]})
            self._send_json({"ok": True})
            return
        if path == "/api/auth/logout":
            host.cookies.clear()
            self._send_json({"ok": True})
            return
        if path == "/api/update/install":
            if host.login and host.listener == "direct":
                self.refuse(403, "tailscale-only")
            elif host.login and not host.recent:
                self.refuse(403, "login-recent")
            else:
                host.update = {**(host.update or {}), "state": "installing"}
                self._send_json({"ok": True, "update": host.update})
            return
        if path == "/api/unlock":
            host.unlocks.append(body["password"])
            if body["password"] == ACCOUNT_PASSWORD:
                host.status_extra = {}
                self._send_json({"ok": True})
            else:
                # A wrong password is not a missing sign-in, so there is no authRequired here.
                host.refused.append(f"POST {path} 401")
                self._send_json({"error": "Incorrect password.", "code": "unlock-incorrect"}, 401)
            return
        if path == "/api/offer":
            host.offers += 1
            self._send_json({"sessionID": "login-1", "sdp": ""})
            return
        self._send_json({"ok": True})

    def do_DELETE(self) -> None:
        if not self.gate():
            return
        time.sleep(self.host.slow.get("DELETE", 0))
        if self.path.startswith("/api/auth/"):
            self.host.deleted.append(self.path)
        kept = self.path.rpartition("/")[2]
        if self.path.startswith("/api/auth/passkeys/"):
            self.host.passkeys = [p for p in self.host.passkeys if p["id"] != kept]
        self._send_json({"ok": True})

    def check_client(self, body: dict[str, Any], kind: str) -> None:
        client = json.loads(decode(body["clientDataJSON"]))
        data = decode(body["authenticatorData"])
        decode(body["id"])
        present_and_verified = data[32] & 0x05 == 0x05
        if (client["type"], client["challenge"], client["origin"]) != (kind, self.host.challenge, self.host.origin) \
                or data[:32] != hashlib.sha256(b"localhost").digest() or not present_and_verified:
            raise ValueError(f"Bad passkey reply: {client!r}")


DISPLAYS = [
    {"id": f"disp-{n}", "name": name, "width": 1440, "height": 900, "pixelWidth": 2880, "pixelHeight": 1800,
     "refreshRate": 60, "primary": n == 1, "isVirtual": False, "canRestore": False}
    for n, name in ((1, "Built-in Display"), (2, "External Display"))
]


class LoginPage:
    """One tab in its own browser context, so cookies and saved choices never leak between checks."""

    def __init__(self, cdp: Any, host: LoginHost, base: str, wait_until: Any, language: str) -> None:
        self.cdp, self.host, self.base, self.wait_until = cdp, host, base, wait_until
        self.context = cdp.call("Target.createBrowserContext")["browserContextId"]
        self.target = cdp.call("Target.createTarget", {"url": "about:blank", "browserContextId": self.context})["targetId"]
        self.sid = cdp.call("Target.attachToTarget", {"targetId": self.target, "flatten": True})["sessionId"]
        for domain in ("Page", "Runtime", "Network"):
            cdp.call(f"{domain}.enable", session_id=self.sid)
        cdp.call("Page.addScriptToEvaluateOnNewDocument",
                 {"source": f"window.__TAILREMOTE_I18N_BASE__ = '{base}/mock-i18n';"}, session_id=self.sid)
        agent = cdp.evaluate("navigator.userAgent", self.sid)
        cdp.call("Emulation.setUserAgentOverride", {"userAgent": agent, "acceptLanguage": language}, session_id=self.sid)

    def open(self, path: str = "/") -> None:
        self.cdp.call("Page.navigate", {"url": self.base + path}, session_id=self.sid)

    def js(self, expression: str) -> Any:
        return self.cdp.evaluate(expression, self.sid, user_gesture=True)

    def click(self, selector: str) -> None:
        node = f"document.querySelector({json.dumps(selector)})"
        self.wait_until(lambda: self.js(f"Boolean({node})"), f"{selector} never appeared")
        self.js(f"{node}.click()")

    def type(self, text: str) -> None:
        self.cdp.call("Input.insertText", {"text": text}, session_id=self.sid)

    def press(self, key: str, code: int, modifiers: int = 0) -> None:
        event = {"key": key, "code": key, "windowsVirtualKeyCode": code, "modifiers": modifiers}
        self.cdp.call("Input.dispatchKeyEvent", {"type": "keyDown", **event, **({"text": "\r"} if key == "Enter" else {})}, session_id=self.sid)
        self.cdp.call("Input.dispatchKeyEvent", {"type": "keyUp", **event}, session_id=self.sid)

    def card(self) -> dict[str, Any]:
        """What a person sees on the card, by element ID."""
        return self.js(
            """(() => {
              const seen = (node) => Boolean(node && node.getClientRects().length && getComputedStyle(node).visibility === 'visible');
              const text = {};
              for (const id of ['connectionTitle', 'connectionSub', 'loginInfo', 'passkeyButton', 'passkeySkip', 'loginLabel',
                'loginWarning', 'loginSubmit', 'loginError', 'loginChange', 'loginLost', 'loginHint', 'reconnect', 'toolbar',
                'unlockWarning', 'unlockSubmit', 'unlockError']) {
                const node = document.getElementById(id);
                if (seen(node)) text[id] = node.innerText.trim().replace(/\\s*\\n\\s*/g, ' | ');
              }
              const field = document.getElementById('loginField');
              return {
                ...text,
                field: seen(field) ? field.type + ' ' + field.autocomplete : null,
                accessCode: seen(document.getElementById('authForm')),
                focus: document.activeElement?.id || '',
                failed: document.getElementById('connection').classList.contains('failed'),
              };
            })()"""
        )

    def wait_card(self, **expected: Any) -> dict[str, Any]:
        """Waits until the card shows the given texts. None means that the element is not shown."""
        found: dict[str, Any] = {}

        def ready() -> bool:
            try:
                found.clear()
                found.update(self.card())
            except RuntimeError:
                return False
            return all(found.get(key) == value for key, value in expected.items())

        self.wait_until(ready, lambda: f"Card never showed {expected!r}; it shows {found!r}")
        return dict(found)

    def wait_desktop(self, offers: int) -> None:
        self.wait_until(lambda: self.host.offers >= offers, lambda: f"No desktop was requested: {self.card()!r}")


@contextlib.contextmanager
def login_page(cdp: Any, web_dir: Path, diag: Diagnostics, wait_until: Any, host: LoginHost, language: str = "en-US",
               name: str = "localhost") -> Iterator[LoginPage]:
    problems: list[str] = []

    class Handler(LoginHTTPHandler):
        status_state = {"name": "secret-host-name", "platform": "macos", "screenRecording": True, "accessibility": True,
                        "virtualDisplays": True, "sameDevice": False, "displays": DISPLAYS, "codecs": ["H264"], "language": "en"}

        def handle_one_request(self) -> None:
            try:
                super().handle_one_request()
            except (ConnectionError, TimeoutError):
                self.close_connection = True
            except Exception as error:  # noqa: BLE001 - shown at the end of the check
                problems.append(repr(error))
                raise

    Handler.host = host
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Handler, directory=str(web_dir)))
    server.handle_error = lambda *_: None  # type: ignore[method-assign]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host.origin = f"http://{name}:{server.server_address[1]}"
    page = LoginPage(cdp, host, host.origin, wait_until, language)
    try:
        yield page
        if problems:
            raise RuntimeError(f"The mock host failed: {problems!r}")
        # Every refused request must be one that the mock host refused on purpose.
        refused = {f"HTTP {line.split()[2]} {host.origin}{line.split()[1]}" for line in host.refused}
        refused |= {f"HTTP 401 {host.origin}/api/auth"}
        with diag.lock:
            diag.http_errors[:] = [line for line in diag.http_errors if line not in refused]
    finally:
        close_cdp_target(cdp, page.target, page.sid)
        cdp.call("Target.disposeBrowserContext", {"browserContextId": page.context})
        server.shutdown()
        server.server_close()
