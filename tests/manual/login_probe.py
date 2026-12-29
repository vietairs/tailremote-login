#!/usr/bin/env python3
"""Try real browsers, devices and apps against made-up login routes, and log what they send.

This is not a TailRemote host. It shows no screen, and its password and code are made up: never
type a real password. It changes no Tailscale setting.

  python3 tests/manual/login_probe.py
      Open http://localhost:7455 on this computer.

  python3 tests/manual/login_probe.py --origin https://NAME.TAILNET.ts.net:7455
      For passkeys on other devices. Point an HTTPS port at the probe by hand first, and remove
      that entry by hand afterwards:
          tailscale serve --bg --https=7455 http://127.0.0.1:7455
          tailscale serve --https=7455 off

  python3 tests/manual/login_probe.py --bind 0.0.0.0
      For the apps on the local network, over plain HTTP.

With --save FILE the passkey replies are added to a JSON file. To check them, put it at
tests/vectors/device-replies.json, run tests/vectors/make-login-vectors.py --header and then the
login tests. The file names your computer and tailnet: do not publish it.
Use test passkeys only, and delete them from the devices afterwards.
"""

import argparse
import base64
import hashlib
import json
import secrets
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

MAX_BODY = 64 * 1024

PAGE = """<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="apple-mobile-web-app-capable" content="yes">
<title>TailRemote login probe</title>
<style>
body { background: #0b0d12; color: #e8eaf0; font: 16px system-ui; max-width: 380px; margin: 40px auto; padding: 0 16px; }
input, button { box-sizing: border-box; width: 100%; min-height: 44px; margin: 6px 0; font: inherit; border-radius: 12px; border: 1px solid #39404f; padding: 0 12px; }
input { background: #151924; color: inherit; }
button { background: #2f6bff; color: #fff; border: 0; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; background: #151924; padding: 12px; border-radius: 12px; }
</style>
<h1>Login probe</h1>
<p>This is a test page. Never type a real password.</p>
<label>Device name for the log <input id="device" placeholder="iPhone 17, iOS 26, Safari"></label>
<button id="save">Create a test passkey</button>
<button id="use">Use a passkey</button>
<form id="form"><input id="token" autocomplete="off" placeholder="Made-up password or code"><button>Sign in</button></form>
<pre id="log" role="status">Ready.</pre>
<script>
const $ = id => document.getElementById(id);
const show = text => { $('log').textContent = text; };
const encode = data => btoa(String.fromCharCode(...new Uint8Array(data || []))).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
const decode = text => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
async function post(path, body) {
  const reply = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  return { status: reply.status, ...(await reply.json()) };
}
async function run(work) {
  show('Working…');
  try { show(JSON.stringify(await work(), null, 2)); }
  catch (error) {
    show(error.name + ': ' + error.message);
    post('/probe/log', { device: $('device').value, error: error.name, message: error.message }).catch(() => {});
  }
}
$('save').onclick = () => run(async () => {
  const options = await post('/api/auth/passkeys/options', {});
  options.challenge = decode(options.challenge);
  options.user.id = decode(options.user.id);
  const made = await navigator.credentials.create({ publicKey: options });
  return post('/api/auth/passkeys', {
    device: $('device').value, id: made.id, publicKey: encode(made.response.getPublicKey()),
    algorithm: made.response.getPublicKeyAlgorithm(), clientDataJSON: encode(made.response.clientDataJSON),
    authenticatorData: encode(made.response.getAuthenticatorData()), name: $('device').value });
});
$('use').onclick = () => run(async () => {
  const options = await post('/api/auth/passkey/options', {});
  options.challenge = decode(options.challenge);
  const used = await navigator.credentials.get({ publicKey: options });
  return post('/api/auth/passkey', {
    device: $('device').value, id: used.id, clientDataJSON: encode(used.response.clientDataJSON),
    authenticatorData: encode(used.response.authenticatorData), signature: encode(used.response.signature),
    userHandle: used.response.userHandle ? encode(used.response.userHandle) : null });
});
$('form').onsubmit = event => { event.preventDefault(); run(() => post('/api/auth', { token: $('token').value })); };
post('/probe/log', {
  opened: location.pathname + location.hash, secure: window.isSecureContext, passkeys: !!window.PublicKeyCredential,
  homeScreen: navigator.standalone === true || matchMedia('(display-mode: standalone)').matches }).catch(() => {});
</script>
</html>
"""


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text):
    if not isinstance(text, str):
        raise ValueError("a base64url text is missing")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class Probe:
    """Everything the request handlers share."""

    def __init__(self, options):
        self.options = options
        self.origin = options.origin
        self.name = urlsplit(options.origin).hostname
        self.secure = options.origin.startswith("https://")
        self.cookie = "__Host-tr_session" if self.secure else "tr_session"
        self.session = b64(secrets.token_bytes(32))
        self.user = secrets.token_bytes(16)
        self.challenges = {}
        self.lock = threading.Lock()

    def log(self, event, **details):
        # JSON text, so that nothing a client sends can control the terminal.
        with self.lock:
            print(time.strftime("%H:%M:%S"), event, json.dumps(details), flush=True)

    def challenge(self, kind):
        value = secrets.token_bytes(32)
        with self.lock:
            self.challenges[b64(value)] = kind
        return b64(value)

    def set_cookie(self):
        return (f"{self.cookie}={self.session}; Path=/; Max-Age=86400; HttpOnly; SameSite=Strict"
                + ("; Secure" if self.secure else ""))

    def check_reply(self, kind, body):
        """Runs every check but the signature, which the login tests do on the saved reply."""
        client_data, auth = unb64(body.get("clientDataJSON")), unb64(body.get("authenticatorData"))
        client = json.loads(client_data)
        with self.lock:
            known = self.challenges.pop(client.get("challenge"), None)
        flags = auth[32] if len(auth) >= 37 else 0
        checks = {
            "type": client.get("type") == ("webauthn.create" if kind == "save" else "webauthn.get"),
            "challenge": known == kind,
            "origin": client.get("origin") == self.origin,
            "domain": auth[:32] == hashlib.sha256(self.name.encode()).digest(),
            "present": bool(flags & 1),
            "verified": bool(flags & 4),
        }
        self.log("PASSKEY " + kind, device=body.get("device"), checks=checks,
                 crossOrigin=client.get("crossOrigin", "missing"), topOrigin=client.get("topOrigin", "missing"),
                 userHandle="sent" if body.get("userHandle") else "missing", algorithm=body.get("algorithm"),
                 counter=int.from_bytes(auth[33:37], "big"), flags=flags)
        reply = {"device": body.get("device") or "unnamed device", "kind": kind, "origin": self.origin,
                 "challenge": client.get("challenge"), **{k: body.get(k) for k in (
                     ("id", "publicKey", "algorithm", "clientDataJSON", "authenticatorData") if kind == "save"
                     else ("id", "clientDataJSON", "authenticatorData", "signature", "userHandle"))}}
        if kind == "save":
            reply["user"] = b64(self.user)
        self.log("REPLY", **reply)
        if self.options.save and all(checks.values()):
            with self.lock:
                rows = json.loads(self.options.save.read_text()) if self.options.save.exists() else []
                self.options.save.write_text(json.dumps([*rows, reply], indent=1) + "\n")
        return checks


class Handler(BaseHTTPRequestHandler):
    probe = None
    protocol_version = "HTTP/1.1"
    timeout = 30

    def log_message(self, *_):
        pass

    def send(self, status, body, kind="application/json", headers=()):
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(status)
        for name, value in (("Content-Type", kind), ("Content-Length", str(len(data))), ("Cache-Control", "no-store"),
                            ("X-Frame-Options", "DENY"), *headers):
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def signed_in(self):
        cookies = [part.strip().partition("=") for part in self.headers.get("Cookie", "").split(";")]
        return any(name == self.probe.cookie and secrets.compare_digest(value.encode(), self.probe.session.encode())
                   for name, _, value in cookies)

    def handle_request(self):
        path = urlsplit(self.path).path
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY or self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            return self.send(HTTPStatus.BAD_REQUEST, {"error": "Bad request."})
        raw = self.rfile.read(length)
        self.probe.log(self.command, path=self.path, agent=self.headers.get("User-Agent"),
                       origin=self.headers.get("Origin"), cookie=self.headers.get("Cookie"),
                       ourCookie=self.signed_in(), forwardedFor=self.headers.get("X-Forwarded-For"),
                       # Somebody may type a real password by mistake.
                       body="hidden" if path == "/api/auth" else raw[:300].decode(errors="replace"))
        try:
            body = json.loads(raw or b"{}")
            if not isinstance(body, dict):
                raise ValueError("not an object")
            return self.route(path, body)
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            self.probe.log("BAD BODY", error=str(error))
            return self.send(HTTPStatus.BAD_REQUEST, {"error": "Bad request body."})

    do_GET = do_HEAD = do_POST = do_DELETE = handle_request

    def route(self, path, body):
        probe, post = self.probe, self.command == "POST"
        accepted = (probe.options.code, probe.options.password)
        if post and path == "/probe/log":
            return self.send(200, {"ok": True})
        if post and path == "/api/auth":
            token = str(body.get("token", "")).strip()
            probe.log("TYPED", characters=len(token), expected=token in accepted, fields=sorted(body))
            if token not in accepted:
                return self.send(401, {"error": "Incorrect passcode.", "code": "login-wrong", "authRequired": True})
            return self.send(200, {"ok": True}, headers=[("Set-Cookie", probe.set_cookie())])
        if path.startswith(("/T/", "/t/")):
            headers = [("Location", "/")]
            if path[3:] == probe.options.code:
                headers.append(("Set-Cookie", probe.set_cookie()))
            return self.send(302, "", "text/plain", headers)
        if path == "/api/auth/state":
            return self.send(200, {"login": True, "damaged": False, "signedIn": self.signed_in(), "recent": self.signed_in(),
                                   "listener": "tailscale" if probe.secure else "direct",
                                   "methods": ["passkey", "password", "code"] if probe.secure else ["code", "password"],
                                   "passkeys": probe.secure, "passkeyOldName": False})
        if post and path == "/api/auth/passkeys/options":
            algorithms = [-7, -257] if probe.options.rs256 else [-7]
            return self.send(200, {
                "challenge": probe.challenge("save"), "rp": {"id": probe.name, "name": "TailRemote login probe"},
                "user": {"id": b64(probe.user), "name": "login-probe", "displayName": "TailRemote login probe"},
                "pubKeyCredParams": [{"type": "public-key", "alg": a} for a in algorithms],
                "authenticatorSelection": {"residentKey": "required", "requireResidentKey": True,
                                           "userVerification": "required"},
                "attestation": "none", "timeout": 300000})
        if post and path == "/api/auth/passkey/options":
            return self.send(200, {"challenge": probe.challenge("use"), "rpId": probe.name, "timeout": 300000,
                                   "userVerification": "required"})
        if post and path in ("/api/auth/passkeys", "/api/auth/passkey"):
            checks = probe.check_reply("save" if path.endswith("s") else "use", body)
            return self.send(200, {"ok": all(checks.values()), "checks": checks})
        if path.startswith("/api/"):
            if not self.signed_in():
                return self.send(401, {"error": "Authentication required.", "authRequired": True})
            return self.send(200, {"name": "Login probe", "platform": "macos", "displays": [], "codecs": [], "sessions": []})
        if self.command in ("GET", "HEAD") and (path == "/" or path.startswith("/display/")):
            return self.send(200, PAGE, "text/html; charset=utf-8")
        return self.send(404, {"error": "Not found."})


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--origin", help="the address that the browser shows (default: http://localhost:PORT)")
    parser.add_argument("--bind", default="127.0.0.1", help="address to listen on (default: this computer only)")
    parser.add_argument("--port", type=int, default=7455)
    parser.add_argument("--rs256", action="store_true", help="offer RS256 besides ES256 for a new passkey")
    parser.add_argument("--save", type=Path, metavar="FILE", help="add each good passkey reply to this JSON file")
    parser.add_argument("--code", default="K0M1N2", help="made-up sign-in code")
    parser.add_argument("--password", default="made-up probe password", help="made-up password")
    options = parser.parse_args()
    options.origin = (options.origin or f"http://localhost:{options.port}").rstrip("/").lower()
    parts = urlsplit(options.origin)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.path:
        parser.error("--origin must look like https://NAME.TAILNET.ts.net:7455")

    Handler.probe = Probe(options)
    server = ThreadingHTTPServer((options.bind, options.port), Handler)
    server.daemon_threads = True
    print(f"Listening on {options.bind}:{options.port}. Open {options.origin}")
    print(f"Made-up code: {options.code}   Made-up password: {options.password}")
    print(f"Code link: {options.origin}/#code={options.code}   Older form: {options.origin}/T/{options.code}")
    print("Press Control-C to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
