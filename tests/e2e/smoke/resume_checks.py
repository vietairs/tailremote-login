"""Checks what the viewer does when a person comes back from another app. Invoked from tests/web_smoke.py."""

from __future__ import annotations

import contextlib
import functools
import http.server
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Iterator

from .web_harness import Diagnostics, SmokeHTTPHandler, close_cdp_target, open_cdp_target

FAILED = "Couldn’t connect to the remote desktop."
LOST = "Connection lost."
OTHER_TAB = "This display is active in another tab."


def display(number: int, primary: bool) -> dict[str, Any]:
    return {"id": f"disp-{number}", "name": f"Display {number}", "width": 640, "height": 360, "pixelWidth": 640, "pixelHeight": 360,
            "refreshRate": 60, "primary": primary, "isVirtual": False, "canRestore": False}


# A connection that starts as soon as the answer arrives. A check decides what becomes of it:
# dead = 'frozen' (no new frames), 'empty' (statistics without the video) or 'silent' (statistics never arrive).
# All three still say "connected", as after a phone suspended the page.
PRETEND_PEER = """(() => {
  const later = window.setTimeout.bind(window);
  // Long time limits pass 20 times faster.
  window.setTimeout = (run, ms, ...rest) => later(run, ms >= 8000 ? ms / 20 : ms, ...rest);
  window.peers = [];
  window.failures = [];
  window.titles = [];
  const canvas = document.createElement('canvas');
  canvas.width = 640;
  canvas.height = 360;
  const context = canvas.getContext('2d');
  let drawn = 0;
  setInterval(() => {
    context.fillStyle = `hsl(${drawn++ % 360} 70% 50%)`;
    context.fillRect(0, 0, 640, 360);
  }, 33);
  window.RTCPeerConnection = class extends RTCPeerConnection {
    constructor(...args) {
      super(...args);
      this.state = 'new';
      this.channels = {};
      this.dead = null;
      window.peers.push(this);
    }
    get connectionState() { return this.state; }
    get iceConnectionState() { return this.state; }
    createDataChannel(label) {
      const channel = new EventTarget();
      Object.assign(channel, { readyState: 'connecting', bufferedAmount: 0, send() {}, close() { this.readyState = 'closed'; } });
      this.channels[label] = channel;
      return channel;
    }
    async setRemoteDescription() {
      this.state = 'connected';
      this.start = performance.now();
      this.ontrack?.({ track: canvas.captureStream(30).getVideoTracks()[0], receiver: {} });
      this.onconnectionstatechange?.();
      for (const channel of Object.values(this.channels)) {
        channel.readyState = 'open';
        channel.dispatchEvent(new Event('open'));
      }
    }
    getStats() {
      if (this.dead === 'silent') return new Promise(() => {});
      if (this.dead === 'empty') return Promise.resolve(new Map());
      const framesDecoded = Math.floor(((this.dead ? this.diedAt : performance.now()) - this.start) / 33);
      return Promise.resolve(new Map([['video', { type: 'inbound-rtp', kind: 'video', framesDecoded, packetsReceived: framesDecoded }]]));
    }
    die(how) { this.dead = how; this.diedAt = performance.now(); }
    close() { this.state = 'closed'; super.close(); }
  };
  let visibility = 'visible';
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => visibility });
  window.see = (value) => { visibility = value; document.dispatchEvent(new Event('visibilitychange')); };
  window.leave = () => { window.see('hidden'); window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })); };
  window.pageShown = () => window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true }));
  document.addEventListener('DOMContentLoaded', () => {
    const card = document.getElementById('connection');
    new MutationObserver(() => {
      const title = document.getElementById('connectionTitle').textContent;
      if (!card.hidden && window.titles.at(-1) !== title) window.titles.push(title);
      if (!card.hidden && card.classList.contains('failed')) window.failures.push(title);
    }).observe(card, { attributes: true, attributeFilter: ['hidden', 'class'], subtree: true, childList: true });
  });
})()"""


class ResumeHost:
    """What the pretend computer does. A check changes the fields between steps."""

    def __init__(self) -> None:
        self.network = "up"  # "down" closes every request without an answer, "hang" never answers, "slow" answers late
        self.displays = [display(1, True), display(2, False)]
        self.status: dict[str, Any] = {}
        self.status_refusal: tuple[int, dict[str, Any]] | None = None
        self.offer_refusal: tuple[int, dict[str, Any]] | None = None
        self.offer_network = "up"
        self.offers: list[str] = []
        self.status_reads = 0
        self.closing = threading.Event()


class ResumeHTTPHandler(SmokeHTTPHandler):
    host: ResumeHost

    def handle_one_request(self) -> None:
        try:
            super().handle_one_request()
        except (ConnectionError, TimeoutError):
            self.close_connection = True

    def reachable(self, network: str) -> bool:
        if network == "hang":
            self.host.closing.wait(30)
        if network == "slow":
            time.sleep(0.3)
        answers = network in ("up", "slow")
        if not answers:
            self.close_connection = True
        return answers

    def do_GET(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if path == "/api/status":
            self.host.status_reads += 1
        if path.startswith("/api/") and not self.reachable(self.host.network):
            return
        if path == "/api/status":
            if self.host.status_refusal:
                status, payload = self.host.status_refusal
                self._send_json(payload, status)
            else:
                self._send_json({"name": "resume-host", "platform": "macos", "screenRecording": True, "accessibility": True,
                                 "virtualDisplays": True, "sameDevice": False, "codecs": ["H264"], "language": "en",
                                 "update": None, "displays": self.host.displays, **self.host.status})
            return
        if path == "/api/auth/state":
            self._send_json({"login": False})
            return
        super().do_GET()

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if urllib.parse.urlsplit(self.path).path != "/api/offer":
            if self.reachable(self.host.network):
                self._send_json({"ok": True})
            return
        wanted = next((d["id"] for d in (display(1, True), display(2, False)) if f'"displayID":"{d["id"]}"' in body), "")
        self.host.offers.append(wanted)
        if not self.reachable(self.host.network) or not self.reachable(self.host.offer_network):
            return
        if self.host.offer_refusal:
            status, payload = self.host.offer_refusal
            self._send_json(payload, status)
        elif all(d["id"] != wanted for d in self.host.displays):
            self._send_json({"error": "This display is unavailable."}, 404)
        else:
            self._send_json({"sessionID": f"resume-{len(self.host.offers)}", "sdp": "pretend"})


class ResumePage:
    def __init__(self, cdp: Any, sid: str, host: ResumeHost, base: str, wait_until: Any) -> None:
        self.cdp, self.sid, self.host, self.base, self.wait_until = cdp, sid, host, base, wait_until
        self.visits = 0

    def js(self, expression: str) -> Any:
        return self.cdp.evaluate(expression, self.sid)

    def open(self) -> None:
        self.visits += 1
        self.cdp.call("Page.navigate", {"url": f"{self.base}/?visit={self.visits}"}, session_id=self.sid)
        self.wait_until(lambda: self.js(f"document.readyState === 'complete' && location.search === '?visit={self.visits}'"),
                        "The page never loaded")
        self.wait_picture("The first connection never showed a picture")

    def seen(self) -> dict[str, Any]:
        return self.js("""(() => {
          const card = document.getElementById('connection');
          const video = document.getElementById('screen');
          return {
            title: card.hidden ? null : document.getElementById('connectionTitle').textContent,
            failed: !card.hidden && card.classList.contains('failed'),
            reconnect: !card.hidden && !document.getElementById('reconnect').hidden,
            accessCode: !card.hidden && !document.getElementById('authForm').hidden,
            peers: window.peers?.length, state: window.peers?.at(-1)?.state, dead: window.peers?.at(-1)?.dead,
            picture: Boolean(card.hidden && video.srcObject && video.videoWidth && !video.paused),
            failures: window.failures, titles: window.titles,
          };
        })()""")

    def wait_picture(self, message: str, timeout: float = 10.0) -> None:
        found: dict[str, Any] = {}

        def ready() -> bool:
            found.clear()
            found.update(self.seen() or {})
            return bool(found.get("picture") and found["state"] == "connected" and not found["dead"])

        self.wait_until(ready, lambda: f"{message}: {found!r}, offers {self.host.offers!r}, status {self.host.status_reads}", timeout)

    def wait_card(self, message: str, timeout: float = 10.0, **expected: Any) -> None:
        found: dict[str, Any] = {}

        def ready() -> bool:
            found.clear()
            found.update(self.seen())
            return all(found[key] == value for key, value in expected.items())

        self.wait_until(ready, lambda: f"{message}: {found!r}", timeout)

    def leave(self) -> None:
        self.js("window.failures.length = window.titles.length = 0; window.leave()")

    def claim_in_other_tab(self, display_id: str) -> None:
        self.js("new BroadcastChannel('tailremote.sessions').postMessage({ type: 'claim', tabId: 'other', displayId: '%s' })" % display_id)

    def expect_no_failure(self) -> None:
        failures = self.js("window.failures")
        if failures:
            raise RuntimeError(f"The viewer gave up while it could still connect: {failures!r}")

    def expect_rest(self, message: str, seconds: float = 0.6) -> None:
        """Nothing may ask the computer again by itself."""
        before = (len(self.host.offers), self.host.status_reads, self.seen()["title"])
        time.sleep(seconds)
        after = (len(self.host.offers), self.host.status_reads, self.seen()["title"])
        if before != after:
            raise RuntimeError(f"{message}: {before!r} became {after!r}")


def back_with_page_shown(p: ResumePage) -> None:
    p.js("window.see('visible'); window.pageShown()")


def back_in_other_order(p: ResumePage) -> None:
    p.js("window.pageShown(); window.see('visible')")


def back_without_page_shown(p: ResumePage) -> None:
    p.js("window.see('visible')")


def check_network_needs_some_seconds(p: ResumePage, back: Callable[[ResumePage], None]) -> None:
    p.open()
    p.leave()
    p.host.network = "down"
    back(p)
    time.sleep(2.5)
    seen = p.seen()
    if seen["failed"] or not seen["title"]:
        raise RuntimeError(f"The card does not say that the viewer connects: {seen!r}")
    p.host.network = "up"
    p.wait_picture("The viewer did not come back by itself")
    p.expect_no_failure()


def check_computer_is_not_ready(p: ResumePage) -> None:
    p.open()
    p.leave()
    p.host.status_refusal = (502, {})
    back_with_page_shown(p)
    p.wait_until(lambda: p.host.status_reads >= 4, lambda: f"The viewer did not try again: {p.seen()!r}")
    p.host.status_refusal = None
    p.wait_picture("The viewer did not come back by itself")
    p.expect_no_failure()


def check_status_never_answers(p: ResumePage) -> None:
    p.open()
    p.leave()
    p.host.network = "hang"
    back_with_page_shown(p)
    p.wait_until(lambda: (p.seen()["title"] or "").startswith("Connecting"), lambda: f"The card does not say that the viewer connects: {p.seen()!r}")
    p.host.network = "up"
    p.wait_picture("A request without an answer stopped the viewer")
    p.expect_no_failure()


def check_offer_never_answers(p: ResumePage) -> None:
    p.open()
    p.leave()
    p.host.offer_network = "hang"
    offers = len(p.host.offers)
    back_with_page_shown(p)
    p.wait_until(lambda: len(p.host.offers) > offers, "No offer was sent")
    time.sleep(0.3)
    p.host.offer_network = "up"
    p.wait_picture("An offer without an answer stopped the viewer")
    p.expect_no_failure()


def check_display_is_gone(p: ResumePage) -> None:
    p.open()
    p.leave()
    p.host.displays = [display(2, True)]
    offers = len(p.host.offers)
    back_without_page_shown(p)
    p.wait_picture("The viewer did not go on with the display that is left")
    p.expect_no_failure()
    if p.host.offers[-1] != "disp-2" or len(p.host.offers) - offers > 3:
        raise RuntimeError(f"Wrong offers after a display is gone: {p.host.offers!r}")


def check_no_display_is_left(p: ResumePage) -> None:
    p.open()
    p.leave()
    p.host.displays = []
    back_without_page_shown(p)
    p.wait_card("The card does not say that no display is left", title="No display connected on this device.", failed=True)
    p.js("window.see('hidden'); window.see('visible')")
    p.expect_rest("The viewer asks again although no display is left")


def check_another_device_took_over(p: ResumePage, status: str) -> None:
    """A computer also answers 404 if another device connected while it worked on the offer. The display is still there then."""
    p.open()
    p.leave()
    p.host.offer_refusal = (404, {"error": "Session closed"})
    offers = len(p.host.offers)
    back_without_page_shown(p)
    p.wait_until(lambda: len(p.host.offers) > offers, "No offer was sent")
    p.host.network = status
    p.host.offer_refusal = None
    if status == "down":
        reads = p.host.status_reads
        p.wait_until(lambda: p.host.status_reads >= reads + 2, lambda: f"The viewer did not ask for the status again: {p.seen()!r}")
        p.host.network = "up"
    p.wait_card("Wrong card after another device took over", title=FAILED, failed=True, reconnect=True)
    p.js("window.see('hidden'); window.see('visible'); window.dispatchEvent(new Event('online'))")
    p.expect_rest("The viewer asks again after another device took over", 1.5)
    if len(p.host.offers) != offers + 1:
        raise RuntimeError(f"The viewer took the computer back from the other device: {p.host.offers!r}")
    p.js("document.getElementById('reconnect').click()")
    p.wait_picture("Reconnect did not work after another device took over")


def start_retries(p: ResumePage, request: str) -> None:
    p.open()
    p.leave()
    if request == "status":
        p.host.network = "down"
        back_with_page_shown(p)
        p.wait_until(lambda: p.host.status_reads >= 3, lambda: f"The viewer did not try again: {p.seen()!r}")
    else:
        p.host.offer_network = "down"
        offers = len(p.host.offers)
        back_without_page_shown(p)
        p.wait_until(lambda: len(p.host.offers) >= offers + 2, lambda: f"The viewer did not try again: {p.seen()!r}")


def check_hidden_page_waits(p: ResumePage, request: str) -> None:
    start_retries(p, request)
    time.sleep(0.2)
    p.js("window.see('hidden')")
    p.host.network = p.host.offer_network = "up"
    p.expect_rest("A hidden page connects", 2.5)
    p.js("window.see('visible')")
    p.wait_picture("The viewer did not go on when the page was visible again")
    p.expect_no_failure()


def check_other_tab_claims(p: ResumePage, request: str) -> None:
    start_retries(p, request)
    time.sleep(0.2)
    p.claim_in_other_tab("disp-1")
    p.wait_card("Wrong card after another tab took over", title=OTHER_TAB, failed=True, reconnect=True)
    p.host.network = p.host.offer_network = "up"
    p.js("window.see('hidden'); window.see('visible')")
    p.expect_rest("The viewer took the display back from the other tab", 2.5)


def check_other_tab_claims_during_status(p: ResumePage) -> None:
    start_retries(p, "status")
    p.host.network = "slow"
    reads = p.host.status_reads
    p.wait_until(lambda: p.host.status_reads > reads, "The viewer did not try again")
    p.claim_in_other_tab("disp-1")
    p.wait_card("Wrong card after another tab took over", title=OTHER_TAB, failed=True, reconnect=True)
    p.expect_rest("An open status request took the display back from the other tab", 1.0)


def check_other_tab_claims_other_display(p: ResumePage) -> None:
    start_retries(p, "status")
    p.claim_in_other_tab("disp-2")
    time.sleep(0.2)
    p.host.network = "up"
    p.wait_picture("Another display in another tab stopped the viewer")
    p.expect_no_failure()


def check_dead_connection(p: ResumePage, how: str) -> None:
    p.open()
    p.js("window.see('hidden')")
    p.js(f"window.peers.at(-1).die('{how}')")
    p.js("window.see('visible')")
    p.wait_picture(f"A dead connection ({how}) stayed")
    p.expect_no_failure()


def check_healthy_connection_stays(p: ResumePage) -> None:
    p.open()
    p.js("window.see('hidden')")
    p.js("window.see('visible')")
    time.sleep(3.5)
    p.wait_picture("The picture did not come back")
    if p.seen()["peers"] != 1:
        raise RuntimeError(f"A healthy connection was replaced: {p.seen()!r}")


def check_limit_and_later_return(p: ResumePage, event: str) -> None:
    p.open()
    p.leave()
    p.host.network = "down"
    back_with_page_shown(p)
    p.wait_until(lambda: p.host.status_reads >= 3, lambda: f"The viewer did not try again: {p.seen()!r}")
    p.js("(() => { const now = Date.now.bind(Date); Date.now = () => now() + 121000; })()")
    p.wait_card("The viewer never stops", title=FAILED, failed=True, reconnect=True)
    p.expect_rest("The viewer goes on after the limit", 2.5)
    p.host.network = "up"
    if event == "reconnect":
        p.js("document.getElementById('reconnect').click()")
    elif event == "online":
        p.js("window.dispatchEvent(new Event('online'))")
    else:
        p.js("window.see('hidden'); window.see('visible')")
    p.wait_picture(f"The viewer did not connect again after {event}")


def check_time_away_does_not_count(p: ResumePage) -> None:
    """A try that was open while the phone slept fails after the return. The full time must be left then."""
    p.open()
    p.js("window.failures.length = 0")
    p.host.offer_network = "hang"
    p.js("window.peers.at(-1).state = 'failed'; window.peers.at(-1).onconnectionstatechange()")
    p.wait_until(lambda: len(p.host.offers) == 2, "No offer was sent")
    p.js("window.see('hidden'); (() => { const now = Date.now.bind(Date); Date.now = () => now() + 600000; })(); window.see('visible')")
    p.host.offer_network = "down"
    p.host.closing.set()
    time.sleep(1)
    p.host.offer_network = "up"
    p.wait_picture("The viewer did not come back by itself")
    p.expect_no_failure()


def check_left_while_loading(p: ResumePage) -> None:
    p.open()
    p.leave()
    p.host.network = "hang"
    back_with_page_shown(p)
    time.sleep(0.1)
    p.js("window.leave()")
    p.host.network = "up"
    back_without_page_shown(p)
    p.wait_picture("Leaving while the viewer connects stopped it")
    p.expect_no_failure()


def check_display_change_without_network(p: ResumePage) -> None:
    p.open()
    p.host.network = "down"
    p.js("window.peers.at(-1).channels.input.onmessage({ data: 'display-configuration-changed' })")
    time.sleep(1)
    p.host.network = "up"
    p.wait_picture("The viewer did not come back by itself")
    p.expect_no_failure()


def check_ends_that_stay(p: ResumePage) -> None:
    """After these answers, only the person can go on. Coming back again must not ask the computer."""
    status = {
        "locked": ({"sessionLocked": True, "canUnlock": False}, "The host is locked. Unlock it on the host, then reconnect."),
        "same device": ({"sameDevice": True}, "This is your own desktop. Choose another desktop from the TailRemote menu."),
        "no permission": ({"screenRecording": False}, "Enable Screen Recording on the host to view its desktop."),
    }
    for name, (answer, title) in status.items():
        p.host.status = {}
        p.open()
        p.leave()
        p.host.status = answer
        back_with_page_shown(p)
        p.wait_card(f"Wrong card for {name}", title=title, failed=True)
        p.js("window.see('hidden'); window.see('visible'); window.dispatchEvent(new Event('online'))")
        p.expect_rest(f"The viewer asks again by itself: {name}")
    p.host.status = {}

    offer = {
        "too many": ((429, {"error": "Host session limit reached"}), FAILED),
        "bad offer": ((400, {"error": "SDP offer negotiation failed"}), FAILED),
        "reverse control": ((409, {"code": "reverse-control", "error": "The other desktop is controlling this one."}),
                            "resume-host is controlling this device. Switching will disconnect its remote desktop sessions with this device."),
        "locked": ((409, {"code": "session-locked", "error": "Locked"}), "The host is locked. Unlock it on the host, then reconnect."),
    }
    for name, (refusal, title) in offer.items():
        p.host.offer_refusal = None
        p.open()
        p.leave()
        p.host.offer_refusal = refusal
        back_with_page_shown(p)
        p.wait_card(f"Wrong card for {name}", title=title, failed=True)
        p.js("window.see('hidden'); window.see('visible'); window.dispatchEvent(new Event('online'))")
        p.expect_rest(f"The viewer asks again by itself: {name}")
    p.host.offer_refusal = None

    for name, refusal in {"sign-in": (401, {"authRequired": True}), "too many status requests": (429, {"error": "Too many", "retryAfter": 60})}.items():
        p.host.status_refusal = None
        p.open()
        p.leave()
        p.host.status_refusal = refusal
        back_with_page_shown(p)
        p.wait_card(f"Wrong card for {name}", accessCode=name == "sign-in", failed=name != "sign-in")
        p.js("window.see('hidden'); window.see('visible'); window.dispatchEvent(new Event('online'))")
        p.expect_rest(f"The viewer asks again by itself: {name}")
    p.host.status_refusal = None

    p.open()
    p.js("window.peers.at(-1).channels.input.onmessage({ data: 'session-replaced' })")
    p.wait_card("Wrong card after another device took over", title=LOST, failed=True)
    p.js("window.see('hidden'); window.see('visible'); window.dispatchEvent(new Event('online'))")
    p.expect_rest("The viewer took the computer back from the other device")


CHECKS: dict[str, Callable[[ResumePage], None]] = {
    "network down, visible then shown": lambda p: check_network_needs_some_seconds(p, back_with_page_shown),
    "network down, shown then visible": lambda p: check_network_needs_some_seconds(p, back_in_other_order),
    "network down, visible only": lambda p: check_network_needs_some_seconds(p, back_without_page_shown),
    "computer is not ready": check_computer_is_not_ready,
    "status never answers": check_status_never_answers,
    "offer never answers": check_offer_never_answers,
    "display is gone": check_display_is_gone,
    "no display is left": check_no_display_is_left,
    "another device took over": lambda p: check_another_device_took_over(p, "up"),
    "another device took over, status fails first": lambda p: check_another_device_took_over(p, "down"),
    "hidden page, status retry": lambda p: check_hidden_page_waits(p, "status"),
    "hidden page, offer retry": lambda p: check_hidden_page_waits(p, "offer"),
    "another tab, status retry": lambda p: check_other_tab_claims(p, "status"),
    "another tab, offer retry": lambda p: check_other_tab_claims(p, "offer"),
    "another tab, open status": check_other_tab_claims_during_status,
    "another tab, other display": check_other_tab_claims_other_display,
    "dead connection, frozen": lambda p: check_dead_connection(p, "frozen"),
    "dead connection, empty": lambda p: check_dead_connection(p, "empty"),
    "dead connection, silent": lambda p: check_dead_connection(p, "silent"),
    "healthy connection": check_healthy_connection_stays,
    "limit, then visible": lambda p: check_limit_and_later_return(p, "visible"),
    "limit, then online": lambda p: check_limit_and_later_return(p, "online"),
    "limit, then Reconnect": lambda p: check_limit_and_later_return(p, "reconnect"),
    "time away": check_time_away_does_not_count,
    "left while loading": check_left_while_loading,
    "display change without network": check_display_change_without_network,
    "ends that stay": check_ends_that_stay,
}


@contextlib.contextmanager
def resume_page(cdp: Any, web_dir: Path, diag: Diagnostics, wait_until: Any) -> Iterator[ResumePage]:
    host = ResumeHost()
    handler = type("BoundResumeHandler", (ResumeHTTPHandler,), {"host": host})
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(handler, directory=str(web_dir)))
    server.handle_error = lambda *_: None  # type: ignore[method-assign]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    target, sid = open_cdp_target(cdp)
    cdp.call("Page.addScriptToEvaluateOnNewDocument", {"source": PRETEND_PEER}, session_id=sid)
    try:
        yield ResumePage(cdp, sid, host, base, wait_until)
        # The host refuses these on purpose.
        with diag.lock:
            diag.http_errors[:] = [line for line in diag.http_errors if not line.endswith((f"{base}/api/status", f"{base}/api/offer"))]
    finally:
        host.closing.set()
        close_cdp_target(cdp, target, sid)
        server.shutdown()
        server.server_close()


def run_resume_checks(cdp: Any, web_dir: Path, diag: Diagnostics, wait_until: Any) -> None:
    for name, check in CHECKS.items():
        try:
            with resume_page(cdp, web_dir, diag, wait_until) as page:
                check(page)
        except Exception as error:
            raise RuntimeError(f"Coming back to the viewer: {name}: {error}") from error
