"""Full-screen button on iPhone, iPad and Android, with emulated devices."""

from __future__ import annotations

import base64
import os
from pathlib import Path
from typing import Any

IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
IPAD = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15"
ANDROID = "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36"

STATE = """(() => {
  const full = document.getElementById('full'), panel = document.getElementById('panel');
  const bar = document.getElementById('toolbar').getBoundingClientRect(), box = full.getBoundingClientRect();
  return {
    shown: box.width > 0 && getComputedStyle(full).display !== 'none',
    fits: box.right <= bar.right && bar.left >= 0 && bar.right <= innerWidth,
    open: panel.open && !!panel.querySelector('.fullScreenPanel'),
    steps: panel.querySelectorAll('.fullScreenPanel li').length,
    enter: !!panel.querySelector('.fullScreenPanel button'),
    fullscreen: document.fullscreenElement?.id || null,
  };
})()"""


def run_full_screen_checks(cdp: Any, base_url: str, wait_until: Any) -> None:
    # name, user agent, platform, size, full screen allowed, opened from the Home Screen
    for name, agent, platform, size, enabled, home in (
        ("iphone", IPHONE, "iPhone", (375, 667), False, False),
        ("ipad", IPAD, "MacIntel", (744, 1133), True, False),
        ("iphone-home", IPHONE, "iPhone", (375, 667), False, True),
        ("ipad-home", IPAD, "MacIntel", (744, 1133), True, True),
        ("android", ANDROID, "Linux armv8l", (412, 800), True, False),
    ):
        target = cdp.call("Target.createTarget", {"url": "about:blank"})["targetId"]
        sid = cdp.call("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]

        def state() -> dict[str, Any]:
            return cdp.evaluate(STATE, sid)

        def tap(selector: str) -> None:
            cdp.call(
                "Runtime.evaluate",
                {"expression": f"document.querySelector({selector!r}).click()", "userGesture": True},
                session_id=sid,
            )

        try:
            cdp.call("Target.activateTarget", {"targetId": target})
            cdp.call("Page.enable", session_id=sid)
            cdp.call("Runtime.enable", session_id=sid)
            cdp.call(
                "Emulation.setDeviceMetricsOverride",
                {"width": size[0], "height": size[1], "screenWidth": size[0], "screenHeight": size[1] + 90,
                 "deviceScaleFactor": 2, "mobile": True},
                session_id=sid,
            )
            cdp.call("Emulation.setTouchEmulationEnabled", {"enabled": True, "maxTouchPoints": 5}, session_id=sid)
            cdp.call("Emulation.setUserAgentOverride", {"userAgent": agent, "platform": platform}, session_id=sid)
            cdp.call(
                "Page.addScriptToEvaluateOnNewDocument",
                {"source": f"""
                  Object.defineProperty(document, 'fullscreenEnabled', {{ get: () => {str(enabled).lower()} }});
                  Object.defineProperty(navigator, 'standalone', {{ get: () => {str(home).lower()} }});
                """},
                session_id=sid,
            )
            cdp.call("Page.navigate", {"url": f"{base_url}/"}, session_id=sid)
            wait_until(
                lambda: cdp.evaluate("document.readyState === 'complete' && !!document.getElementById('connectionTitle')?.textContent.trim()", sid),
                f"{name}: the page did not load",
            )
            # Every button that a phone can have.
            cdp.evaluate("for (const id of ['devicesButton', 'updateButton']) document.getElementById(id).hidden = false", sid)
            now = state()
            if home:
                if now["shown"]:
                    raise RuntimeError(f"{name}: a page from the Home Screen has no bars to hide, got {now!r}")
                continue
            if not now["shown"] or not now["fits"]:
                raise RuntimeError(f"{name}: the full-screen button is missing or outside the screen, got {now!r}")
            tap("#full")
            if name != "android":
                wait_until(lambda: state()["open"], f"{name}: the panel did not open")
                now = state()
                if now["steps"] != 3 or now["enter"] != enabled:
                    raise RuntimeError(f"{name}: wrong panel, got {now!r}")
                # Set this to look at the result.
                if folder := os.environ.get("TAILREMOTE_SMOKE_SHOTS"):
                    shot = cdp.call("Page.captureScreenshot", {"format": "png"}, session_id=sid)["data"]
                    (Path(folder) / f"{name}.png").write_bytes(base64.b64decode(shot))
                if not enabled:
                    tap("#full")
                    wait_until(lambda: not state()["open"], f"{name}: a second tap did not close the panel")
                    continue
                tap(".fullScreenPanel button")
            wait_until(lambda: state()["fullscreen"] == "viewer", f"{name}: the page did not go to full screen")
            tap("#full")
            wait_until(lambda: state()["fullscreen"] is None, f"{name}: the button did not leave full screen")
        finally:
            cdp.call("Target.closeTarget", {"targetId": target})
