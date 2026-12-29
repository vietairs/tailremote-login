"""Checks that a page is complete from one version after the files on the computer changed."""

from __future__ import annotations

import functools
import http.server
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

from .web_harness import SmokeHTTPHandler, close_cdp_target, open_cdp_target

REPO_ROOT = Path(__file__).resolve().parents[3]


class CachedFilesHandler(SmokeHTTPHandler):
    """Lets the browser keep every script and style for a day, which is worse than what any host allows."""

    def end_headers(self) -> None:
        name = self.path.split('?')[0]
        if not name.startswith('/api/'):
            self.send_header('Cache-Control', 'public, max-age=86400' if name.endswith(('.js', '.css')) else 'no-store')
        super().end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        pass


def _build(directory: Path, version: str) -> None:
    """The page of one version. Its first script, a script that this one loads, and its style name the version."""
    shutil.copytree(REPO_ROOT / 'web', directory)
    for name, text in [
        ('app.js', f'\nwindow.__versions = {{ ...window.__versions, app: "{version}" }};\n'),
        ('clipboard-data.js', f'\nwindow.__versions = {{ ...window.__versions, module: "{version}" }};\n'),
        ('style.css', f'\n:root {{ --test-version: {version}; }}\n'),
    ]:
        with open(directory / name, 'a', encoding='utf-8') as file:
            file.write(text)
    page = (directory / 'index.html').read_text(encoding='utf-8')
    (directory / 'index.html').write_text(re.sub(r'<html\b', f'<html data-version="{version}"', page, count=1), encoding='utf-8')
    subprocess.run([sys.executable, str(REPO_ROOT / 'scripts' / 'minify-web.py'), str(directory)], check=True)


def run_update_check(cdp: Any, wait_until: Any) -> None:
    with tempfile.TemporaryDirectory(prefix='tailremote-page-update-') as td:
        web = Path(td) / 'web'
        for version in ('old', 'new'):
            _build(Path(td) / version, version)
        (Path(td) / 'old').rename(web)
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), functools.partial(CachedFilesHandler, directory=str(web)))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        target, sid = open_cdp_target(cdp)
        try:
            def load(version: str) -> None:
                cdp.call('Page.navigate', {'url': f'http://127.0.0.1:{server.server_address[1]}/'}, session_id=sid)
                state: dict[str, Any] = {}

                def complete() -> bool:
                    state.update(cdp.evaluate("""({
                      html: document.documentElement.dataset.version, ...window.__versions,
                      style: getComputedStyle(document.documentElement).getPropertyValue('--test-version').trim(),
                    })""", sid))
                    return state == dict.fromkeys(('html', 'app', 'module', 'style'), version)

                wait_until(complete, lambda: f'The page after the update to {version!r} is mixed: {state!r}')

            load('old')
            web.rename(Path(td) / 'old')
            (Path(td) / 'new').rename(web)
            load('new')
        finally:
            close_cdp_target(cdp, target, sid)
            server.shutdown()
            server.server_close()
