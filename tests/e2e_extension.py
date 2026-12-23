# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Сквозная проверка расширения в настоящем Chromium (Playwright, без окна): значок появляется только у ссылок Blink,
и на нём живой вердикт API — SAFE для safe-tip, DANGER для drainer-airdrop. Запуск: python tests/e2e_extension.py
(нужен Playwright с Chromium и сеть; в обычный pytest не входит)."""
import functools
import http.server
import sys
import tempfile
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

EXT = str(Path(__file__).resolve().parents[1] / "extension")
API = "https://blinkshield.vercel.app/api/actions/"
PAGE = f"""<!doctype html><html lang="en"><body><h1>Links</h1>
<p><a href="https://dial.to/?action=solana-action:{API}safe-tip">Send a tip</a></p>
<p><a href="https://dial.to/?action=solana-action:{API}drainer-airdrop">Claim free airdrop</a></p>
<p><a href="https://example.com/">An ordinary link</a></p></body></html>"""


def main() -> int:
    site = Path(tempfile.mkdtemp(prefix="bs_ext_page_")); (site / "index.html").write_text(PAGE, encoding="utf-8")
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(site)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(tempfile.mkdtemp(prefix="bs_ext_prof_"), headless=False, viewport={"width": 1000, "height": 400},
                                                   args=["--headless=new", f"--disable-extensions-except={EXT}", f"--load-extension={EXT}"])
        pg = ctx.new_page(); pg.goto(f"http://127.0.0.1:{srv.server_port}/index.html")
        badges = pg.locator("a[aria-label^='Check this Solana link']")
        pg.wait_for_timeout(3000)
        texts = []
        for _ in range(60):
            texts = [badges.nth(i).inner_text() for i in range(badges.count())]
            if texts and all("SAFE" in t or "DANGER" in t or "CAREFUL" in t for t in texts):
                break
            pg.wait_for_timeout(1000)
        pg.screenshot(path=str(site / "extension.png")); ctx.close()
    srv.shutdown()
    print("badges:", texts, "| screenshot:", site / "extension.png")
    ok = len(texts) == 2 and "SAFE" in texts[0] and "DANGER" in texts[1]
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
