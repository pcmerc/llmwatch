import re
import shutil
import threading
import time
from pathlib import Path

import pytest

CSS = (Path(__file__).resolve().parents[1] / "llmwatch" / "admin_static" / "app.css").read_text()


def palette(selector_regex):
    m = re.search(selector_regex + r"\s*\{([^}]*)\}", CSS)
    return dict(re.findall(r"--([\w-]+):\s*(#[0-9a-fA-F]{6})", m.group(1)))


def lum(h):
    r, g, b = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    f = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4  # noqa: E731
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def contrast(a, b):
    hi, lo = sorted([lum(a), lum(b)], reverse=True)
    return (hi + 0.05) / (lo + 0.05)


LIGHT = palette(r':root, \[data-theme="light"\]')
DARK = palette(r'\n\[data-theme="dark"\]')
DARK_MEDIA = palette(r':root:not\(\[data-theme="light"\]\)')
TEXT = ["ink", "muted", "accent", "crit", "high", "med", "low", "info", "ok"]


@pytest.mark.parametrize("name,p", [("light", LIGHT), ("dark", DARK)])
def test_text_contrast_wcag_aa(name, p):
    for fg in TEXT:
        for bg in ("panel", "bg"):
            assert contrast(p[fg], p[bg]) >= 4.5, f"{name}: {fg} {p[fg]} on {bg} {p[bg]} = {contrast(p[fg], p[bg]):.2f}"
    assert contrast(p["on-accent"], p["accent"]) >= 4.5, f"{name}: primary button text"
    assert contrast(p["panel"], p["ink"]) >= 4.5, f"{name}: toast"
    for bg in ("panel", "bg"):
        assert contrast(p["field-line"], p[bg]) >= 3, f"{name}: field outline on {bg}"


def test_dark_palettes_identical():
    assert DARK == DARK_MEDIA, "the [data-theme=dark] block and the system-dark media block drifted apart"


def test_theme_js_served(tmp_path):
    import json
    import urllib.request
    from llmwatch.auth import hash_token
    from llmwatch.config import Config
    from llmwatch.server import MCPHandler, make_http_server
    from llmwatch.tools import LLMWatch
    cfg = Config({"state_dir": str(tmp_path / "s"), "server": {"http_host": "127.0.0.1", "http_port": 0,
                                                               "tokens": [{"name": "a", "role": "admin", "token": hash_token("a" * 30)}]}})
    srv = make_http_server(MCPHandler(LLMWatch(cfg)), cfg)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    with urllib.request.urlopen(base + "/admin/theme.js") as r:
        assert r.headers["Content-Type"] == "text/javascript" and b"lwTheme" in r.read()
    with urllib.request.urlopen(base + "/admin") as r:
        html = r.read().decode()
    assert html.index("/admin/theme.js") < html.index("</head>") and 'data-theme-choice="dark"' in html
    srv.shutdown()


chrome = shutil.which("google-chrome") or shutil.which("chromium")


@pytest.mark.skipif(not chrome, reason="no Chrome for a browser test")
def test_switch_in_browser(tmp_path):
    pw = pytest.importorskip("playwright.sync_api")
    from llmwatch.auth import hash_token
    from llmwatch.config import Config
    from llmwatch.server import MCPHandler, make_http_server
    from llmwatch.tools import LLMWatch
    tok = "a" * 30
    cfg = Config({"state_dir": str(tmp_path / "s"), "server": {"http_host": "127.0.0.1", "http_port": 0,
                                                               "tokens": [{"name": "a", "role": "admin", "token": hash_token(tok)}]}})
    srv = make_http_server(MCPHandler(LLMWatch(cfg)), cfg)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    bg = lambda pg: pg.evaluate("getComputedStyle(document.body).backgroundColor")  # noqa: E731
    with pw.sync_playwright() as p:
        b = p.chromium.launch(executable_path=chrome)
        ctx = b.new_context(color_scheme="dark")
        pg = ctx.new_page()
        errs = []
        pg.on("console", lambda m: errs.append(m.text) if m.type == "error" else None)
        pg.goto(base + "/admin")
        assert bg(pg) == "rgb(15, 17, 20)"                                    # System + OS dark
        pg.click('[data-theme-choice="light"]')
        assert bg(pg) == "rgb(246, 247, 249)"
        pg.fill("#token", tok)
        pg.click("button[type=submit]")
        pg.wait_for_selector(".stat")
        assert bg(pg) == "rgb(246, 247, 249)"                                 # remembered across pages
        assert pg.get_attribute('[data-theme-choice="light"]', "aria-checked") == "true"
        pg.click('[data-theme-choice="dark"]')
        pg.reload()
        pg.wait_for_selector(".stat")
        assert bg(pg) == "rgb(15, 17, 20)"
        pg.focus('[data-theme-choice="dark"]')
        pg.keyboard.press("ArrowLeft")                                       # keyboard: dark -> light
        assert bg(pg) == "rgb(246, 247, 249)"
        pg.click('[data-theme-choice="system"]')
        assert bg(pg) == "rgb(15, 17, 20)"                                    # back to following the OS
        pg.emulate_media(color_scheme="light")
        assert bg(pg) == "rgb(246, 247, 249)"                                 # live OS change
        assert errs == []
        b.close()
    srv.shutdown()
