# tests/test_offsite_images_js.py
"""#30: off-site images are never fetched by the app page.

Runs the real modules in Chromium (skipped without Playwright):
- safeDisplayImageSrc() passes same-origin and inline images only, and
  offsiteImageLink() turns an off-site URL into a link that names its host;
- the email sanitizer drops 1x1 tracking pixels, turns other remote images
  into links, and removes remote srcset and background attributes.
"""
import functools
import http.server
import pathlib
import threading

import pytest

sync_api = pytest.importorskip("playwright.sync_api")
ROOT = pathlib.Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def page():
    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *args):
            pass

    handler = functools.partial(Quiet, directory=str(ROOT))
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}/"
    with sync_api.sync_playwright() as p:
        try:
            browser = p.chromium.launch()
        except Exception as exc:  # browser not installed
            pytest.skip(f"chromium unavailable: {exc}")
        pg = browser.new_page()
        requests = []
        pg.on("request", lambda r: requests.append(r.url))
        pg.goto(base + "tests/")  # any page on the test origin, so same-origin checks have an origin
        pg.requests = requests
        pg.base = base
        yield pg
        browser.close()
    srv.shutdown()


def _utils(page, expr):
    return page.evaluate(
        f"""async () => {{ const u = await import('{page.base}static/js/emailLibrary/utils.js'); return ({expr}); }}"""
    )


def test_email_remote_images_become_links_and_pixels_go(page):
    html = _utils(page, """u._sanitizeHtml('<p>Hi</p><img src="https://track.example/o.gif" width="1" height="1">'
        + '<img src="https://cdn.example/logo.png" alt="Logo"><img src="/api/upload/x.png">'
        + '<table background="https://cdn.example/bg.png"><tr><td>x</td></tr></table>')""")
    assert "track.example" not in html
    assert "<img src=\"https://cdn.example" not in html
    assert "[image: cdn.example: Logo]" in html
    assert 'src="/api/upload/x.png"' in html
    assert "bg.png" not in html


def test_generated_image_helpers(page):
    r = page.evaluate(f"""async () => {{
        const m = await import('{page.base}static/js/chatRenderer.js');
        const a = m.offsiteImageLink('https://img.example/a.png?d=secret');
        return [m.safeDisplayImageSrc('https://img.example/a.png'), m.safeDisplayImageSrc('/api/generated-image/x.png'),
                a && a.textContent, a && a.rel, m.offsiteImageLink('/api/generated-image/x.png')];
    }}""")
    assert r[0] == ""
    assert r[1].endswith("/api/generated-image/x.png")
    assert r[2] == "[image: img.example]"
    assert r[3] == "noopener noreferrer"
    assert r[4] is None


def test_nothing_was_fetched_off_site(page):
    assert not [u for u in page.requests if "example" in u]
