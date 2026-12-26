# tests/test_security_headers_middleware.py
"""
Focused regression coverage for `SecurityHeadersMiddleware`
(core/middleware.py), added alongside the HSTS + Permissions-Policy
hardening:

  1. HSTS is emitted only for HTTPS requests, including those reaching
     the app over a reverse proxy (`X-Forwarded-Proto: https`).
  2. HSTS is absent on plain HTTP so local/dev deployments are unaffected.
  3. `Permissions-Policy` locks down camera/geolocation but preserves
     same-origin microphone access (`microphone=(self)`), so the app's
     own voice/STT flow (`getUserMedia({ audio: true })`) keeps working.
"""

from fastapi import FastAPI
from fastapi.testclient import TestClient

from core.middleware import SecurityHeadersMiddleware


def _build_app():
    app = FastAPI()
    app.add_middleware(SecurityHeadersMiddleware)

    @app.get("/")
    def root():
        return {"ok": True}

    @app.get("/api/research/report/{sid}")
    def report(sid: str):
        return {"ok": True}

    return app


def _client(base_url="http://testserver"):
    return TestClient(_build_app(), base_url=base_url)


def test_hsts_absent_on_plain_http():
    response = _client().get("/")

    assert "strict-transport-security" not in response.headers


def test_hsts_present_for_direct_https_requests():
    response = _client(base_url="https://testserver").get("/")

    assert response.headers["strict-transport-security"] == (
        "max-age=31536000; includeSubDomains"
    )


def test_hsts_present_via_x_forwarded_proto_https():
    response = _client().get("/", headers={"X-Forwarded-Proto": "https"})

    assert response.headers["strict-transport-security"] == (
        "max-age=31536000; includeSubDomains"
    )


def test_permissions_policy_locks_camera_and_geolocation_but_allows_self_microphone():
    response = _client().get("/")

    policy = response.headers["permissions-policy"]
    assert policy == "camera=(), microphone=(self), geolocation=()"

    # Explicitly pin the contract the reviewer flagged: an empty allowlist
    # would also block the app's own same-origin voice/STT button.
    assert "microphone=()" not in policy
    assert "microphone=(self)" in policy


def test_cross_origin_opener_policy_is_same_origin():
    response = _client().get("/")
    assert response.headers["cross-origin-opener-policy"] == "same-origin"


def test_cross_origin_resource_policy_is_same_origin():
    response = _client().get("/")
    assert response.headers["cross-origin-resource-policy"] == "same-origin"


def test_cross_origin_embedder_policy_is_deliberately_absent():
    """require-corp would block the CSP's own allowed cross-origin
    resources (the jsdelivr-hosted script, https: images on the research
    report) --
    see core/middleware.py's own comment for why this is intentional,
    not an oversight."""
    response = _client().get("/")
    assert "cross-origin-embedder-policy" not in response.headers


def _img_src(response):
    csp = response.headers["content-security-policy"]
    return next(d.strip() for d in csp.split(";") if d.strip().startswith("img-src"))


def test_app_page_loads_no_remote_images():
    """#30: an <img> fetch is a no-click exfiltration path for injected
    prompts, so the app page allows only same-origin, data: and blob: images."""
    assert _img_src(_client().get("/")) == "img-src 'self' data: blob:"


def test_research_report_keeps_source_images():
    """The report shows og:images picked from the source pages server-side and
    strips Markdown images from model text, so it keeps https: images."""
    assert "https:" in _img_src(_client().get("/api/research/report/abc"))
