import re

import pytest
from fastapi.testclient import TestClient

from app import schema
from app.models import Submission
from tests.conftest import VALID, csrf_of, login, prod_settings, seed_users, submit
from app.main import create_app


@pytest.fixture
def papp(tmp_path):
    app = create_app(prod_settings(tmp_path))
    seed_users(app)
    return app


def pclient(app):
    return TestClient(app, base_url="https://cheerpsies.test", follow_redirects=False)


def test_form_served_at_both_forms_of_prefix(papp):
    c = pclient(papp)
    for p in ("/intake", "/intake/"):
        r = c.get(p)
        assert r.status_code == 200, p
        assert 'action="/intake/submit"' in r.text
        assert 'src="/intake/static/form.js"' in r.text and 'href="/intake/static/style.css"' in r.text


def test_nothing_outside_prefix(papp):
    c = pclient(papp)
    for p in ("/", "/staff/", "/staff/login", "/static/style.css", "/healthz", "/thanks", "/intakeX", "/other"):
        assert c.get(p).status_code == 404, p
    assert c.post("/submit", data=VALID).status_code == 404
    assert c.post("/staff/login", data={}).status_code == 404


def test_all_links_have_prefix(papp):
    c = login(papp, "admin", base_url="https://cheerpsies.test")
    for p in ("/intake/", "/intake/thanks", "/intake/staff/login"):
        pages = [pclient(papp).get(p).text]
    pages += [c.get(f"/intake/staff{x}").text for x in ("/", "/qr", "/users", "/access-log")]
    for html in pages:
        for u in re.findall(r'(?:href|action|src)="(/[^"]*)"', html):
            assert u.startswith("/intake"), u


def test_redirects_keep_prefix_and_cookie_flags(papp):
    c = pclient(papp)
    for p in ("/intake/staff", "/intake/staff/"):
        r = c.get(p)
        assert r.status_code == 303 and r.headers["location"] == "/intake/staff/login"
    lt = re.search(r'name="lt" value="([^"]+)"', c.get("/intake/staff/login").text).group(1)
    r = c.post("/intake/staff/login", data={"username": "clerk", "password": "password12345", "lt": lt})
    assert r.status_code == 303 and r.headers["location"] == "/intake/staff/"
    ck = r.headers["set-cookie"].lower()
    assert "path=/intake" in ck and "httponly" in ck and "secure" in ck and "samesite=strict" in ck
    r = submit(pclient(papp), "/intake")
    assert r.status_code == 303 and r.headers["location"] == "/intake/thanks"


def test_logout_prefix_and_cookie_path(papp):
    c = login(papp, "clerk", base_url="https://cheerpsies.test")
    r = c.post("/intake/staff/logout", data={"csrf": csrf_of(c, "/intake")})
    assert r.status_code == 303 and r.headers["location"] == "/intake/staff/login"
    assert "path=/intake" in r.headers["set-cookie"].lower()


def test_qr_uses_public_url(papp):
    c = login(papp, "clerk", base_url="https://cheerpsies.test")
    assert "https://cheerpsies.com/intake/" in c.get("/intake/staff/qr").text
    assert c.get("/intake/staff/qr.png").content[:4] == b"\x89PNG"


def test_security_headers(papp):
    r = pclient(papp).get("/intake/")
    h = r.headers
    csp = h["content-security-policy"]
    for d in ("script-src", "frame-src", "connect-src"):
        assert re.search(rf"{d}[^;]*https://challenges\.cloudflare\.com", csp), d
    assert "frame-ancestors 'none'" in csp and "default-src 'self'" in csp
    assert h["x-frame-options"] == "DENY" and h["x-content-type-options"] == "nosniff"
    assert h["referrer-policy"] == "no-referrer" and "camera=()" in h["permissions-policy"]
    assert h["strict-transport-security"].startswith("max-age=")
    assert h["cache-control"] == "no-store"
    c = login(papp, "clerk", base_url="https://cheerpsies.test")
    assert c.get("/intake/staff/").headers["cache-control"] == "no-store"
    assert pclient(papp).get("/intake/staff/login").headers["cache-control"] == "no-store"
    st = pclient(papp).get("/intake/static/style.css")
    assert st.status_code == 200 and "content-security-policy" in st.headers


def test_docs_disabled(papp):
    c = pclient(papp)
    for p in ("/docs", "/redoc", "/openapi.json", "/intake/docs", "/intake/redoc", "/intake/openapi.json"):
        assert c.get(p).status_code == 404, p


def test_body_limit(papp):
    c = pclient(papp)
    big = dict(VALID, complaint="x" * 70000)
    assert c.post("/intake/submit", data=big).status_code == 413
    chunks = (b"a=" + b"x" * 1000 for _ in range(100))  # 無 Content-Length（chunked）
    r = c.post("/intake/submit", content=chunks, headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 413
    with papp.state.sf() as db:
        assert db.query(Submission).count() == 0


def test_no_inline_script_or_handlers(papp):
    c = login(papp, "admin", base_url="https://cheerpsies.test")
    papp_c = pclient(papp)
    submit(papp_c, "/intake")
    pages = [papp_c.get("/intake/").text, papp_c.get("/intake/staff/login").text, papp_c.get("/intake/thanks").text]
    pages += [c.get(f"/intake/staff{x}").text for x in ("/", "/qr", "/users", "/access-log", "/submissions/1",
                                                         "/submissions/1/print")]
    for html in pages:
        assert not re.search(r"<script(?![^>]*\bsrc=)", html), "inline script"
        assert not re.search(r"\son(click|change|submit|load|error)\s*=", html), "inline handler"


def test_form_uses_selects_and_mobile_attrs(papp):
    html = pclient(papp).get("/intake/").text
    for name in ("gender", "nationality", "education", "marriage", "occupation", "contact_time",
                 "ec_relation", "birth_y", "birth_m", "birth_d", "city", "district"):
        assert re.search(rf'<select[^>]*name="{name}"', html), name
    assert not re.search(r'type="radio"', html)
    assert 'type="checkbox" name="referral"' in html           # 就醫資訊維持複選
    assert re.search(r'name="mobile"[^>]*type="tel"|type="tel"[^>]*name="mobile"', html)
    assert 'type="email"' in html and 'inputmode="numeric"' in html and 'autocomplete="email"' in html
    css = open("app/static/style.css", encoding="utf-8").read()
    assert re.search(r"select,textarea\{font-size:16px;min-height:48px\}", css)
    assert ".submitbar{position:sticky;bottom:0" in css
    assert "width=device-width" in html
    assert "cdn" not in html.lower() and "googleapis" not in html.lower()


def test_birth_days_server_side(papp):
    c = pclient(papp)
    assert submit(c, "/intake", birth_y="89", birth_m="2", birth_d="29").status_code == 303   # 2000 閏年
    assert submit(c, "/intake", birth_y="90", birth_m="2", birth_d="29").status_code == 400   # 2001 非閏年
    assert submit(c, "/intake", birth_y="90", birth_m="4", birth_d="31").status_code == 400
