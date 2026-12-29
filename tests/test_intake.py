import re

import pytest
from fastapi.testclient import TestClient

from app import schema
from app.models import Submission
from tests.conftest import VALID, bad_login, csrf_of, login, make_app, submit


def count(app):
    with app.state.sf() as db:
        return db.query(Submission).count()


def first_id(app):
    with app.state.sf() as db:
        return db.query(Submission).first().id


# ---- 公開端 ----
def test_submit_ok(app, public):
    r = submit(public)
    assert r.status_code == 303 and r.headers["location"] == "/thanks"
    assert "已收到" in public.get("/thanks").text
    assert count(app) == 1


def test_no_consent_blocked(app, public):
    r = public.post("/submit", data={k: v for k, v in VALID.items() if k != "consent"})
    assert r.status_code == 400 and count(app) == 0


def test_public_cannot_read(app, public):
    submit(public)
    for path in ("/staff/", "/staff/submissions/1", "/staff/export.csv", "/staff/qr.png",
                 "/staff/submissions/1/print", "/staff/users", "/staff/access-log"):
        r = public.get(path)
        assert r.status_code == 303 and r.headers["location"] == "/staff/login", path
    for path in ("/submissions", "/submit", "/api/submissions", "/list"):
        assert public.get(path).status_code in (404, 405)
    assert "王小明" not in public.get("/").text and "王小明" not in public.get("/thanks").text


def test_invalid_id(app, public):
    assert submit(public, id_number="A123456780").status_code == 400
    assert submit(public, id_number="").status_code == 400
    assert count(app) == 0


def test_foreign_passport(app, public):
    assert submit(public, nationality="外國", id_number="X1234567").status_code == 303
    assert submit(public, nationality="外國", id_number="!!").status_code == 400


def test_bad_fields(app, public):
    assert submit(public, mobile="123").status_code == 400
    assert submit(public, birth_m="13").status_code == 400
    assert submit(public, postal="12").status_code == 400
    assert submit(public, referral=[]).status_code == 400
    assert submit(public, city="火星").status_code == 400
    assert count(app) == 0


def test_valid_tw_id():
    assert schema.valid_tw_id("A123456789")
    assert not schema.valid_tw_id("A123456788")


def test_rate_limit(tmp_path):
    app = make_app(tmp_path, rate_limit_max=3, rate_limit_window=600)
    c = TestClient(app, follow_redirects=False)
    codes = [submit(c).status_code for _ in range(5)]
    assert codes == [303, 303, 303, 429, 429]
    assert count(app) == 3


def test_turnstile(tmp_path):
    app = make_app(tmp_path, turnstile_required=True, turnstile_site_key="k", turnstile_secret_key="s", rate_limit_max=100)

    async def fake(st, token, ip):
        return token == "good"
    app.state.turnstile_verify = fake
    c = TestClient(app, follow_redirects=False)
    assert "cf-turnstile" in c.get("/").text
    assert submit(c).status_code == 400
    assert submit(c, **{"cf-turnstile-response": "good"}).status_code == 303


def test_honeypot(app, public):
    assert submit(public, website="x").status_code == 303
    assert count(app) == 0


# ---- 工作人員端 ----
def test_login_fail(app):
    c = TestClient(app, follow_redirects=False)
    assert bad_login(c, "admin", "bad").status_code == 401


def test_list_masks_sensitive(app, public):
    submit(public)
    c = login(app, "clerk")
    html = c.get("/staff/").text
    assert "王小明" in html
    assert "A123456789" not in html and "睡不好" not in html and "0912345678" not in html
    d = c.get("/staff/submissions/1").text
    assert "A123456789" in d and "睡不好" in d


def test_therapist_isolation(app, public):
    submit(public)
    submit(public, name="李四")
    admin = login(app, "clerk")
    token = csrf_of(admin)
    with app.state.sf() as db:
        from app.models import Practitioner, User
        p = Practitioner(name="測試心理師", title="心理師", user_id=db.query(User).filter_by(username="t1").one().id)
        db.add(p)
        db.commit()
        pid = p.id
    assert admin.post("/staff/submissions/1/assign", data={"practitioner_id": pid, "csrf": token}).status_code == 303

    t1c, t2c = login(app, "t1"), login(app, "t2")
    assert t1c.get("/staff/submissions/1").status_code == 200
    assert t1c.get("/staff/submissions/2").status_code == 404  # 未指派
    assert t2c.get("/staff/submissions/1").status_code == 404  # 別人的
    assert t2c.get("/staff/submissions/1/print").status_code == 404
    assert "王小明" in t1c.get("/staff/").text and "李四" not in t1c.get("/staff/").text
    assert "王小明" not in t2c.get("/staff/").text
    assert t1c.get("/staff/export.csv").status_code == 403
    tok = csrf_of(t2c)
    assert t2c.post("/staff/submissions/1/processed", data={"csrf": tok}).status_code == 404


def test_csrf_required(app, public):
    submit(public)
    c = login(app, "clerk")
    assert c.post("/staff/submissions/1/processed", data={"done": "1"}).status_code == 403


def test_processed_and_search_and_log(app, public):
    submit(public)
    submit(public, name="李四", mobile="0955123456")
    c = login(app, "clerk")
    tok = csrf_of(c)
    c.post("/staff/submissions/1/processed", data={"csrf": tok, "done": "1"})
    assert "已處理" in c.get("/staff/submissions/1").text
    assert "李四" in c.get("/staff/?q=李").text and "王小明" not in c.get("/staff/?q=李").text
    assert "李四" in c.get("/staff/?q=0955123456").text and "李四" not in c.get("/staff/?q=0955").text
    assert "王小明" not in c.get("/staff/?status=todo").text
    assert "王小明" in c.get("/staff/?status=done").text
    assert c.get("/staff/?q=%25").text.count("查看") == 0  # LIKE 萬用字元被跳脫
    log = login(app, "admin").get("/staff/access-log").text
    assert "view" in log and "processed" in log


def test_csv_export(app, public):
    submit(public, complaint="=cmd|calc")
    c = login(app, "admin")
    r = c.get("/staff/export.csv")
    assert r.status_code == 200 and "王小明" in r.text and "'=cmd" in r.text
    assert "export" in c.get("/staff/access-log").text


def test_qr_png(app):
    r = login(app, "clerk").get("/staff/qr.png")
    assert r.status_code == 200 and r.content[:4] == b"\x89PNG"
    assert login(app, "t1").get("/staff/qr.png").status_code == 403


def test_user_admin_only(app):
    assert login(app, "clerk").get("/staff/users").status_code == 403
    assert login(app, "admin").get("/staff/users").status_code == 200
