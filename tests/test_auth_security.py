from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import ConfigError, Settings
from app.main import create_app, is_over_threshold
from app.models import AccessLog, AuthSession, LoginAttempt, Submission, utcnow
from tests.conftest import (PW, VALID, bad_login, csrf_of, login, make_app, prod_settings, seed_users,
                            submit)


def shift_attempts(app, minutes):
    with app.state.sf() as db:
        for a in db.execute(select(LoginAttempt)).scalars():
            a.at = a.at - timedelta(minutes=minutes)
        db.commit()


def test_lock_policy_function():
    now = utcnow()
    fails = [now - timedelta(minutes=1)] * 20
    assert is_over_threshold(fails[:19], 20, 15, now) is False        # 19 次還沒鎖
    assert is_over_threshold(fails, 20, 15, now) is True              # 20 次鎖
    assert is_over_threshold(fails, 20, 15, now + timedelta(minutes=15)) is False   # 鎖 15 分鐘後解除
    assert is_over_threshold([], 20, 15, now) is False


def test_account_lockout_and_unlock(tmp_path):
    app = make_app(tmp_path, login_max_failures=5, trust_proxy=True)
    c = TestClient(app, follow_redirects=False, headers={"CF-Connecting-IP": "203.0.113.1"})
    assert [bad_login(c, "clerk").status_code for _ in range(5)] == [401] * 5
    r = c.post("/staff/login", data={"username": "clerk", "password": PW,
                                     "lt": __import__("tests.conftest", fromlist=["get_lt"]).get_lt(c)})
    assert r.status_code == 429                      # 帳號鎖定中：即使密碼正確也拒絕
    login(app, "admin", headers={"CF-Connecting-IP": "203.0.113.2"})   # 其他帳號（其他 IP）不受影響
    shift_attempts(app, 20)                          # 鎖定 15 分鐘後解除
    login(app, "clerk", headers={"CF-Connecting-IP": "203.0.113.3"})


def test_unknown_username_also_locked_and_generic_message(tmp_path):
    app = make_app(tmp_path, login_max_failures=5, trust_proxy=True)
    c = TestClient(app, follow_redirects=False, headers={"CF-Connecting-IP": "203.0.113.1"})
    msgs = {bad_login(c, "nobody").text.count("帳號或密碼錯誤") for _ in range(5)}
    assert msgs == {1}
    assert bad_login(c, "nobody").status_code == 429
    c2 = TestClient(app, follow_redirects=False, headers={"CF-Connecting-IP": "203.0.113.2"})
    assert bad_login(c2, "clerk").text.count("帳號或密碼錯誤") == 1  # 與帳號存在與否無關的相同訊息


def test_ip_lockout_independent_of_account(tmp_path):
    app = make_app(tmp_path, trust_proxy=True, login_max_failures=3)
    a = TestClient(app, follow_redirects=False, headers={"CF-Connecting-IP": "203.0.113.5"})
    b = TestClient(app, follow_redirects=False, headers={"CF-Connecting-IP": "203.0.113.6"})
    for u in ("x1", "x2", "x3"):
        assert bad_login(a, u).status_code == 401
    assert bad_login(a, "clerk", PW).status_code == 429   # 同 IP 被鎖（即使帳號沒被鎖）
    login(app, "clerk", headers={"CF-Connecting-IP": "203.0.113.6"})  # 另一個 IP 正常
    assert bad_login(b, "x1").status_code == 401


def test_login_requires_signed_form_token(app):
    c = TestClient(app, follow_redirects=False)
    assert c.post("/staff/login", data={"username": "clerk", "password": PW, "lt": "forged"}).status_code == 400
    assert c.post("/staff/login", data={"username": "clerk", "password": PW}).status_code == 400


def test_audit_login_events(app):
    c = TestClient(app, follow_redirects=False)
    bad_login(c, "clerk")
    login(app, "clerk")
    ad = login(app, "admin")
    log = ad.get("/staff/access-log").text
    assert "登入失敗" in log and "登入成功" in log


def test_audit_export_view_assign(app, public):
    submit(public)
    ad = login(app, "admin")
    ad.get("/staff/submissions/1")
    ad.get("/staff/export.csv")
    with app.state.sf() as db:
        t1 = db.execute(select(__import__("app.models", fromlist=["User"]).User).where(
            __import__("app.models", fromlist=["User"]).User.username == "t1")).scalar_one().id
    ad.post("/staff/submissions/1/assign", data={"therapist_id": t1, "csrf": csrf_of(ad)})
    with app.state.sf() as db:
        actions = {a.action for a in db.execute(select(AccessLog)).scalars()}
    assert {"login_ok", "view", "export", "assign"} <= actions
    assert "指派變更" in ad.get("/staff/access-log").text


def test_session_idle_timeout(app):
    c = login(app, "clerk")
    assert c.get("/staff/").status_code == 200
    with app.state.sf() as db:
        s = db.execute(select(AuthSession)).scalar_one()
        s.last_seen = utcnow() - timedelta(minutes=31)
        db.commit()
    assert c.get("/staff/").status_code == 303


def test_session_absolute_timeout(app):
    c = login(app, "clerk")
    with app.state.sf() as db:
        s = db.execute(select(AuthSession)).scalar_one()
        s.created_at = utcnow() - timedelta(hours=12, minutes=1)
        db.commit()
    assert c.get("/staff/").status_code == 303   # 即使一直有在使用也到期


def test_session_active_use_extends_idle(app):
    c = login(app, "clerk")
    with app.state.sf() as db:
        s = db.execute(select(AuthSession)).scalar_one()
        s.last_seen = utcnow() - timedelta(minutes=20)
        db.commit()
    assert c.get("/staff/").status_code == 200
    with app.state.sf() as db:
        assert (utcnow() - db.execute(select(AuthSession)).scalar_one().last_seen).total_seconds() < 60


def test_logout_invalidates_session_server_side(app):
    c = login(app, "clerk")
    old = c.cookies.get("intake_session")
    assert c.post("/staff/logout", data={"csrf": csrf_of(c)}).status_code == 303
    replay = TestClient(app, follow_redirects=False, cookies={"intake_session": old})
    assert replay.get("/staff/").status_code == 303        # 舊 token 重放無效
    with app.state.sf() as db:
        assert db.query(AuthSession).count() == 0


def test_login_rotates_session(app):
    c = login(app, "clerk")
    old = c.cookies.get("intake_session")
    from tests.conftest import get_lt
    r = c.post("/staff/login", data={"username": "clerk", "password": PW, "lt": get_lt(c)})
    assert r.status_code == 303
    new = c.cookies.get("intake_session")
    assert new and new != old
    assert TestClient(app, follow_redirects=False, cookies={"intake_session": old}).get("/staff/").status_code == 303
    assert c.get("/staff/").status_code == 200


def test_deactivated_user_loses_access(app):
    c = login(app, "clerk")
    with app.state.sf() as db:
        from app.models import User
        db.execute(select(User).where(User.username == "clerk")).scalar_one().active = False
        db.commit()
    assert c.get("/staff/").status_code == 303


# ---- 設定／fail closed ----
def test_production_refuses_unsafe_config(tmp_path):
    good = dict(env="production", database_url=f"sqlite:///{tmp_path}/x.db", trust_proxy=True, turnstile_required=False)
    ok = prod_settings(tmp_path)
    create_app(ok)  # 完整設定可以啟動
    bad_cases = {
        "default secret": dict(secret_key="dev-only-insecure-secret"),
        "short secret": dict(secret_key="short"),
        "no enc key": dict(encryption_key=""),
        "bad enc key": dict(encryption_key="not-a-fernet-key"),
        "no hmac": dict(hmac_key=""),
        "no trust proxy": dict(trust_proxy=False),
        "turnstile missing keys": dict(turnstile_required=None, turnstile_site_key="", turnstile_secret_key=""),
        "turnstile only site key": dict(turnstile_required=True, turnstile_site_key="k"),
    }
    for label, over in bad_cases.items():
        with pytest.raises(ConfigError):
            create_app(prod_settings(tmp_path, **over))
    msg = ""
    try:
        create_app(prod_settings(tmp_path, secret_key="dev-only-insecure-secret"))
    except ConfigError as e:
        msg = str(e)
    assert "dev-only-insecure-secret" not in msg and "INTAKE_SECRET_KEY" in msg   # 只列變數名稱，不含值


def test_production_turnstile_default_enforced(tmp_path):
    with pytest.raises(ConfigError):
        create_app(prod_settings(tmp_path, turnstile_required=None))
    app = create_app(prod_settings(tmp_path, turnstile_required=None, turnstile_site_key="sk", turnstile_secret_key="ss"))
    assert app.state.settings.turnstile_enforced


def test_turnstile_enforced_fail_closed(tmp_path):
    app = create_app(prod_settings(tmp_path, turnstile_required=True, turnstile_site_key="sk", turnstile_secret_key="ss"))
    seen = {}

    async def fake(st, token, ip):
        seen["ip"] = ip
        return token == "good"
    app.state.turnstile_verify = fake
    c = TestClient(app, base_url="https://x.test", follow_redirects=False, headers={"CF-Connecting-IP": "198.51.100.9"})
    assert "cf-turnstile" in c.get("/intake/").text and 'data-sitekey="sk"' in c.get("/intake/").text
    assert submit(c, "/intake").status_code == 400
    assert submit(c, "/intake", **{"cf-turnstile-response": "bad"}).status_code == 400
    assert submit(c, "/intake", **{"cf-turnstile-response": "good"}).status_code == 303
    assert seen["ip"] == "198.51.100.9"
    with app.state.sf() as db:
        assert db.query(Submission).count() == 1


def test_turnstile_network_error_fails_closed(tmp_path):
    from app.main import verify_turnstile
    import asyncio
    st = Settings(turnstile_secret_key="x")
    assert asyncio.run(verify_turnstile(st, "", "1.1.1.1")) is False


def test_cli_rejects_allow_weak_in_production(tmp_path, monkeypatch):
    import cli
    st = prod_settings(tmp_path)
    with pytest.raises(SystemExit):
        cli.main(["create-user", "--username", "a", "--password", "weak", "--allow-weak"], settings=st)
    with pytest.raises(SystemExit):
        cli.main(["create-user", "--username", "a", "--password", "short-pw-11"], settings=st)  # 少於 12 碼
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO("a-long-enough-pass-1\n"))
    cli.main(["create-user", "--username", "a", "--password-stdin", "--role", "admin"], settings=st)
    app = create_app(st)
    TestClient(app, base_url="https://x.test", follow_redirects=False)
    from tests.conftest import get_lt
    c = TestClient(app, base_url="https://x.test", follow_redirects=False)
    r = c.post("/intake/staff/login", data={"username": "a", "password": "a-long-enough-pass-1", "lt": get_lt(c, "/intake")})
    assert r.status_code == 303


def test_cli_allow_weak_in_dev(tmp_path):
    import cli
    st = Settings(database_url=f"sqlite:///{tmp_path}/d.db", secret_key="test")
    cli.main(["create-user", "--username", "dev", "--password", "admin123", "--allow-weak"], settings=st)


def test_set_password_revokes_sessions(app, tmp_path):
    import cli
    c = login(app, "clerk")
    cli.main(["set-password", "--username", "clerk", "--password-stdin"], settings=app.state.settings) if False else None
    import io, sys
    sys.stdin = io.StringIO("brand-new-password-1\n")
    try:
        cli.main(["set-password", "--username", "clerk", "--password-stdin"], settings=app.state.settings)
    finally:
        sys.stdin = sys.__stdin__
    assert c.get("/staff/").status_code == 303
    login(app, "clerk", "brand-new-password-1")


# ---- 頻率限制 ----
def test_rate_limit_per_cf_ip(tmp_path):
    app = make_app(tmp_path, trust_proxy=True, rate_limit_max=2, rate_limit_window=600)
    a = TestClient(app, follow_redirects=False, headers={"CF-Connecting-IP": "203.0.113.1"})
    b = TestClient(app, follow_redirects=False, headers={"CF-Connecting-IP": "203.0.113.2"})
    assert [submit(a).status_code for _ in range(3)] == [303, 303, 429]
    assert submit(b).status_code == 303                  # 不同 IP 各自計算


def test_spoofed_header_ignored_without_trust_proxy(tmp_path):
    app = make_app(tmp_path, trust_proxy=False, rate_limit_max=2)
    c = TestClient(app, follow_redirects=False)
    codes = [submit(c, ).status_code if not c.headers.update({"CF-Connecting-IP": f"203.0.113.{i}"}) else 0
             for i in range(3)]
    assert codes == [303, 303, 429]


def test_daily_limit(tmp_path):
    app = make_app(tmp_path, trust_proxy=True, daily_limit=3)
    a = TestClient(app, follow_redirects=False, headers={"CF-Connecting-IP": "203.0.113.1"})
    b = TestClient(app, follow_redirects=False, headers={"CF-Connecting-IP": "203.0.113.2"})
    assert [submit(a).status_code for _ in range(4)] == [303, 303, 303, 429]
    assert submit(b).status_code == 303
    # 超過 24 小時後重新計算
    with app.state.sf() as db:
        for s in db.query(Submission).all():
            s.created_at = utcnow() - timedelta(hours=25)
        db.commit()
    assert submit(a).status_code == 303
