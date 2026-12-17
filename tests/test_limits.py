"""防濫用限制：員工登入 20 次才鎖；公開表單只有「成功儲存」才計入每日 5 份。"""
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

import app.security as security_mod
from app.config import Settings
from app.main import TZ, create_app
from app.models import LoginAttempt, Submission
from tests.conftest import PW, bad_login, get_lt, login, make_app, prod_settings, seed_users, submit


def client(app, ip, **kw):
    return TestClient(app, follow_redirects=False, headers={"CF-Connecting-IP": ip}, **kw)


def count(app):
    with app.state.sf() as db:
        return db.query(Submission).count()


# ------------------------------------------------------------------ 預設值
def test_defaults_from_env(monkeypatch):
    for k in list(__import__("os").environ):
        if k.startswith("INTAKE_"):
            monkeypatch.delenv(k)
    st = Settings.from_env()
    assert (st.login_max_failures, st.login_lock_minutes) == (20, 15)
    assert (st.daily_limit, st.rate_limit_max) == (0, 0)          # 每 IP 每日／短時間窗預設停用
    assert (st.global_daily_limit, st.ip_allowlist) == (1000, "")
    assert st.auto_allow_enabled is False                         # dev 預設關；production 預設開（見 test_global_limit）
    assert (st.form_fail_max, st.form_fail_window) == (30, 3600)
    monkeypatch.setenv("INTAKE_LOGIN_MAX_FAILURES", "7")
    monkeypatch.setenv("INTAKE_FORM_FAIL_MAX", "11")
    monkeypatch.setenv("INTAKE_FORM_FAIL_WINDOW", "99")
    monkeypatch.setenv("INTAKE_DAILY_LIMIT", "3")
    monkeypatch.setenv("INTAKE_GLOBAL_DAILY_LIMIT", "42")
    monkeypatch.setenv("INTAKE_IP_ALLOWLIST", "203.0.113.5, 10.0.0.0/8")
    monkeypatch.setenv("INTAKE_AUTO_ALLOW_SERVER_IP", "1")
    st = Settings.from_env()
    assert (st.login_max_failures, st.form_fail_max, st.form_fail_window, st.daily_limit) == (7, 11, 99, 3)
    assert (st.global_daily_limit, st.ip_allowlist, st.auto_allow_enabled) == (42, "203.0.113.5, 10.0.0.0/8", True)


# ------------------------------------------------------------------ 員工登入
def test_account_locks_only_at_20th_failure(tmp_path):
    app = make_app(tmp_path, trust_proxy=True)
    c = client(app, "203.0.113.10")
    assert [bad_login(c, "clerk").status_code for _ in range(19)] == [401] * 19   # 錯 19 次還沒鎖
    assert bad_login(c, "clerk").status_code == 401                                # 第 20 次仍是「帳密錯誤」
    r = c.post("/staff/login", data={"username": "clerk", "password": PW, "lt": get_lt(c)})
    assert r.status_code == 429                                                    # 第 20 次失敗之後才鎖
    other = client(app, "203.0.113.11")
    r = other.post("/staff/login", data={"username": "clerk", "password": PW, "lt": get_lt(other)})
    assert r.status_code == 429                                                    # 鎖的是帳號，換 IP 也一樣
    login(app, "admin", headers={"CF-Connecting-IP": "203.0.113.12"})              # 其他帳號、其他 IP 不受影響


def test_account_19_failures_then_correct_password_works(tmp_path):
    app = make_app(tmp_path, trust_proxy=True)
    c = client(app, "203.0.113.20")
    for _ in range(19):
        assert bad_login(c, "clerk").status_code == 401
    r = c.post("/staff/login", data={"username": "clerk", "password": PW, "lt": get_lt(c)})
    assert r.status_code == 303                                                    # 打錯 19 次，第 20 次打對仍可登入


def test_ip_locks_only_at_20th_failure(tmp_path):
    app = make_app(tmp_path, trust_proxy=True)
    c = client(app, "203.0.113.30")
    for i in range(19):                                                            # 19 次、每次不同帳號（帳號本身都沒到門檻）
        assert bad_login(c, f"nobody{i}").status_code == 401
    r = c.post("/staff/login", data={"username": "clerk", "password": PW, "lt": get_lt(c)})
    assert r.status_code == 303                                                    # 19 次時 IP 還沒鎖
    assert bad_login(c, "nobody-x").status_code == 401                             # 第 20 次失敗
    r = c.post("/staff/login", data={"username": "admin", "password": PW, "lt": get_lt(c)})
    assert r.status_code == 429                                                    # 之後同 IP 被鎖
    other = client(app, "203.0.113.31")
    r = other.post("/staff/login", data={"username": "admin", "password": PW, "lt": get_lt(other)})
    assert r.status_code == 303                                                    # 其他 IP 正常


def test_login_lock_lasts_15_minutes_then_one_try_at_a_time(tmp_path):
    app = make_app(tmp_path, trust_proxy=True, login_max_failures=3)
    c = client(app, "203.0.113.40")
    for _ in range(3):
        bad_login(c, "clerk")
    assert bad_login(c, "clerk", PW).status_code == 429

    def shift(minutes):
        with app.state.sf() as db:
            for a in db.execute(select(LoginAttempt)).scalars():
                a.at -= timedelta(minutes=minutes)
            db.commit()
    shift(14)
    assert bad_login(c, "clerk", PW).status_code == 429       # 14 分鐘：仍鎖
    shift(2)                                                  # 共 16 分鐘
    assert bad_login(c, "clerk").status_code == 401           # 解鎖後可再試一次…
    assert bad_login(c, "clerk", PW).status_code == 429       # …失敗後立刻又鎖（持續暴力破解被壓到每 15 分鐘 1 次）


def test_login_lock_threshold_configurable_via_env(tmp_path, monkeypatch):
    monkeypatch.setenv("INTAKE_LOGIN_MAX_FAILURES", "2")
    monkeypatch.setenv("INTAKE_DATABASE_URL", f"sqlite:///{tmp_path}/e.db")
    app = create_app(Settings.from_env())
    seed_users(app)
    c = TestClient(app, follow_redirects=False)
    bad_login(c, "clerk"); bad_login(c, "clerk")
    assert bad_login(c, "clerk", PW).status_code == 429


# ------------------------------------------------------------------ 公開表單
def test_ten_invalid_submissions_do_not_block_then_success(tmp_path):
    app = make_app(tmp_path, trust_proxy=True)
    c = client(app, "198.51.100.1")
    for _ in range(10):
        assert submit(c, id_number="bad").status_code == 400            # 欄位驗證錯誤：不是 429
    assert submit(c, consent="").status_code == 400                      # 未同意也只是 400
    assert submit(c).status_code == 303                                  # 之後成功送出仍然可以
    assert count(app) == 1


def test_failures_do_not_consume_quota(tmp_path):
    app = make_app(tmp_path, trust_proxy=True, global_daily_limit=5)
    c = client(app, "198.51.100.2")
    for _ in range(12):
        submit(c, mobile="123")
    assert [submit(c).status_code for _ in range(6)] == [303] * 5 + [429]   # 失敗不吃額度；第 6 份成功才碰到全站上限
    assert count(app) == 5


def test_turnstile_retries_do_not_block(tmp_path):
    app = create_app(prod_settings(tmp_path, turnstile_required=True, turnstile_site_key="k",
                                   turnstile_secret_key="s", daily_limit=5))
    seed_users(app)

    async def fake(st, token, ip):
        return token == "good"
    app.state.turnstile_verify = fake
    c = client(app, "198.51.100.3", base_url="https://x.test")
    for _ in range(10):
        assert submit(c, "/intake", **{"cf-turnstile-response": "bad"}).status_code == 400
    assert submit(c, "/intake", **{"cf-turnstile-response": "good"}).status_code == 303


def test_no_per_ip_daily_limit_by_default(tmp_path):
    app = make_app(tmp_path, trust_proxy=True)
    a = client(app, "198.51.100.4")
    assert [submit(a).status_code for _ in range(8)] == [303] * 8          # 同一 IP 幾分鐘內成功 8 份都可以
    assert count(app) == 8


def test_global_quota_resets_on_taipei_calendar_day(tmp_path):
    app = make_app(tmp_path, trust_proxy=True, global_daily_limit=5)
    c = client(app, "198.51.100.6")
    app.state.clock = lambda: datetime(2026, 12, 17, 23, 50, tzinfo=TZ)        # 臺北 23:50 = UTC 15:50
    assert [submit(c).status_code for _ in range(5)] == [303] * 5
    assert submit(c).status_code == 429
    app.state.clock = lambda: datetime(2026, 12, 17, 23, 59, 59, tzinfo=TZ)
    assert submit(c).status_code == 429                                        # 同一個臺北日仍擋
    app.state.clock = lambda: datetime(2026, 12, 18, 0, 0, 1, tzinfo=TZ)       # 臺北隔天 00:00:01（UTC 還是 12/17 16:00）
    assert [submit(c).status_code for _ in range(5)] == [303] * 5              # 重置
    assert submit(c).status_code == 429
    with app.state.sf() as db:
        days = sorted({s.form_date.isoformat() for s in db.query(Submission)})
    assert days == ["2026-12-17", "2026-12-18"]


def test_day_boundary_uses_taipei_not_utc(tmp_path):
    app = make_app(tmp_path, trust_proxy=True, daily_limit=1)
    c = client(app, "198.51.100.7")
    app.state.clock = lambda: datetime(2026, 12, 17, 8, 30, tzinfo=TZ)         # UTC 00:30（UTC 剛換日，臺北才早上 8:30）
    assert submit(c).status_code == 303
    app.state.clock = lambda: datetime(2026, 12, 17, 23, 0, tzinfo=TZ)         # UTC 15:00，同一個臺北日
    assert submit(c).status_code == 429


def test_short_window_is_optional_and_counts_only_successes(tmp_path):
    app = make_app(tmp_path, trust_proxy=True, daily_limit=50, rate_limit_max=2, rate_limit_window=600)
    c = client(app, "198.51.100.8")
    for _ in range(8):
        assert submit(c, id_number="bad").status_code == 400                   # 失敗不算
    assert [submit(c).status_code for _ in range(3)] == [303, 303, 429]        # 選用視窗只算成功


def test_thirty_failed_posts_trigger_temporary_block(tmp_path, monkeypatch):
    app = make_app(tmp_path, trust_proxy=True)
    t = {"now": 1000.0}
    monkeypatch.setattr(security_mod.time, "monotonic", lambda: t["now"])
    a, b = client(app, "198.51.100.9"), client(app, "198.51.100.10")
    assert [submit(a, id_number="bad").status_code for _ in range(30)] == [400] * 30
    r = submit(a, id_number="bad")
    assert r.status_code == 429                                                # 第 31 次失敗 POST：暫時封鎖
    assert submit(a).status_code == 429                                        # 封鎖期間連正確的也暫停
    assert count(app) == 0
    assert submit(b).status_code == 303                                        # 其他 IP 不受影響
    t["now"] += 3601                                                           # 視窗過後自動解除
    assert submit(a).status_code == 303


def test_blocked_requests_do_not_extend_the_block(tmp_path, monkeypatch):
    app = make_app(tmp_path, trust_proxy=True, form_fail_max=3, form_fail_window=600)
    t = {"now": 0.0}
    monkeypatch.setattr(security_mod.time, "monotonic", lambda: t["now"])
    c = client(app, "198.51.100.11")
    for _ in range(3):
        submit(c, id_number="bad")
    for _ in range(20):                                                        # 封鎖期間一直打
        t["now"] += 20
        submit(c, id_number="bad")
    t["now"] = 700
    assert submit(c).status_code == 303                                        # 仍在第一次失敗後 600 秒就解除


def test_fail_limit_configurable(tmp_path):
    app = make_app(tmp_path, trust_proxy=True, form_fail_max=3)
    c = client(app, "198.51.100.12")
    assert [submit(c, id_number="bad").status_code for _ in range(4)] == [400, 400, 400, 429]


def test_honeypot_counts_as_failure(tmp_path):
    app = make_app(tmp_path, trust_proxy=True, form_fail_max=2)
    c = client(app, "198.51.100.13")
    assert [submit(c, website="x").status_code for _ in range(2)] == [303, 303]
    assert submit(c, website="x").status_code == 429
