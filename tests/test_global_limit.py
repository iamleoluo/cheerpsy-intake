"""全站每日上限、IP 白名單、自動「同一個網路」偵測。"""
import ipaddress
import time

import pytest
from fastapi.testclient import TestClient

import app.netident as netident
from app.config import ConfigError, Settings
from app.main import create_app
from app.models import Submission
from app.netident import ServerNetwork, fetch_server_ips, normalize_ip, parse_networks, parse_trace
from tests.conftest import make_app, prod_settings, seed_users, submit

SERVER_V4 = "1.172.100.212"          # 診所公開 IP（測試用；必須是「全球可路由」位址才會被接受）
SERVER_V6 = "2606:4700:4700::1111"   # /64 → 2606:4700:4700::/64


def client(app, ip):
    return TestClient(app, follow_redirects=False, headers={"CF-Connecting-IP": ip})


def count(app):
    with app.state.sf() as db:
        return db.query(Submission).count()


# ------------------------------------------------------------------ 全站每日上限
def test_global_limit_blocks_non_exempt_with_friendly_message(tmp_path):
    app = make_app(tmp_path, trust_proxy=True, global_daily_limit=3)
    for i in range(3):                                   # 不同 IP 各一份：全站共 3 份
        assert submit(client(app, f"198.51.100.{i + 1}")).status_code == 303
    r = submit(client(app, "198.51.100.50"))             # 第 N+1 份，且是全新的 IP
    assert r.status_code == 429 and "聯絡診所" in r.text and "今日線上填寫" in r.text
    assert count(app) == 3
    r = submit(client(app, "198.51.100.50"), id_number="bad")   # 額滿後連無效送出也只看到額滿訊息
    assert r.status_code == 429


def test_global_limit_default_is_1000(tmp_path):
    assert make_app(tmp_path).state.settings.global_daily_limit == 1000


def test_global_limit_disabled_with_zero(tmp_path):
    app = make_app(tmp_path, trust_proxy=True, global_daily_limit=0)
    assert [submit(client(app, "198.51.100.1")).status_code for _ in range(12)] == [303] * 12


def test_failed_submissions_do_not_count_toward_global(tmp_path):
    app = make_app(tmp_path, trust_proxy=True, global_daily_limit=3)
    for i in range(20):
        submit(client(app, f"198.51.100.{i + 1}"), mobile="bad")        # 20 次失敗（多個 IP）
    assert [submit(client(app, "198.51.100.99")).status_code for _ in range(4)] == [303, 303, 303, 429]


def test_exempt_saves_count_toward_global_total(tmp_path):
    app = make_app(tmp_path, trust_proxy=True, global_daily_limit=3, ip_allowlist="203.0.113.5")
    assert [submit(client(app, "203.0.113.5")).status_code for _ in range(2)] == [303, 303]
    assert submit(client(app, "198.51.100.1")).status_code == 303
    assert submit(client(app, "198.51.100.2")).status_code == 429       # 全站總數（含白名單的）已達 3


# ------------------------------------------------------------------ 白名單
def test_allowlist_ip_and_cidr_exempt_from_global_limit(tmp_path):
    app = make_app(tmp_path, trust_proxy=True, global_daily_limit=2,
                   ip_allowlist="203.0.113.5, 192.0.2.0/24, 2001:db8:1::/48")
    assert submit(client(app, "198.51.100.1")).status_code == 303
    assert submit(client(app, "198.51.100.2")).status_code == 303
    assert submit(client(app, "198.51.100.3")).status_code == 429       # 非白名單：擋
    assert submit(client(app, "203.0.113.5")).status_code == 303        # 單一 IP
    assert submit(client(app, "192.0.2.77")).status_code == 303         # CIDR
    assert submit(client(app, "2001:db8:1:ffff::9")).status_code == 303  # IPv6 CIDR
    assert submit(client(app, "203.0.113.6")).status_code == 429        # 鄰近但不在名單


def test_allowlist_exempt_from_failure_block_but_others_not(tmp_path):
    app = make_app(tmp_path, trust_proxy=True, ip_allowlist="203.0.113.0/24", form_fail_max=30)
    a = client(app, "203.0.113.9")
    assert [submit(a, id_number="bad").status_code for _ in range(40)] == [400] * 40   # 白名單：永遠只是 400
    assert submit(a).status_code == 303
    b = client(app, "198.51.100.9")
    assert [submit(b, id_number="bad").status_code for _ in range(30)] == [400] * 30
    assert submit(b, id_number="bad").status_code == 429                # 非白名單：第 31 次起封鎖
    assert submit(b).status_code == 429


def test_allowlist_cannot_be_spoofed_without_trust_proxy(tmp_path):
    app = make_app(tmp_path, trust_proxy=False, global_daily_limit=1, ip_allowlist="203.0.113.5")
    c = TestClient(app, follow_redirects=False, headers={"CF-Connecting-IP": "203.0.113.5"})
    assert submit(c).status_code == 303
    assert submit(c).status_code == 429          # 未信任 proxy 時標頭被忽略，來源是 testclient


def test_invalid_allowlist_refuses_to_start(tmp_path):
    with pytest.raises(ConfigError):
        make_app(tmp_path, ip_allowlist="203.0.113.5, not-an-ip")
    assert len(parse_networks(" , 1.2.3.4 ,10.0.0.0/8,,::1 ")) == 3
    assert parse_networks("") == []


# ------------------------------------------------------------------ 自動偵測 ServerNetwork
def test_trace_parsing_and_normalize():
    assert parse_trace("fl=1\nip=1.172.100.212\nts=1\n") == "1.172.100.212"
    assert parse_trace("nothing") is None
    assert normalize_ip("::ffff:1.172.100.212") == ipaddress.ip_address("1.172.100.212")
    assert normalize_ip("garbage") is None and normalize_ip("") is None


def test_detected_ipv4_and_ipv6_prefix_are_internal():
    n = ServerNetwork()
    assert n.refresh(lambda: (SERVER_V4, SERVER_V6)) is True
    assert n.contains(normalize_ip(SERVER_V4))
    assert not n.contains(normalize_ip("1.172.100.213"))
    assert n.contains(normalize_ip("2606:4700:4700::abcd"))                  # 同一個 /64
    assert n.contains(normalize_ip("2606:4700:4700:0:ffff:ffff:ffff:ffff"))
    assert not n.contains(normalize_ip("2606:4700:4700:1::1"))               # 不同 /64
    assert n.contains(normalize_ip("::ffff:1.172.100.212"))                  # IPv4-mapped


def test_ip_change_is_picked_up():
    n = ServerNetwork()
    n.refresh(lambda: (SERVER_V4, None))
    n.refresh(lambda: ("8.8.4.4", "2606:4700:4700:5::1"))
    assert not n.contains(normalize_ip(SERVER_V4)) and n.contains(normalize_ip("8.8.4.4"))
    assert n.contains(normalize_ip("2606:4700:4700:5::77")) and not n.contains(normalize_ip("2606:4700:4700::1"))


def test_lookup_failure_keeps_last_good_value():
    n = ServerNetwork()
    n.refresh(lambda: (SERVER_V4, SERVER_V6))

    def boom():
        raise TimeoutError("network down")
    assert n.refresh(boom) is False
    assert n.refresh(lambda: (None, None)) is False
    assert n.contains(normalize_ip(SERVER_V4)) and n.contains(normalize_ip("2606:4700:4700::1"))
    n.refresh(lambda: ("8.8.4.4", None))                                     # 只更新 v4；v6 保留最後成功值
    assert n.contains(normalize_ip("8.8.4.4")) and n.contains(normalize_ip("2606:4700:4700::1"))


def test_never_succeeded_means_nobody_is_internal():
    n = ServerNetwork()
    assert n.contains(normalize_ip("1.2.3.4")) is False and n.contains(None) is False
    n.refresh(lambda: (_ for _ in ()).throw(RuntimeError("x")))
    assert n.v4 is None and n.v6net is None
    for ip in ("1.172.100.212", "8.8.8.8", "192.168.68.73", "0.0.0.0", "::", "2606:4700:4700::1111"):
        assert n.contains(normalize_ip(ip)) is False


@pytest.mark.parametrize("bad", ["0.0.0.0", "127.0.0.1", "192.168.68.73", "10.1.2.3", "169.254.1.1", "255.255.255.255",
                                 "224.0.0.1", "not-an-ip", "", "::1", "fe80::1", "fd00::1"])
def test_non_global_or_garbage_results_are_rejected(bad):
    n = ServerNetwork()
    assert n.refresh(lambda: (bad, None)) is False and n.v4 is None
    assert n.refresh(lambda: (None, bad)) is False and n.v6net is None


def test_wrong_family_rejected():
    n = ServerNetwork()
    n.refresh(lambda: (SERVER_V6, SERVER_V4))                                 # 位置放反
    assert n.v4 is None and n.v6net is None


class FakeResp:
    def __init__(self, text, status=200):
        self.text, self.status_code = text, status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError("http")


def fake_client_factory(responses, calls):
    class FakeClient:
        def __init__(self, transport=None, timeout=None):
            calls.append(("init", timeout))

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url):
            calls.append(("get", url))
            r = responses.get(url)
            if isinstance(r, Exception):
                raise r
            return r
    return FakeClient


def test_fetch_uses_fallback_url_timeout_and_validates(monkeypatch):
    calls = []
    resp = {netident.TRACE_V4[0]: TimeoutError("slow"),
            netident.TRACE_V4[1]: FakeResp(f"fl=1\nip={SERVER_V4}\n"),
            netident.TRACE_V6[0]: FakeResp("ip=192.168.1.1\n"),                # 版本錯誤
            netident.TRACE_V6[1]: FakeResp("ip=fe80::1\n")}                    # 非全球位址
    monkeypatch.setattr(netident.httpx, "Client", fake_client_factory(resp, calls))
    assert fetch_server_ips(timeout=3.0) == (SERVER_V4, None)
    gets = [c[1] for c in calls if c[0] == "get"]
    assert gets[:2] == netident.TRACE_V4 and netident.TRACE_V6[0] in gets
    assert all(c[1] == 3.0 for c in calls if c[0] == "init")                   # 有逾時
    assert netident.TRACE_V4[0] == "https://www.cloudflare.com/cdn-cgi/trace"


# ------------------------------------------------------------------ 自動偵測與 app 整合
def wait_for(cond, timeout=3.0):
    t = time.time()
    while time.time() - t < timeout:
        if cond():
            return True
        time.sleep(0.02)
    return False


def test_auto_detected_server_ip_is_exempt_in_app(tmp_path):
    calls = []

    def lookup():
        calls.append(1)
        return SERVER_V4, SERVER_V6
    st = Settings(database_url=f"sqlite:///{tmp_path}/a.db", secret_key="test", trust_proxy=True,
                  auto_allow_server_ip=True, global_daily_limit=1, form_fail_max=3)
    app = create_app(st, server_ip_lookup=lookup)
    seed_users(app)
    assert wait_for(lambda: app.state.server_net.v4 is not None)
    assert submit(client(app, "198.51.100.1")).status_code == 303
    assert submit(client(app, "198.51.100.2")).status_code == 429               # 非內部：額滿
    assert submit(client(app, SERVER_V4)).status_code == 303                    # 同網路（IPv4）
    assert submit(client(app, "2606:4700:4700::dead:beef")).status_code == 303  # 同 /64（IPv6）
    assert submit(client(app, "1.172.100.213")).status_code == 429              # 鄰居不算
    a = client(app, SERVER_V4)
    assert [submit(a, id_number="bad").status_code for _ in range(6)] == [400] * 6   # 內部不被失敗封鎖
    # IP 變動：舊 IP 不再豁免，新 IP 豁免
    app.state.server_net.refresh(lambda: ("8.8.4.4", None))
    assert submit(client(app, SERVER_V4)).status_code == 429
    assert submit(client(app, "8.8.4.4")).status_code == 303


def test_auto_detect_switch_off_has_no_effect(tmp_path):
    calls = []
    st = Settings(database_url=f"sqlite:///{tmp_path}/b.db", secret_key="test", trust_proxy=True,
                  auto_allow_server_ip=False, global_daily_limit=1)
    app = create_app(st, server_ip_lookup=lambda: calls.append(1) or (SERVER_V4, None))
    seed_users(app)
    time.sleep(0.2)
    assert calls == []                                                           # 完全不查詢
    app.state.server_net.refresh(lambda: (SERVER_V4, SERVER_V6))                 # 即使值存在也不生效
    assert submit(client(app, "198.51.100.1")).status_code == 303
    assert submit(client(app, SERVER_V4)).status_code == 429


def test_never_detected_in_app_nobody_exempt(tmp_path):
    def lookup():
        raise TimeoutError("offline")
    st = Settings(database_url=f"sqlite:///{tmp_path}/c.db", secret_key="test", trust_proxy=True,
                  auto_allow_server_ip=True, global_daily_limit=1)
    app = create_app(st, server_ip_lookup=lookup)
    seed_users(app)
    time.sleep(0.2)
    assert submit(client(app, "198.51.100.1")).status_code == 303
    for ip in (SERVER_V4, "192.168.68.73", "198.51.100.2", "2606:4700:4700::1"):
        assert submit(client(app, ip)).status_code == 429, ip                    # 從未成功：沒有人被當內部


def test_auto_allow_default_per_environment(tmp_path):
    assert Settings(env="production").auto_allow_enabled is True
    assert Settings(env="development").auto_allow_enabled is False
    assert Settings(env="production", auto_allow_server_ip=False).auto_allow_enabled is False
    assert Settings(env="development", auto_allow_server_ip=True).auto_allow_enabled is True


# ------------------------------------------------------------------ 員工登入：豁免 IP 不受「每 IP」鎖定，帳號鎖定仍適用
def login_post(c, username, password):
    from tests.conftest import get_lt
    return c.post("/staff/login", data={"username": username, "password": password, "lt": get_lt(c)})


def _fail_many_accounts(c, n):
    from tests.conftest import bad_login
    for i in range(n):
        assert bad_login(c, f"nobody{i}").status_code == 401          # 每次不同帳號，帳號本身都不會到門檻


def test_allowlisted_ip_not_ip_locked_for_login(tmp_path):
    app = make_app(tmp_path, trust_proxy=True, ip_allowlist="203.0.113.0/24")
    c = client(app, "203.0.113.9")
    _fail_many_accounts(c, 25)                                         # 同一 IP 累計 25 次失敗（> 20）
    assert login_post(c, "clerk", "password12345").status_code == 303  # 仍可用正確密碼登入
    from tests.conftest import bad_login
    assert bad_login(c, "again").status_code == 401                    # 仍可繼續嘗試，不是 429


def test_auto_detected_same_network_not_ip_locked_for_login(tmp_path):
    st = Settings(database_url=f"sqlite:///{tmp_path}/l.db", secret_key="test", trust_proxy=True,
                  auto_allow_server_ip=True)
    app = create_app(st, server_ip_lookup=lambda: (SERVER_V4, SERVER_V6))
    seed_users(app)
    assert wait_for(lambda: app.state.server_net.v4 is not None)
    for ip in (SERVER_V4, "2606:4700:4700::cafe"):                     # 偵測到的 IPv4 與 IPv6 /64
        c = client(app, ip)
        _fail_many_accounts(c, 22)
        assert login_post(c, "clerk", "password12345").status_code == 303, ip


def test_exempt_ip_still_subject_to_account_lock(tmp_path):
    from tests.conftest import bad_login
    app = make_app(tmp_path, trust_proxy=True, ip_allowlist="203.0.113.0/24")
    c = client(app, "203.0.113.9")
    assert [bad_login(c, "clerk").status_code for _ in range(19)] == [401] * 19
    assert bad_login(c, "clerk").status_code == 401                    # 第 20 次失敗
    assert login_post(c, "clerk", "password12345").status_code == 429  # 帳號被鎖（從診所 IP 登入也一樣）
    assert login_post(client(app, "198.51.100.1"), "clerk", "password12345").status_code == 429   # 換 IP 也鎖
    assert login_post(c, "admin", "password12345").status_code == 303                              # 其他帳號正常
    # 15 分鐘後解除
    from datetime import timedelta
    from sqlalchemy import select
    from app.models import LoginAttempt
    with app.state.sf() as db:
        for a in db.execute(select(LoginAttempt)).scalars():
            a.at -= timedelta(minutes=16)
        db.commit()
    assert login_post(c, "clerk", "password12345").status_code == 303


def test_exempt_account_lock_for_auto_detected_ip(tmp_path):
    from tests.conftest import bad_login
    st = Settings(database_url=f"sqlite:///{tmp_path}/m.db", secret_key="test", trust_proxy=True,
                  auto_allow_server_ip=True)
    app = create_app(st, server_ip_lookup=lambda: (SERVER_V4, None))
    seed_users(app)
    assert wait_for(lambda: app.state.server_net.v4 is not None)
    c = client(app, SERVER_V4)
    for _ in range(20):
        bad_login(c, "clerk")
    assert login_post(c, "clerk", "password12345").status_code == 429


def test_non_exempt_ip_still_ip_locked_at_20(tmp_path):
    from tests.conftest import bad_login
    app = make_app(tmp_path, trust_proxy=True, ip_allowlist="203.0.113.0/24")
    c = client(app, "198.51.100.77")
    _fail_many_accounts(c, 19)
    assert login_post(c, "clerk", "password12345").status_code == 303   # 19 次時還沒鎖
    assert bad_login(c, "nobody-x").status_code == 401                    # 第 20 次失敗
    assert login_post(c, "admin", "password12345").status_code == 429     # 非白名單：IP 鎖定
    assert login_post(client(app, "203.0.113.50"), "admin", "password12345").status_code == 303   # 白名單 IP 不受影響


def test_auto_allow_off_means_server_ip_is_ip_locked(tmp_path):
    st = Settings(database_url=f"sqlite:///{tmp_path}/n.db", secret_key="test", trust_proxy=True,
                  auto_allow_server_ip=False)
    app = create_app(st, server_ip_lookup=lambda: (SERVER_V4, None))
    seed_users(app)
    app.state.server_net.refresh(lambda: (SERVER_V4, None))
    c = client(app, SERVER_V4)
    _fail_many_accounts(c, 20)
    assert login_post(c, "clerk", "password12345").status_code == 429    # 開關關閉：不豁免
