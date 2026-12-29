"""心理師/社工師名單、指派、列印 SOAP 撰寫者；伴侶案欄位與配對；舊資料庫 migration。全部使用假資料。"""
import re
import sqlite3

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import Settings
from app.couple import norm_name
from app.main import create_app
from app.models import Practitioner, Submission, User
from app.practitioners import SEED_PRACTITIONERS, seed_practitioners
from tests.conftest import csrf_of, login, submit

import cli


def add_prac(app, name="呂孟育", title="心理師", **kw):
    with app.state.sf() as db:
        p = Practitioner(name=name, title=title, **kw)
        db.add(p)
        db.commit()
        return p.id


# ---------- 種子 ----------
def test_seed_list_is_twenty_full_names():
    assert len(SEED_PRACTITIONERS) == 20 == len(set(SEED_PRACTITIONERS))
    assert "慈恩" not in SEED_PRACTITIONERS and all(len(n) == 3 for n in SEED_PRACTITIONERS)


def test_seed_idempotent_and_keeps_admin_edits(app):
    assert seed_practitioners(app.state.sf) == (20, 0)
    with app.state.sf() as db:
        p = db.execute(select(Practitioner).where(Practitioner.name == "呂孟育")).scalar_one()
        p.title, p.active = "社工師", False
        db.commit()
    assert seed_practitioners(app.state.sf) == (0, 20)
    with app.state.sf() as db:
        rows = db.execute(select(Practitioner)).scalars().all()
        assert len(rows) == 20 and all(r.user_id is None for r in rows)
        p = next(r for r in rows if r.name == "呂孟育")
        assert (p.title, p.active) == ("社工師", False)
        assert {r.title for r in rows if r.name != "呂孟育"} == {"心理師"}
        assert db.execute(select(User).where(User.password_hash == "")).first() is None
        assert {u.username for u in db.execute(select(User)).scalars()} == {"admin", "clerk", "t1", "t2"}  # 沒建帳號


def test_cli_seed_command(tmp_path, capsys):
    from tests.conftest import prod_settings
    st = prod_settings(tmp_path)
    cli.main(["seed-practitioners"], settings=st)
    cli.main(["seed-practitioners"], settings=st)
    out = capsys.readouterr().out
    assert "新增 20 人" in out and "新增 0 人，已存在略過 20 人" in out


# ---------- 後台名單管理 ----------
def test_admin_staff_manage_practitioners(app):
    for who in ("admin", "clerk"):
        c = login(app, who)
        tok = csrf_of(c)
        name = f"新人{who}"
        assert c.post("/staff/practitioners", data={"name": name, "title": "社工師", "csrf": tok}).status_code == 303
        assert name in c.get("/staff/practitioners").text
    with app.state.sf() as db:
        p = db.execute(select(Practitioner).where(Practitioner.name == "新人admin")).scalar_one()
        assert p.title == "社工師" and p.active and p.user_id is None
    c = login(app, "clerk")
    tok = csrf_of(c)
    r = c.post(f"/staff/practitioners/{p.id}", data={"name": "改名後", "title": "心理師", "active": "0", "csrf": tok})
    assert r.status_code == 303
    with app.state.sf() as db:
        p = db.get(Practitioner, p.id)
        assert (p.name, p.title, p.active) == ("改名後", "心理師", False)
    # 重複姓名、空白、錯誤職稱
    assert c.post("/staff/practitioners", data={"name": "改名後", "title": "心理師", "csrf": tok}).status_code == 400
    assert c.post("/staff/practitioners", data={"name": " ", "title": "心理師", "csrf": tok}).status_code == 400
    assert c.post("/staff/practitioners", data={"name": "某人", "title": "醫師", "csrf": tok}).status_code == 400
    # 連結的登入帳號必須是 therapist 角色
    with app.state.sf() as db:
        admin_id = db.execute(select(User).where(User.username == "admin")).scalar_one().id
    assert c.post("/staff/practitioners", data={"name": "某人", "title": "心理師", "user_id": str(admin_id),
                                                 "csrf": tok}).status_code == 400


def test_practitioner_permissions_and_csrf(app):
    t = login(app, "t1")
    assert t.get("/staff/practitioners").status_code == 403
    assert t.post("/staff/practitioners", data={"name": "x", "title": "心理師", "csrf": "bad"}).status_code == 403
    c = login(app, "clerk")
    assert c.post("/staff/practitioners", data={"name": "x", "title": "心理師", "csrf": "bad"}).status_code == 403
    assert TestClient(app, follow_redirects=False).get("/staff/practitioners").status_code == 303


# ---------- 指派與列印 ----------
def test_assign_and_labels(app, public):
    submit(public)
    pid = add_prac(app, "呂孟育", "社工師")
    stopped = add_prac(app, "已停用者", "心理師", active=False)
    c = login(app, "clerk")
    tok = csrf_of(c)
    d = c.get("/staff/submissions/1").text
    assert "指派給心理師/社工師" in d and "社工師 呂孟育" in d and "已停用者" not in d and "指派心理師" not in d
    assert c.post("/staff/submissions/1/assign", data={"practitioner_id": stopped, "csrf": tok}).status_code == 400
    assert c.post("/staff/submissions/1/assign", data={"practitioner_id": "999", "csrf": tok}).status_code == 400
    assert c.post("/staff/submissions/1/assign", data={"practitioner_id": pid, "csrf": tok}).status_code == 303
    assert "社工師 呂孟育" in c.get("/staff/submissions/1").text
    lst = c.get("/staff/").text
    assert "心理師/社工師" in lst and "社工師 呂孟育" in lst and "指派心理師" not in lst
    assert c.post("/staff/submissions/1/assign", data={"practitioner_id": "", "csrf": tok}).status_code == 303
    assert "未指派" in c.get("/staff/submissions/1").text


def test_assigned_stays_visible_after_deactivation(app, public):
    submit(public)
    pid = add_prac(app, "呂孟育")
    c = login(app, "clerk")
    tok = csrf_of(c)
    c.post("/staff/submissions/1/assign", data={"practitioner_id": pid, "csrf": tok})
    c.post(f"/staff/practitioners/{pid}", data={"name": "呂孟育", "title": "心理師", "active": "0", "csrf": tok})
    assert "呂孟育（已停用）" in c.get("/staff/submissions/1").text
    assert "心理師：呂孟育" in c.get("/staff/submissions/1/print").text


def test_print_soap_author_variants(app, public):
    submit(public)
    html = login(app, "clerk").get("/staff/submissions/1/print").text
    assert "SOAP紀錄" in html and "心理師／社工師：" in html and 'class="blank"' in html   # 未指派：可手寫空白
    p1, p2 = add_prac(app, "呂孟育", "心理師"), add_prac(app, "潘柔靜", "社工師")
    c = login(app, "clerk")
    tok = csrf_of(c)
    c.post("/staff/submissions/1/assign", data={"practitioner_id": p1, "csrf": tok})
    html = c.get("/staff/submissions/1/print").text
    assert re.search(r'soap-by">心理師：呂孟育</span>', html) and "心理師／社工師：" not in html
    c.post("/staff/submissions/1/assign", data={"practitioner_id": p2, "csrf": tok})
    assert re.search(r'soap-by">社工師：潘柔靜</span>', c.get("/staff/submissions/1/print").text)
    css = open("app/static/print.css", encoding="utf-8").read()
    assert re.search(r"\.soap\s*\{[^}]*flex:\s*1 1 auto", css) and "min-height: 276mm" in css


def test_linked_user_keeps_therapist_visibility(app, public):
    submit(public)
    with app.state.sf() as db:
        t1 = db.execute(select(User).where(User.username == "t1")).scalar_one().id
    pid = add_prac(app, "呂孟育", user_id=t1)
    other = add_prac(app, "別人")
    c = login(app, "clerk")
    tok = csrf_of(c)
    assert login(app, "t1").get("/staff/submissions/1").status_code == 404
    c.post("/staff/submissions/1/assign", data={"practitioner_id": pid, "csrf": tok})
    assert login(app, "t1").get("/staff/submissions/1").status_code == 200
    c.post("/staff/submissions/1/assign", data={"practitioner_id": other, "csrf": tok})
    assert login(app, "t1").get("/staff/submissions/1").status_code == 404
    # 事後改連結：已指派的送件可見性跟著變
    c.post("/staff/submissions/1/assign", data={"practitioner_id": pid, "csrf": tok})
    c.post(f"/staff/practitioners/{pid}", data={"name": "呂孟育", "title": "心理師", "active": "1", "csrf": tok})
    assert login(app, "t1").get("/staff/submissions/1").status_code == 404


# ---------- 伴侶案欄位 ----------
def test_form_has_couple_fields(public):
    h = public.get("/").text
    assert 'name="couple_case"' in h and "是否有伴侶案" in h and 'name="partner_name"' in h
    assert 'id="partner-wrap"' in h and "hidden" in h.split('id="partner-wrap"')[1][:200]


def test_couple_validation(app, public):
    r = submit(public, couple_case="是", partner_name="")
    assert r.status_code == 400 and "請填寫伴侶姓名" in r.text
    r = submit(public, couple_case="是", partner_name="　 ")   # 全形空白
    assert r.status_code == 400
    r = submit(public, couple_case="是", partner_name="王小明")   # 與本人同名
    assert r.status_code == 400 and "不可與本人" in r.text
    r = submit(public, couple_case="也許")
    assert r.status_code == 400
    assert submit(public, couple_case="否", partner_name="亂填的").status_code == 303   # 選否：伴侶姓名被清掉
    assert submit(public).status_code == 303                                            # 不選：維持原行為
    assert submit(public, name="丙", couple_case="是", partner_name="　李小華　").status_code == 303
    with app.state.sf() as db:
        subs = db.execute(select(Submission).order_by(Submission.id)).scalars().all()
        v = app.state.vault
        assert [v.decrypt(s.payload_enc).get("partner_name") for s in subs] == ["", "", "李小華"]
        assert subs[0].partner_idx is None and subs[2].partner_idx == v.blind("partner", norm_name("李小華"))


def test_partner_name_encrypted_at_rest(app, public):
    submit(public, couple_case="是", partner_name="獨特伴侶名稱")
    raw = open(app.state.settings.database_url.split("///")[1], "rb").read()
    assert "獨特伴侶名稱".encode() not in raw


def test_couple_shown_in_detail_list_print_csv(app, public):
    submit(public, couple_case="是", partner_name="李小華")
    c = login(app, "clerk")
    d = c.get("/staff/submissions/1").text
    assert "是否有伴侶案" in d and "伴侶姓名" in d and "李小華" in d
    assert "李小華" in c.get("/staff/submissions/1/print").text
    assert "李小華" not in c.get("/staff/").text      # 列表只標示有無，不顯示伴侶姓名
    assert "李小華" in c.get("/staff/export.csv").text


def test_no_couple_hides_print_row(app, public):
    submit(public, couple_case="否")
    assert "伴侶案</th>" not in login(app, "clerk").get("/staff/submissions/1/print").text


# ---------- 配對 ----------
def page(c, sid):
    return c.get(f"/staff/submissions/{sid}").text


def test_pair_both_fill_each_other(app, public):
    submit(public, name="甲甲", couple_case="是", partner_name="乙乙")
    submit(public, name="乙乙", couple_case="是", partner_name="甲甲", mobile="0911222333")
    c = login(app, "clerk")
    for sid, other in ((1, "乙乙"), (2, "甲甲")):
        h = page(c, sid)
        assert "已連結" in h and f"/staff/submissions/{3 - sid}" in h and other in h


def test_pair_one_sided_both_directions(app, public):
    submit(public, name="甲甲", couple_case="是", partner_name="乙乙")
    submit(public, name="乙乙")                          # 乙沒填伴侶案
    c = login(app, "clerk")
    assert "已連結" in page(c, 1) and "/staff/submissions/2" in page(c, 1)   # A 填 B
    h = page(c, 2)
    assert "已連結" in h and "/staff/submissions/1" in h and "伴侶案" in h   # B 的頁面也知道


def test_pair_waiting_when_other_missing(app, public):
    submit(public, name="甲甲", couple_case="是", partner_name="乙乙")
    h = page(login(app, "clerk"), 1)
    assert "未連結" in h and "對方尚未填表" in h


def test_pair_name_mismatch_not_linked(app, public):
    submit(public, name="甲甲", couple_case="是", partner_name="乙乙")
    submit(public, name="乙丙")                          # 名字差一個字：不可模糊配對
    c = login(app, "clerk")
    assert "未連結" in page(c, 1) and "已連結" not in page(c, 1)
    assert "已連結" not in page(c, 2)


def test_pair_duplicate_names_not_linked(app, public):
    submit(public, name="甲甲", couple_case="是", partner_name="乙乙")
    submit(public, name="乙乙", mobile="0911000001")
    submit(public, name="乙乙", mobile="0911000002")
    c = login(app, "clerk")
    h = page(c, 1)
    assert "未連結" in h and "2 筆同名" in h and "已連結" not in h
    # 反向：同名的乙乙們各自看，不會被甲指向（甲指的是哪個乙無法確定）
    assert "已連結" not in page(c, 2) and "已連結" not in page(c, 3)


def test_pair_reverse_with_duplicate_own_name_not_linked(app, public):
    submit(public, name="甲甲", couple_case="是", partner_name="乙乙")
    submit(public, name="乙乙", mobile="0911000001")
    submit(public, name="乙乙", mobile="0911000002")
    c = login(app, "clerk")
    h = page(c, 2)
    assert "未連結" in h and "同名" in h


def test_pair_conflict_other_names_someone_else(app, public):
    submit(public, name="甲甲", couple_case="是", partner_name="乙乙")
    submit(public, name="乙乙", couple_case="是", partner_name="丙丙")
    c = login(app, "clerk")
    assert "未連結" in page(c, 1) and "不符" in page(c, 1)


def test_pair_whitespace_normalized(app, public):
    submit(public, name="甲甲", couple_case="是", partner_name="　乙乙 ")
    submit(public, name="乙乙")
    assert "已連結" in page(login(app, "clerk"), 1)
    assert norm_name("Ａｎｎａ　Lee ") == "anna lee" and norm_name("王小明") != norm_name("王小名")


def test_pair_therapist_sees_link_only_if_visible(app, public):
    submit(public, name="甲甲", couple_case="是", partner_name="乙乙")
    submit(public, name="乙乙")
    with app.state.sf() as db:
        t1 = db.execute(select(User).where(User.username == "t1")).scalar_one().id
    pid = add_prac(app, "呂孟育", user_id=t1)
    c = login(app, "clerk")
    c.post("/staff/submissions/1/assign", data={"practitioner_id": pid, "csrf": csrf_of(c)})
    h = page(login(app, "t1"), 1)
    assert "已連結" in h and "/staff/submissions/2" not in h and "對方姓名" not in h   # 乙不是指派給 t1 的


def test_no_couple_no_card(app, public):
    submit(public)
    assert "伴侶案</h2>" not in page(login(app, "clerk"), 1)


# ---------- migration ----------
OLD_DDL = """
CREATE TABLE users (id INTEGER NOT NULL PRIMARY KEY, username VARCHAR(50) NOT NULL UNIQUE, display_name VARCHAR(50) NOT NULL, password_hash VARCHAR(100) NOT NULL, role VARCHAR(20) NOT NULL, active BOOLEAN NOT NULL);
CREATE TABLE submissions (id INTEGER NOT NULL PRIMARY KEY, created_at DATETIME NOT NULL, form_date DATE NOT NULL, name VARCHAR(50) NOT NULL, payload_enc TEXT NOT NULL, mobile_idx VARCHAR(64) NOT NULL, id_idx VARCHAR(64) NOT NULL, ip_hash VARCHAR(64) NOT NULL, consent_at DATETIME NOT NULL, processed BOOLEAN NOT NULL, processed_by INTEGER, processed_at DATETIME, assigned_to INTEGER);
CREATE INDEX ix_submissions_form_date ON submissions (form_date);
CREATE INDEX ix_submissions_name ON submissions (name);
CREATE INDEX ix_submissions_assigned_to ON submissions (assigned_to);
"""


def test_migration_adds_columns_keeps_rows_and_is_repeatable(tmp_path):
    from tests.conftest import VALID, prod_settings
    st = prod_settings(tmp_path)
    path = st.database_url.split("///")[1]
    from app.crypto import Vault
    v = Vault(*st.derived_keys())
    data = {k: x for k, x in VALID.items() if k not in ("name", "consent")}
    data.update(birth_y=80, birth_m=5, birth_d=20, ec_relation_other="")
    con = sqlite3.connect(path)
    con.executescript(OLD_DDL)
    for i in range(1, 6):
        con.execute("INSERT INTO submissions (id,created_at,form_date,name,payload_enc,mobile_idx,id_idx,ip_hash,consent_at,processed)"
                    " VALUES (?,?,?,?,?,?,?,?,?,0)",
                    (i, "2026-12-01 01:00:00", "2026-12-01", f"舊個案{i}", v.encrypt(data), "m", "i", "", "2026-12-01 01:00:00"))
    con.commit()
    con.close()
    for _ in range(3):   # 重複啟動（重複執行 migration）不出錯
        app = create_app(st)
    con = sqlite3.connect(path)
    cols = {r[1] for r in con.execute("PRAGMA table_info(submissions)")}
    assert {"practitioner_id", "partner_idx"} <= cols
    assert con.execute("SELECT COUNT(*) FROM submissions WHERE practitioner_id IS NULL AND partner_idx IS NULL").fetchone()[0] == 5
    assert con.execute("SELECT COUNT(*) FROM practitioners").fetchone()[0] == 0   # 啟動不會自動灌名單
    con.close()
    from app.security import hash_password
    with app.state.sf() as db:
        db.add(User(username="clerk", display_name="c", role="staff", password_hash=hash_password("password12345")))
        db.commit()
    c = login(app, "clerk", base_url="https://x.test")
    h = c.get("/intake/staff/submissions/3").text
    assert "舊個案3" in h and "未指派" in h and "伴侶案</h2>" not in h
    assert "舊個案1" in c.get("/intake/staff/").text and c.get("/intake/staff/submissions/3/print").status_code == 200
    assert c.get("/intake/staff/export.csv").status_code == 200


def test_reindex_rebuilds_partner_idx(tmp_path):
    from tests.conftest import prod_settings
    st = prod_settings(tmp_path)
    app = create_app(st)
    c = TestClient(app, follow_redirects=False, base_url="https://x.test")
    from tests.conftest import VALID
    d = dict(VALID, couple_case="是", partner_name="李小華")
    assert c.post("/intake/submit", data=d).status_code == 303
    with app.state.sf() as db:
        s = db.get(Submission, 1)
        want = s.partner_idx
        s.partner_idx = None
        db.commit()
    cli.main(["reindex"], settings=st)
    with app.state.sf() as db:
        assert db.get(Submission, 1).partner_idx == want and want


def test_practitioners_page_is_table(app):
    c = login(app, "admin")
    tok = csrf_of(c)
    with app.state.sf() as db:
        t1 = db.execute(select(User).where(User.username == "t1")).scalar_one()
        db.add(Practitioner(name="連結甲", title="心理師", active=True, user_id=t1.id))
        db.add(Practitioner(name="停用乙", title="社工師", active=False))
        db.commit()
    r = c.get("/staff/practitioners")
    h = r.text
    assert r.status_code == 200 and "<table" in h
    for th in ("<th>姓名</th>", "<th>職稱</th>", "<th>狀態</th>", "<th>連結登入帳號</th>"):
        assert th in h
    assert "連結甲" in h and "停用乙" in h and f"（{t1.username}）" in h
    assert "data-edit=" in h and 'data-pedit=' in h and f'name="csrf" value="{tok}"' in h
    assert "<script" not in h.replace('<script src="', "")   # 不使用行內 script（CSP）
