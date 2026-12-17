import json
import os
import sqlite3
import time

from fastapi.testclient import TestClient

import cli
from app.backup import latest_age, run_backup
from app.config import Settings
from app.crypto import Vault
from app.main import create_app
from app.migrate import migrate_legacy
from app.models import Submission
from tests.conftest import VALID, csrf_of, login, make_app, prod_settings, seed_users, submit


def raw_bytes(path):
    out = b""
    for suffix in ("", "-wal"):
        if os.path.exists(path + suffix):
            out += open(path + suffix, "rb").read()
    return out


def test_sensitive_fields_not_plaintext_on_disk(tmp_path, public=None):
    app = make_app(tmp_path)
    c = TestClient(app, follow_redirects=False)
    assert submit(c).status_code == 303
    raw = raw_bytes(f"{tmp_path}/t.db")
    assert "王小明".encode() in raw                      # 姓名維持明文（對照組，證明掃描有效）
    for secret in ("A123456789", "0912345678", "0922333444", "最近睡不好", "忠孝東路", "a@b.com",
                   "23456789", "王大明"):
        assert secret.encode() not in raw, secret
    with app.state.sf() as db:
        s = db.query(Submission).one()
        assert s.payload_enc.startswith("gAAAA") and len(s.mobile_idx) == 64 and s.mobile_idx != "0912345678"
        assert app.state.vault.decrypt(s.payload_enc)["id_number"] == "A123456789"


def test_search_by_name_mobile_id_with_encryption(tmp_path):
    app = make_app(tmp_path)
    c = TestClient(app, follow_redirects=False)
    submit(c)
    submit(c, name="李四", mobile="0955123456", id_number="B123456789" if False else "A123456789")
    st = login(app, "clerk")
    assert "王小明" in st.get("/staff/?q=王").text
    r = st.get("/staff/?q=0912345678").text
    assert "王小明" in r and "李四" not in r
    r = st.get("/staff/?q=A123456789").text           # 身分證完整比對
    assert "王小明" in r and "李四" in r
    assert "王小明" not in st.get("/staff/?q=A12345678").text   # 片段不比對
    assert "王小明" not in st.get("/staff/?q=0912").text


def test_db_file_permissions(tmp_path):
    make_app(tmp_path)
    assert oct(os.stat(f"{tmp_path}/t.db").st_mode & 0o777) == "0o600"


def test_key_rotation_and_reindex(tmp_path):
    from cryptography.fernet import Fernet
    k_old, k_new = Fernet.generate_key().decode(), Fernet.generate_key().decode()
    st = prod_settings(tmp_path, encryption_key=k_old, base_path="")
    app = create_app(st)
    seed_users(app)
    submit(TestClient(app, follow_redirects=False, base_url="https://x.test"))
    # 換金鑰：新金鑰在前、舊金鑰在後 → 仍可解密；rotate-keys 後只用新金鑰
    st2 = prod_settings(tmp_path, encryption_key=f"{k_new},{k_old}", base_path="")
    st2.database_url = st.database_url
    app2 = create_app(st2)
    with app2.state.sf() as db:
        assert app2.state.vault.decrypt(db.query(Submission).one().payload_enc)["mobile"] == "0912345678"
    cli.main(["rotate-keys"], settings=st2)
    st3 = prod_settings(tmp_path, encryption_key=k_new, base_path="")
    st3.database_url = st.database_url
    app3 = create_app(st3)
    with app3.state.sf() as db:
        assert app3.state.vault.decrypt(db.query(Submission).one().payload_enc)["id_number"] == "A123456789"
    # 舊金鑰單獨已無法解密
    import pytest
    from cryptography.fernet import InvalidToken
    with app3.state.sf() as db:
        tok = db.query(Submission).one().payload_enc
    with pytest.raises(InvalidToken):
        Vault(k_old, "h" * 40).decrypt(tok)
    # 換 HMAC 金鑰後重建索引，搜尋仍可用
    st4 = prod_settings(tmp_path, encryption_key=k_new, hmac_key="Z" * 40, base_path="")
    st4.database_url = st.database_url
    cli.main(["reindex"], settings=st4)
    app4 = create_app(st4)
    c = login(app4, "clerk", base_url="https://x.test")
    assert "王小明" in c.get("/staff/?q=0912345678").text


LEGACY_DDL = """
CREATE TABLE users (id INTEGER PRIMARY KEY, username VARCHAR(50) UNIQUE, display_name VARCHAR(50), password_hash VARCHAR(100), role VARCHAR(20), active BOOLEAN);
CREATE TABLE submissions (id INTEGER NOT NULL PRIMARY KEY, created_at DATETIME NOT NULL, form_date DATE NOT NULL, name VARCHAR(50) NOT NULL, mobile VARCHAR(20) NOT NULL, data JSON NOT NULL, consent_at DATETIME NOT NULL, processed BOOLEAN NOT NULL, processed_by INTEGER, processed_at DATETIME, assigned_to INTEGER);
CREATE INDEX ix_submissions_form_date ON submissions (form_date);
CREATE INDEX ix_submissions_name ON submissions (name);
CREATE INDEX ix_submissions_mobile ON submissions (mobile);
CREATE INDEX ix_submissions_assigned_to ON submissions (assigned_to);
CREATE TABLE access_logs (id INTEGER NOT NULL PRIMARY KEY, at DATETIME NOT NULL, user_id INTEGER NOT NULL, submission_id INTEGER, action VARCHAR(30) NOT NULL, detail VARCHAR(200) NOT NULL, ip VARCHAR(64) NOT NULL);
"""


def test_migrate_legacy_plaintext_db(tmp_path):
    path = f"{tmp_path}/legacy.db"
    con = sqlite3.connect(path)
    con.executescript(LEGACY_DDL)
    data = {k: v for k, v in VALID.items() if k not in ("name", "mobile", "consent")}
    data.update(city="台北市", postal="106", ec_relation_other="")
    from app.security import hash_password
    con.execute("INSERT INTO users VALUES (1,'clerk','clerk',?, 'staff',1)", (hash_password("password12345"),))
    con.execute("INSERT INTO submissions VALUES (7,'2026-12-01 01:00:00','2026-12-01','舊資料','0933444555',?,'2026-12-01 01:00:00',0,NULL,NULL,NULL)",
                (json.dumps(data, ensure_ascii=False),))
    con.execute("INSERT INTO access_logs VALUES (1,'2026-12-01 02:00:00',1,7,'view','','127.0.0.1')")
    con.commit()
    con.close()
    st = Settings(database_url=f"sqlite:///{path}", secret_key="test")
    msg = migrate_legacy(st.database_url, Vault(*st.derived_keys()))
    assert "已遷移 1 筆" in msg
    raw = raw_bytes(path)
    assert "舊資料".encode() in raw and b"0933444555" not in raw and b"A123456789" not in raw
    app = create_app(st)
    c = login(app, "clerk") if False else None
    from tests.conftest import get_lt
    c = TestClient(app, follow_redirects=False)
    r = c.post("/staff/login", data={"username": "clerk", "password": "password12345", "lt": get_lt(c)})
    assert r.status_code == 303
    page = c.get("/staff/submissions/7").text
    assert "0933444555" in page and "A123456789" in page           # 解密後可正常檢視
    assert "舊資料" in c.get("/staff/?q=0933444555").text           # blind index 已建立
    assert "已是最新格式" in migrate_legacy(st.database_url, Vault(*st.derived_keys()))   # 可重複執行
    assert any(f.endswith(".bak") for f in os.listdir(tmp_path))


def test_backup_rotation(tmp_path):
    app = make_app(tmp_path)
    submit(TestClient(app, follow_redirects=False))
    bdir = str(tmp_path / "bk")
    made = []
    for i in range(18):
        p = run_backup(f"{tmp_path}/t.db", bdir, keep=14)
        os.rename(p, p.replace(".db", f"{i:02d}.db")) if False else None
        made.append(p)
        time.sleep(0.01)
        # 檔名以秒為單位；同一秒會覆蓋，所以手動改名製造不同時間戳
        newname = os.path.join(bdir, f"intake-20260101-0000{i:02d}.db")
        os.rename(p, newname)
    files = sorted(os.listdir(bdir))
    assert len(files) == 14 and files[-1].endswith("000017.db") and files[0].endswith("000004.db")
    assert oct(os.stat(os.path.join(bdir, files[-1])).st_mode & 0o777) == "0o600"
    con = sqlite3.connect(os.path.join(bdir, files[-1]))
    assert con.execute("select count(*) from submissions").fetchone()[0] == 1   # 備份可還原且為加密內容
    assert b"A123456789" not in open(os.path.join(bdir, files[-1]), "rb").read()
    assert latest_age(bdir) is not None


def test_backup_scheduler_runs_on_startup(tmp_path):
    bdir = str(tmp_path / "auto")
    make_app(tmp_path, backup_enabled=True, backup_dir=bdir, backup_keep=14)
    for _ in range(50):
        if os.path.isdir(bdir) and os.listdir(bdir):
            break
        time.sleep(0.1)
    assert os.listdir(bdir)
