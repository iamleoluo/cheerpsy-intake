"""把舊版（明文 data／mobile 欄位）的資料庫就地轉成加密格式。"""
import json
import os
import sqlite3
from datetime import datetime

from .crypto import Vault
from .db import make_session_factory, sqlite_path


def _cols(conn, table):
    return {r[1]: r for r in conn.execute(f"PRAGMA table_info({table})")}


def _drop_indexes(conn, table):
    for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name=? "
                                "AND name NOT LIKE 'sqlite_%'", (table,)).fetchall():
        conn.execute(f'DROP INDEX "{name}"')


def migrate_legacy(url: str, vault: Vault) -> str:
    path = sqlite_path(url)
    if not path or not os.path.exists(path):
        return "沒有需要遷移的資料庫"
    conn = sqlite3.connect(path)
    sub_cols = _cols(conn, "submissions")
    log_cols = _cols(conn, "access_logs")
    legacy_sub = "data" in sub_cols
    legacy_log = bool(log_cols) and log_cols["user_id"][3] == 1  # NOT NULL → 舊版
    if not legacy_sub and not legacy_log:
        conn.close()
        return "已是最新格式，無需遷移"
    bak = f"{path}.pre-migrate-{datetime.now():%Y%m%d%H%M%S}.bak"
    b = sqlite3.connect(bak)
    conn.backup(b)
    b.close()
    os.chmod(bak, 0o600)
    for t, flag in (("submissions", legacy_sub), ("access_logs", legacy_log)):
        if flag:
            _drop_indexes(conn, t)
            conn.execute(f"ALTER TABLE {t} RENAME TO {t}_legacy")
    conn.commit()
    conn.close()
    make_session_factory(url)  # 建立新格式資料表
    conn = sqlite3.connect(path)
    n = 0
    if legacy_sub:
        for r in conn.execute("SELECT id, created_at, form_date, name, mobile, data, consent_at, processed, "
                              "processed_by, processed_at, assigned_to FROM submissions_legacy").fetchall():
            data = json.loads(r[5]) if isinstance(r[5], str) else r[5]
            data["mobile"] = r[4]
            conn.execute(
                "INSERT INTO submissions (id, created_at, form_date, name, payload_enc, mobile_idx, id_idx, ip_hash,"
                " consent_at, processed, processed_by, processed_at, assigned_to) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (r[0], r[1], r[2], r[3], vault.encrypt(data), vault.blind("mobile", r[4]),
                 vault.blind("id", str(data.get("id_number", "")).upper()), "", r[6], r[7], r[8], r[9], r[10]))
            n += 1
        conn.execute("DROP TABLE submissions_legacy")
    if legacy_log:
        conn.execute("INSERT INTO access_logs (id, at, user_id, submission_id, action, detail, ip) "
                     "SELECT id, at, user_id, submission_id, action, detail, ip FROM access_logs_legacy")
        conn.execute("DROP TABLE access_logs_legacy")
    conn.commit()
    conn.execute("VACUUM")  # 讓舊明文頁面不殘留在資料庫檔
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")  # WAL 模式下也要清掉 -wal 內的舊頁面
    conn.close()
    return f"已遷移 {n} 筆資料；遷移前備份（含明文，確認無誤後請刪除）：{bak}"
