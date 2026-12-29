"""維運指令。用法：python cli.py <指令> --help"""
import argparse
import getpass
import sys

from sqlalchemy import select

from app.backup import run_backup
from app.config import Settings
from app.couple import norm_name
from app.crypto import Vault
from app.db import make_session_factory, sqlite_path
from app.migrate import migrate_legacy
from app.practitioners import seed_practitioners
from app.models import ROLES, AuthSession, Submission, User
from app.security import hash_password


def build_parser():
    p = argparse.ArgumentParser(prog="cli.py")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-user", help="建立工作人員帳號")
    c.add_argument("--username", required=True)
    c.add_argument("--name", help="顯示名稱，預設同帳號")
    c.add_argument("--role", choices=ROLES, default="admin")
    pw = c.add_mutually_exclusive_group()
    pw.add_argument("--password", help="不建議（會出現在行程列表）；省略則互動輸入")
    pw.add_argument("--password-stdin", action="store_true", help="從 stdin 讀取密碼")
    c.add_argument("--allow-weak", action="store_true", help="僅開發用：略過密碼長度檢查；production 不可用")
    s = sub.add_parser("set-password", help="重設密碼並登出該帳號所有 session")
    s.add_argument("--username", required=True)
    s.add_argument("--password-stdin", action="store_true")
    sub.add_parser("migrate", help="把舊版明文資料庫轉成加密格式")
    sub.add_parser("rotate-keys", help="用 INTAKE_ENCRYPTION_KEY 的第一把金鑰重新加密所有資料")
    sub.add_parser("reindex", help="更換 INTAKE_HMAC_KEY 後重建搜尋索引")
    sub.add_parser("backup", help="立即備份資料庫")
    sub.add_parser("seed-practitioners", help="補上心理師/社工師名單（只新增不存在的姓名，可重複執行）")
    return p


def read_password(args, prompt="密碼: "):
    if getattr(args, "password_stdin", False):
        return sys.stdin.readline().rstrip("\r\n")
    if getattr(args, "password", None):
        return args.password
    return getpass.getpass(prompt)


def main(argv=None, settings: Settings | None = None):
    a = build_parser().parse_args(argv)
    st = (settings or Settings.from_env()).finalize(web=False)
    vault = Vault(*st.derived_keys())
    if a.cmd == "backup":
        path = sqlite_path(st.database_url)
        if not path:
            sys.exit("只支援 SQLite")
        print("已備份：", run_backup(path, st.backup_dir, st.backup_keep))
        return
    if a.cmd == "migrate":
        print(migrate_legacy(st.database_url, vault))
        return
    sf = make_session_factory(st.database_url)
    if a.cmd == "seed-practitioners":
        added, skipped = seed_practitioners(sf)
        print(f"心理師/社工師名單：新增 {added} 人，已存在略過 {skipped} 人")
    elif a.cmd == "create-user":
        if a.allow_weak and st.production:
            sys.exit("production 環境不可使用 --allow-weak")
        pw = read_password(a, f"密碼（至少 {st.min_password_len} 碼）: ")
        if len(pw) < st.min_password_len and not a.allow_weak:
            sys.exit(f"密碼至少 {st.min_password_len} 碼")
        with sf() as db:
            if db.execute(select(User).where(User.username == a.username)).first():
                sys.exit("帳號已存在")
            db.add(User(username=a.username, display_name=a.name or a.username,
                        password_hash=hash_password(pw), role=a.role))
            db.commit()
        print(f"已建立 {a.role} 帳號：{a.username}")
    elif a.cmd == "set-password":
        pw = read_password(a, f"新密碼（至少 {st.min_password_len} 碼）: ")
        if len(pw) < st.min_password_len:
            sys.exit(f"密碼至少 {st.min_password_len} 碼")
        with sf() as db:
            u = db.execute(select(User).where(User.username == a.username)).scalar_one_or_none()
            if not u:
                sys.exit("找不到帳號")
            u.password_hash = hash_password(pw)
            for s in db.execute(select(AuthSession).where(AuthSession.user_id == u.id)).scalars():
                db.delete(s)
            db.commit()
        print("已重設密碼並登出所有裝置")
    elif a.cmd in ("rotate-keys", "reindex"):
        n = 0
        with sf() as db:
            for s in db.execute(select(Submission)).scalars():
                if a.cmd == "rotate-keys":
                    s.payload_enc = vault.rotate(s.payload_enc)
                else:
                    d = vault.decrypt(s.payload_enc)
                    s.mobile_idx = vault.blind("mobile", d.get("mobile") or d.get("home_area", "") + d.get("home_phone", ""))
                    s.id_idx = vault.blind("id", d["id_number"].upper())
                    pn = d.get("partner_name") if d.get("couple_case") == "是" else ""
                    s.partner_idx = vault.blind("partner", norm_name(pn)) if pn else None
                n += 1
            db.commit()
        print(f"已處理 {n} 筆")


if __name__ == "__main__":
    main()
