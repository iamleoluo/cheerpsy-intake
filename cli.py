"""建立工作人員帳號：python cli.py create-user --username admin --role admin"""
import argparse
import getpass
import sys

from sqlalchemy import select

from app.config import Settings
from app.db import make_session_factory
from app.models import ROLES, User
from app.security import hash_password


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-user")
    c.add_argument("--username", required=True)
    c.add_argument("--name", help="顯示名稱，預設同帳號")
    c.add_argument("--role", choices=ROLES, default="admin")
    c.add_argument("--password", help="不建議；省略會互動輸入")
    c.add_argument("--allow-weak", action="store_true", help="僅開發用：略過密碼長度檢查")
    a = p.parse_args()
    pw = a.password or getpass.getpass("密碼（至少 10 碼）: ")
    if len(pw) < 10 and not a.allow_weak:
        sys.exit("密碼至少 10 碼")
    sf = make_session_factory(Settings.from_env().database_url)
    with sf() as db:
        if db.execute(select(User).where(User.username == a.username)).first():
            sys.exit("帳號已存在")
        db.add(User(username=a.username, display_name=a.name or a.username,
                    password_hash=hash_password(pw), role=a.role))
        db.commit()
    print(f"已建立 {a.role} 帳號：{a.username}")


if __name__ == "__main__":
    main()
