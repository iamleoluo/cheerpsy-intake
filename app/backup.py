"""SQLite 線上備份（sqlite3 backup API）。備份內的個資仍是加密狀態；金鑰不在備份內。"""
import os
import re
import sqlite3
import threading
import time
from datetime import datetime

PATTERN = re.compile(r"^intake-\d{8}-\d{6}\.db$")


def run_backup(db_path: str, backup_dir: str, keep: int = 14) -> str:
    os.makedirs(backup_dir, mode=0o700, exist_ok=True)
    dest = os.path.join(backup_dir, datetime.now().strftime("intake-%Y%m%d-%H%M%S.db"))
    src = sqlite3.connect(db_path, timeout=30)
    try:
        dst = sqlite3.connect(dest)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    os.chmod(dest, 0o600)
    files = sorted(f for f in os.listdir(backup_dir) if PATTERN.match(f))
    for old in files[:-keep] if keep > 0 else []:
        os.remove(os.path.join(backup_dir, old))
    return dest


def latest_age(backup_dir: str) -> float | None:
    if not os.path.isdir(backup_dir):
        return None
    files = [f for f in os.listdir(backup_dir) if PATTERN.match(f)]
    if not files:
        return None
    return time.time() - max(os.path.getmtime(os.path.join(backup_dir, f)) for f in files)


def start_scheduler(db_path: str, backup_dir: str, keep: int, interval: int, check_every: int = 600):
    """背景執行緒：距離上次備份超過 interval 秒就備份一次（啟動時也會檢查）。"""
    def loop():
        while True:
            try:
                age = latest_age(backup_dir)
                if age is None or age >= interval:
                    run_backup(db_path, backup_dir, keep)
            except Exception as exc:  # 備份失敗不能讓服務掛掉
                print(f"[backup] failed: {type(exc).__name__}", flush=True)
            time.sleep(check_every)

    t = threading.Thread(target=loop, name="intake-backup", daemon=True)
    t.start()
    return t
