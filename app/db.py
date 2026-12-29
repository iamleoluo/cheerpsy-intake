import os
import sqlite3

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from sqlalchemy.pool import StaticPool


class Base(DeclarativeBase):
    pass


def sqlite_path(url: str) -> str | None:
    if not url.startswith("sqlite") or ":memory:" in url:
        return None
    return url.split("///", 1)[1]


def make_session_factory(url: str):
    kwargs = {}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 15}
        if ":memory:" in url:
            kwargs["poolclass"] = StaticPool
        else:
            p = sqlite_path(url)
            os.makedirs(os.path.dirname(os.path.abspath(p)), exist_ok=True)
    engine = create_engine(url, **kwargs)
    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _pragmas(conn, _):
            if isinstance(conn, sqlite3.Connection):
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA busy_timeout=15000")
    from . import models  # noqa: F401  (register tables)

    Base.metadata.create_all(engine)
    if url.startswith("sqlite"):
        _add_missing_columns(engine)
    p = sqlite_path(url) if url.startswith("sqlite") else None
    if p and os.path.exists(p):
        os.chmod(p, 0o600)
    return sessionmaker(bind=engine, expire_on_commit=False)


# 舊資料庫補欄位（create_all 不會改既有資料表）。可重複執行；新欄位皆可為 NULL，舊資料不受影響。
_NEW_COLUMNS = {
    "submissions": [("practitioner_id", "INTEGER REFERENCES practitioners(id)"), ("partner_idx", "VARCHAR(64)")],
}
_NEW_INDEXES = [("ix_submissions_practitioner_id", "submissions", "practitioner_id"),
                ("ix_submissions_partner_idx", "submissions", "partner_idx")]


def _add_missing_columns(engine):
    with engine.begin() as conn:
        for table, cols in _NEW_COLUMNS.items():
            have = {r[1] for r in conn.exec_driver_sql(f"PRAGMA table_info({table})")}
            for name, ddl in cols:
                if name not in have:
                    conn.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")
        for ix, table, col in _NEW_INDEXES:
            conn.exec_driver_sql(f"CREATE INDEX IF NOT EXISTS {ix} ON {table} ({col})")
