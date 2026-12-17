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
    p = sqlite_path(url) if url.startswith("sqlite") else None
    if p and os.path.exists(p):
        os.chmod(p, 0o600)
    return sessionmaker(bind=engine, expire_on_commit=False)
