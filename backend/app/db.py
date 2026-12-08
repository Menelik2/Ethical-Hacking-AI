from __future__ import annotations

import os
from collections.abc import Generator

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./ethical_hacking_ai.db")
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, pool_pre_ping=True, connect_args=connect_args)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    from . import models  # noqa: F401
    config = Config("alembic.ini")
    config.set_main_option("sqlalchemy.url", DATABASE_URL.replace("%", "%%"))
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    if existing_tables and "alembic_version" not in existing_tables:
        # Legacy create-all databases already contain the pre-queue schema.
        # Create any missing baseline tables, stamp that known baseline, then
        # apply newer migrations so existing scan tables gain queue columns.
        baseline_tables = ("users", "domain_challenges", "verified_domains", "scans", "audit_events", "rate_limit_buckets")
        Base.metadata.create_all(bind=engine, tables=[Base.metadata.tables[name] for name in baseline_tables])
        command.stamp(config, "0002_rate_limit_buckets")
        command.upgrade(config, "head")
    else:
        command.upgrade(config, "head")
