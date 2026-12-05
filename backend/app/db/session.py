"""
app/db/session.py

SQLAlchemy database session management for SQLite.
Configured with migration-friendly patterns so SQLite can be swapped for MySQL/PostgreSQL.
"""

import os
import sqlite3
from typing import Generator
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import declarative_base, sessionmaker, Session

# Default SQLite database path
DATABASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "data"))
os.makedirs(DATABASE_DIR, exist_ok=True)

SQLITE_DB_PATH = os.path.join(DATABASE_DIR, "roottrace.db")
DATABASE_URL = os.environ.get("DATABASE_URL", f"sqlite:///{SQLITE_DB_PATH}")

# SQLite requires check_same_thread=False for FastAPI multithreaded requests
connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}

engine = create_engine(
    DATABASE_URL,
    connect_args=connect_args,
    echo=False,
    future=True,
)


@event.listens_for(engine, "connect")
def configure_sqlite_connection(dbapi_connection, connection_record):
    """
    Enforces SQLite reliability and concurrency settings for every database connection:
    - PRAGMA foreign_keys=ON: Enforces relational integrity and cascading operations.
    - PRAGMA journal_mode=WAL: Enables Write-Ahead Logging for concurrent readers/writers.
    - PRAGMA busy_timeout=10000: Sets busy timeout to 10 seconds to handle lock contention.
    - PRAGMA synchronous=NORMAL: Safe and fast synchronization when operating in WAL mode.
    """
    if isinstance(dbapi_connection, sqlite3.Connection):
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=10000")
            cursor.execute("PRAGMA synchronous=NORMAL")
        finally:
            cursor.close()


SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
    future=True,
)

Base = declarative_base()


def get_db() -> Generator[Session, None, None]:
    """
    FastAPI dependency that yields a SQLAlchemy database session and ensures cleanup.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db() -> None:
    """Initialize all tables defined in ORM models and migrate missing columns."""
    import app.models.db  # noqa: F401 - ensure models are imported before creating tables
    Base.metadata.create_all(bind=engine)

    # Auto-migrate SQLite columns if table already existed from prior phases
    if str(engine.url).startswith("sqlite"):
        try:
            with engine.connect() as conn:
                res = conn.exec_driver_sql("PRAGMA table_info(findings)")
                existing_cols = {row[1] for row in res.fetchall()}
                if existing_cols:
                    needed_cols = [
                        ("cve_id", "VARCHAR(64)"),
                        ("ghsa_ids", "TEXT DEFAULT '[]'"),
                        ("osv_ids", "TEXT DEFAULT '[]'"),
                        ("related_records", "TEXT DEFAULT '[]'"),
                        ("affected_range", "VARCHAR(255)"),
                        ("cvss_vector", "VARCHAR(128)"),
                        ("cvss_severity", "VARCHAR(32)"),
                        ("cvss_score_source", "VARCHAR(32)"),
                        ("epss_percentile", "FLOAT"),
                        ("kev_date_added", "VARCHAR(64)"),
                        ("dependency_path", "TEXT DEFAULT '[]'"),
                    ]
                    for col_name, col_type in needed_cols:
                        if col_name not in existing_cols:
                            conn.exec_driver_sql(f"ALTER TABLE findings ADD COLUMN {col_name} {col_type}")
                    conn.commit()
        except Exception:
            pass
