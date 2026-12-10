"""
Async database session factory.

Usage:
    engine = make_engine(db_url)
    await init_db(engine)                    # creates tables (dev / test only)
    SessionFactory = make_session_factory(engine)

    async with SessionFactory() as session:
        repo = ScanRepository(session)
        ...

Production note: use Alembic migrations (`alembic upgrade head`) instead of
`init_db()` to evolve an existing schema. `init_db()` is for fresh environments
and tests only.
"""

from __future__ import annotations

from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker
from sqlmodel import SQLModel

# Import all models so SQLModel.metadata knows about them before create_all.
import database.models  # noqa: F401


def make_engine(db_url: str, echo: bool = False):
    """Create an async engine.

    For PostgreSQL:  "postgresql+asyncpg://user:pass@host/dbname"
    For SQLite:      "sqlite+aiosqlite:///./recon.db"
    For tests:       "sqlite+aiosqlite://"   (in-memory)

    SQLite concurrency: a file-backed SQLite DB is put in WAL mode with a
    busy_timeout on every connection. Without this, readers block for the whole
    duration of any writer's transaction — so while scans write thousands of
    events the web API's read endpoints (overview/assets/vulns) stall for
    seconds. WAL lets readers proceed concurrently with a single writer, and
    busy_timeout makes a momentary lock wait briefly instead of erroring. These
    pragmas are per-connection and SQLite-only (no effect on PostgreSQL); WAL on
    an in-memory test DB is a harmless no-op.
    """
    engine = create_async_engine(db_url, echo=echo, future=True)
    if db_url.startswith("sqlite"):
        @event.listens_for(engine.sync_engine, "connect")
        def _set_sqlite_pragmas(dbapi_conn, _record):  # pragma: no cover - thin DBAPI glue
            cursor = dbapi_conn.cursor()
            try:
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA busy_timeout=5000")
                cursor.execute("PRAGMA synchronous=NORMAL")
            finally:
                cursor.close()
    return engine


def make_session_factory(engine):
    """Return an async session factory."""
    return sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


async def init_db(engine) -> None:
    """Create all tables from SQLModel metadata. Use for dev/tests only.

    Concurrency: when several scan workers start at once against a fresh DB they
    each run this, and `create_all`'s check-then-create is not atomic across
    connections/processes — the loser of the race can hit "table ... already
    exists" and crash the scan. The WAL + busy_timeout pragmas in `make_engine`
    make the second initializer wait for the first instead of racing; this guard
    is the backstop, treating a concurrent "already exists" as success (the
    winner is creating the schema).
    """
    from sqlalchemy.exc import OperationalError
    try:
        async with engine.begin() as conn:
            await conn.run_sync(SQLModel.metadata.create_all)
    except OperationalError as exc:  # pragma: no cover - timing-dependent race
        if "already exists" in str(exc).lower():
            return
        raise


async def drop_db(engine) -> None:
    """Drop all tables. Tests only."""
    async with engine.begin() as conn:
        await conn.run_sync(SQLModel.metadata.drop_all)
