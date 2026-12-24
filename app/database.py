"""SQLAlchemy engine and session setup for local and PostgreSQL deployments."""

import os
from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


def _database_url() -> str:
    value = os.getenv(
        "DATABASE_URL",
        "sqlite:///./securepass.db"
    ).strip()

    return value


class Base(DeclarativeBase):
    """Base class for application tables."""


def make_engine(database_url: str):
    """Create a database engine with the correct PostgreSQL driver."""

    url = make_url(database_url)

    # Use Psycopg 3 for PostgreSQL
    if url.drivername in ("postgresql", "postgres"):
        url = url.set(drivername="postgresql+psycopg")

    options = {
        "pool_pre_ping": True
    }

    # SQLite configuration
    if url.drivername.startswith("sqlite"):
        options["connect_args"] = {
            "check_same_thread": False
        }

    return create_engine(url, **options)


# Initialize the default database engine
engine = make_engine(_database_url())

# Initialize database sessions
SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    expire_on_commit=False
)


def configure_database(url: str) -> None:
    """Replace the engine for testing or explicit database configuration."""

    global engine, SessionLocal

    if engine is not None:
        engine.dispose()

    engine = make_engine(url)

    SessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        expire_on_commit=False
    )


def get_db() -> Generator[Session, None, None]:
    """Provide a database session."""

    session = SessionLocal()

    try:
        yield session
    finally:
        session.close()


def create_tables() -> None:
    """Create application database tables."""

    from app import models  # noqa: F401

    try:
        Base.metadata.create_all(bind=engine)

    except Exception:
        raise RuntimeError(
            "Database schema initialization failed."
        ) from None