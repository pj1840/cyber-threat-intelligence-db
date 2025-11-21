# app/db.py
import os
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

# Prefer config.DB_URL if present, else fall back to env or a sane default
try:
    from .config import DB_URL as CONFIG_DB_URL  # optional
except Exception:
    CONFIG_DB_URL = None

DB_URL = CONFIG_DB_URL or os.getenv(
    "DB_URL",
    "mysql+pymysql://root:root@localhost:3306/CyberThreatIntelligenceDB?charset=utf8mb4",
)

# Global engine
engine = create_engine(DB_URL, pool_pre_ping=True, pool_recycle=3600, future=True)

# Session factory (same names/behavior as before, just future=True)
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False, future=True)

def get_engine():
    """Return the global SQLAlchemy engine (used by demo routes)."""
    return engine

def q(session, sql, **params):
    """Helper to execute raw SQL with params using current session."""
    return session.execute(text(sql), params)
