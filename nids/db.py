"""
db.py
-----
SQLite storage for the NIDS. One database file: data/ids.db.

Two tables:
  connections  - every connection Zeek produced + our model's verdicts
  alerts       - only the connections we decided were suspicious

We use SQLAlchemy's declarative API so the same models can be imported later
by the FastAPI dashboard (Step 5) - no duplication.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

import os
_CLOUD = os.environ.get("NETTADS_CLOUD") == "1"
DB_PATH = PROJECT_ROOT / ("demo/ids.demo.db" if _CLOUD else "data/ids.db")

from sqlalchemy import (
    Column, DateTime, Float, Integer, String, Text, create_engine, Index,
)
from sqlalchemy.orm import DeclarativeBase, sessionmaker

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = PROJECT_ROOT / "data" / "ids.db"
DB_PATH.parent.mkdir(exist_ok=True)

# `check_same_thread=False` lets the FastAPI workers reuse the engine later.
ENGINE = create_engine(
    f"sqlite:///{DB_PATH}",
    future=True,
    connect_args={"check_same_thread": False},
)
SessionLocal = sessionmaker(bind=ENGINE, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


class Connection(Base):
    """One row per Zeek conn.log line, plus our model's verdict."""
    __tablename__ = "connections"
    id              = Column(Integer, primary_key=True, autoincrement=True)
    ts              = Column(Float,   nullable=False, index=True)   # Zeek epoch
    inserted_at     = Column(DateTime, default=datetime.utcnow, index=True)
    uid             = Column(String,  index=True)                   # Zeek uid, nullable
    src_ip          = Column(String,  index=True)
    src_port        = Column(Integer)
    dst_ip          = Column(String,  index=True)
    dst_port        = Column(Integer, index=True)
    proto           = Column(String)
    service         = Column(String)
    conn_state      = Column(String)
    duration        = Column(Float)
    orig_bytes      = Column(Float)
    resp_bytes      = Column(Float)
    orig_pkts       = Column(Float)
    resp_pkts       = Column(Float)
    # Model outputs
    rf_attack_prob  = Column(Float)      # P(attack) from binary RF
    rf_verdict      = Column(String)     # "benign" | "attack"
    rf_attack_type  = Column(String)     # from multi-class RF, if attack
    iforest_score   = Column(Float)      # 0..1 (1 = very anomalous)
    is_alert        = Column(Integer, default=0, index=True)  # 0 / 1


class Alert(Base):
    """One row per flagged connection. Mirrors the useful fields so the
    dashboard's 'recent alerts' query doesn't need a join."""
    __tablename__ = "alerts"
    id              = Column(Integer, primary_key=True, autoincrement=True)
    connection_id   = Column(Integer, index=True)
    ts              = Column(Float, nullable=False, index=True)
    inserted_at     = Column(DateTime, default=datetime.utcnow, index=True)
    src_ip          = Column(String, index=True)
    dst_ip          = Column(String, index=True)
    dst_port        = Column(Integer)
    proto           = Column(String)
    service         = Column(String)
    conn_state      = Column(String)
    rf_attack_prob  = Column(Float)
    rf_attack_type  = Column(String)
    iforest_score   = Column(Float)
    reason          = Column(Text)       # why we alerted (human-readable)


# Composite index that speeds up the dashboard's "top talkers" query.
Index("ix_alerts_src_ts", Alert.src_ip, Alert.ts)


def init_db() -> None:
    """Create tables if they don't exist yet. Safe to call every run."""
    Base.metadata.create_all(ENGINE)


if __name__ == "__main__":
    # `python -m nids.db` creates the empty database.
    init_db()
    print(f"Database ready: {DB_PATH}")