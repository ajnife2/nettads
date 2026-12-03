"""
live_monitor.py
---------------
Watch Zeek's conn.log in real time. For every new JSON line:
  1) parse it into the CORE_COLUMNS shape
  2) ask the detector for a verdict
  3) write the connection (and an alert if flagged) to SQLite

Handles the two classic tail-a-log gotchas:
  * TRUNCATION   - Zeek rewrites the file (common during rotation).
                   We detect it (file shrank or inode changed) and reopen.
  * PARTIAL LINE - we read a line before Zeek finished writing it.
                   JSONDecodeError -> we put the partial line back and retry.

Run:
  python -m nids.live_monitor                 # watches data/zeek_logs/conn.log
  python -m nids.live_monitor /path/conn.log  # custom path
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Iterator

import pandas as pd

from nids.db import Alert, Connection, SessionLocal, init_db
from nids.detector import Detector
from nids.schema import CORE_COLUMNS, MISSING_TOKENS

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOG  = PROJECT_ROOT / "data" / "zeek_logs" / "conn.log"

BATCH_MAX    = 50        # max lines per predict() call
BATCH_WAIT_S = 1.0       # OR flush every N seconds, whichever first
SLEEP_EMPTY  = 0.5       # how long to sleep when the file has no new lines


# ---------------------------------------------------------------------------
# File-tailing primitives
# ---------------------------------------------------------------------------
def _open(path: Path):
    """Open the file for reading, seek to the end, return (file, inode).
    If the file doesn't exist yet, poll until it does."""
    while not path.exists():
        print(f"[monitor] waiting for {path} to appear ...")
        time.sleep(2)
    fh = path.open("r", encoding="utf-8", errors="replace")
    fh.seek(0, os.SEEK_END)                  # start at EOF: ignore history
    return fh, os.fstat(fh.fileno()).st_ino


def _tail(path: Path) -> Iterator[str]:
    """Yield new complete lines forever. Reopens on rotation/truncation."""
    fh, inode = _open(path)
    buf = ""
    while True:
        chunk = fh.read()
        if chunk:
            buf += chunk
            # Yield only COMPLETE lines; keep any trailing partial in buf.
            *lines, buf = buf.split("\n")
            for line in lines:
                line = line.strip()
                if line:
                    yield line
            continue

        # No new data. Check for rotation or truncation.
        try:
            st = os.stat(path)
            if st.st_ino != inode or fh.tell() > st.st_size:
                print("[monitor] log rotated/truncated - reopening")
                fh.close()
                fh, inode = _open(path)
                buf = ""
                continue
        except FileNotFoundError:
            print("[monitor] log disappeared - waiting ...")
            fh.close()
            fh, inode = _open(path)
            buf = ""
            continue

        time.sleep(SLEEP_EMPTY)


# ---------------------------------------------------------------------------
# JSON line -> CORE_COLUMNS dict
# ---------------------------------------------------------------------------
def _normalise(record: dict) -> dict:
    """Project a raw Zeek JSON object onto CORE_COLUMNS with sane defaults."""
    out = {}
    for col in CORE_COLUMNS:
        v = record.get(col)
        if v is None or (isinstance(v, str) and v in MISSING_TOKENS):
            v = None
        out[col] = v
    out["_uid"] = record.get("uid")       # keep uid alongside, for the DB
    return out


# ---------------------------------------------------------------------------
# Database writer
# ---------------------------------------------------------------------------
def _persist(records: list[dict], verdicts: pd.DataFrame) -> int:
    """Insert connections + alerts. Returns number of alerts written."""
    n_alerts = 0
    with SessionLocal() as session:
        for rec, (_, v) in zip(records, verdicts.iterrows()):
            conn = Connection(
                ts             = float(rec.get("ts") or 0.0),
                uid            = rec.get("_uid"),
                src_ip         = rec.get("id.orig_h"),
                src_port       = _int(rec.get("id.orig_p")),
                dst_ip         = rec.get("id.resp_h"),
                dst_port       = _int(rec.get("id.resp_p")),
                proto          = rec.get("proto"),
                service        = rec.get("service"),
                conn_state     = rec.get("conn_state"),
                duration       = _float(rec.get("duration")),
                orig_bytes     = _float(rec.get("orig_bytes")),
                resp_bytes     = _float(rec.get("resp_bytes")),
                orig_pkts      = _float(rec.get("orig_pkts")),
                resp_pkts      = _float(rec.get("resp_pkts")),
                rf_attack_prob = float(v["rf_attack_prob"]),
                rf_verdict     = str(v["rf_verdict"]),
                rf_attack_type = str(v["rf_attack_type"]),
                iforest_score  = float(v["iforest_score"]),
                is_alert       = int(v["is_alert"]),
            )
            session.add(conn)
            session.flush()                 # assigns conn.id

            if v["is_alert"]:
                session.add(Alert(
                    connection_id  = conn.id,
                    ts             = conn.ts,
                    src_ip         = conn.src_ip,
                    dst_ip         = conn.dst_ip,
                    dst_port       = conn.dst_port,
                    proto          = conn.proto,
                    service        = conn.service,
                    conn_state     = conn.conn_state,
                    rf_attack_prob = conn.rf_attack_prob,
                    rf_attack_type = conn.rf_attack_type,
                    iforest_score  = conn.iforest_score,
                    reason         = str(v["alert_reason"]),
                ))
                n_alerts += 1
        session.commit()
    return n_alerts


def _int(x):
    try: return int(x) if x is not None else None
    except (TypeError, ValueError): return None

def _float(x):
    try: return float(x) if x is not None else None
    except (TypeError, ValueError): return None


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------
def main(log_path: Path) -> None:
    print(f"[monitor] database : {PROJECT_ROOT / 'data' / 'ids.db'}")
    print(f"[monitor] log file : {log_path}")
    init_db()
    detector = Detector.load()
    print(f"[monitor] models loaded ({len(detector.feature_names)} features)")
    print("[monitor] waiting for connections ... (Ctrl+C to stop)\n")

    batch: list[dict] = []
    last_flush = time.time()
    total_conn = total_alert = 0

    for line in _tail(log_path):
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue                        # partial / malformed line
        batch.append(_normalise(record))

        if len(batch) >= BATCH_MAX or (time.time() - last_flush) >= BATCH_WAIT_S:
            df = pd.DataFrame(batch)[CORE_COLUMNS + ["_uid"]]
            verdicts = detector.predict(df[CORE_COLUMNS])
            n_alerts = _persist(batch, verdicts)
            total_conn  += len(batch)
            total_alert += n_alerts

            # Tiny terminal readout so you see things happen in real time.
            for rec, (_, v) in zip(batch, verdicts.iterrows()):
                if v["is_alert"]:
                    print(f"  ALERT  {rec.get('id.orig_h')} -> "
                          f"{rec.get('id.resp_h')}:{rec.get('id.resp_p')} "
                          f"[{v['alert_reason']}]")
            print(f"[monitor] processed {len(batch):>3}  "
                  f"total conn={total_conn} alerts={total_alert}")

            batch.clear()
            last_flush = time.time()


if __name__ == "__main__":
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_LOG
    try:
        main(path)
    except KeyboardInterrupt:
        print("\n[monitor] stopped.")