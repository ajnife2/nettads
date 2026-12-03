"""
zeek_parser.py
--------------
Load a Zeek conn.log (JSON format, one object per line) into a pandas
DataFrame whose columns match nids.schema.CORE_COLUMNS.

Why JSON only? Our ids-config.zeek sets `LogAscii::use_json = T`, so every
log file we produce is JSON. Zeek's TSV format exists but needs special
header handling; we deliberately avoid it to keep this code simple.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

import pandas as pd

from nids.schema import CORE_COLUMNS, MISSING_TOKENS


def _iter_json_lines(path: Path) -> Iterable[dict]:
    """Yield one Python dict per non-empty line of a Zeek JSON log."""
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                # Happens if we read the file while Zeek is mid-write.
                # Safe to skip; the line will be complete on the next pass.
                continue


def load_zeek_conn_log(path: str | Path) -> pd.DataFrame:
    """
    Read a Zeek conn.log and return a DataFrame with CORE_COLUMNS.

    - Fields Zeek omits (unset) become NaN, as pandas expects.
    - Extra fields present in the log are dropped so downstream code
      always sees exactly the same columns.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(path)

    records = list(_iter_json_lines(path))
    if not records:
        # Return an empty but correctly-shaped DataFrame (important: downstream
        # code uses df.columns and would crash on a totally empty frame).
        return pd.DataFrame(columns=CORE_COLUMNS)

    df = pd.DataFrame.from_records(records)

    # Ensure every core column exists; add missing ones as NaN.
    for col in CORE_COLUMNS:
        if col not in df.columns:
            df[col] = pd.NA

    # Drop columns we don't use (uid, history, local_orig, ...). This keeps
    # the shape stable regardless of which Zeek version / scripts are loaded.
    df = df[CORE_COLUMNS].copy()

    # Replace Zeek's text placeholders with real NaN so numeric columns
    # can be converted cleanly below.
    df = df.replace(list(MISSING_TOKENS), pd.NA)

    # Force numeric columns to numbers. errors="coerce" turns anything
    # unparseable into NaN instead of raising.
    numeric_cols = [
        "id.orig_p", "id.resp_p", "duration",
        "orig_bytes", "resp_bytes", "missed_bytes",
        "orig_pkts", "resp_pkts", "orig_ip_bytes", "resp_ip_bytes",
        "ts",
    ]
    for col in numeric_cols:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    # Normalise string columns so values match between sources
    # (ToN_IoT uses lower-case; Zeek does too, but be defensive).
    for col in ("proto", "service", "conn_state"):
        df[col] = df[col].astype("string").str.lower()

    return df


if __name__ == "__main__":
    # Quick self-test: `python -m nids.zeek_parser data/zeek_logs/conn.log`
    import sys
    df = load_zeek_conn_log(sys.argv[1])
    print(f"Loaded {len(df)} connections")
    print(df.head())
    print("\nDtypes:\n", df.dtypes)