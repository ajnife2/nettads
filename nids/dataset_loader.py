"""
dataset_loader.py
-----------------
Load ToN_IoT's Train_Test_Network.csv into a DataFrame whose columns
match nids.schema.CORE_COLUMNS, plus the two label columns.

The DataFrame returned by this file and the one returned by
nids/zeek_parser.py are interchangeable from the point of view of the
feature-engineering code we will write in Step 3.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from nids.schema import (
    CORE_COLUMNS,
    LABEL_BINARY,
    LABEL_MULTI,
    MISSING_TOKENS,
    TON_IOT_RENAME,
)


def load_ton_iot(csv_path: str | Path) -> pd.DataFrame:
    """
    Read ToN_IoT's Train_Test_Network.csv and return a DataFrame with
    CORE_COLUMNS + [LABEL_BINARY, LABEL_MULTI].
    """
    csv_path = Path(csv_path)
    if not csv_path.exists():
        raise FileNotFoundError(csv_path)

    # low_memory=False avoids pandas guessing column dtypes chunk-by-chunk
    # (the CSV mixes "-" with numbers in the same column).
    df = pd.read_csv(csv_path, low_memory=False)

    # 1) Rename ToN_IoT's columns to our Zeek-style names.
    df = df.rename(columns=TON_IOT_RENAME)

    # 2) Replace "-" and friends with real NaN.
    df = df.replace(list(MISSING_TOKENS), np.nan)

    # 3) Add a synthetic timestamp. ToN_IoT does not ship one; we fabricate
    #    monotonically increasing seconds starting at 0 so any time-based
    #    feature code still has a column to read. (We'll never present
    #    these values as real dates.)
    df["ts"] = np.arange(len(df), dtype=float)

    # 4) Make sure every required column exists.
    for col in CORE_COLUMNS:
        if col not in df.columns:
            df[col] = np.nan

    # 5) Coerce numeric columns.
    numeric_cols = [
        "id.orig_p", "id.resp_p", "duration",
        "orig_bytes", "resp_bytes", "missed_bytes",
        "orig_pkts", "resp_pkts", "orig_ip_bytes", "resp_ip_bytes",
    ]
    for col in numeric_cols:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    # 6) Normalise strings (lowercase proto/service/conn_state/attack_type).
    for col in ("proto", "service", "conn_state", LABEL_MULTI):
        if col in df.columns:
            df[col] = df[col].astype("string").str.lower()

    # 7) Keep only the columns we care about, in a stable order.
    keep = CORE_COLUMNS + [LABEL_BINARY, LABEL_MULTI]
    df = df[[c for c in keep if c in df.columns]].copy()

    return df


if __name__ == "__main__":
    # Quick report so we can see what we loaded.
    # Usage:  python -m nids.dataset_loader data/raw/ton_iot/Train_Test_Network.csv
    import sys
    df = load_ton_iot(sys.argv[1])

    print(f"Rows   : {len(df):,}")
    print(f"Columns: {list(df.columns)}\n")

    print("Label balance (0 = benign, 1 = attack):")
    print(df[LABEL_BINARY].value_counts(dropna=False), "\n")

    print("Attack-type breakdown:")
    print(df[LABEL_MULTI].value_counts(dropna=False), "\n")

    print("Protocol / service / conn_state (top 5 each):")
    for col in ("proto", "service", "conn_state"):
        print(f"\n{col}:")
        print(df[col].value_counts(dropna=False).head(5))

    print("\nMissing values per column:")
    print(df.isna().sum())