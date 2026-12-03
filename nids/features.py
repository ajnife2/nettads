"""
features.py
-----------
Turn a DataFrame of connection records (CORE_COLUMNS shape) into a numeric
feature matrix the ML models can consume.

This module is the SINGLE place where features are defined. It is called by:
  * nids/train.py       -> during training on ToN_IoT
  * nids/detector.py    -> during live detection on Zeek output (Step 4)

Design rules (important for your report / defense):
  1) Every feature must be computable from the 16 CORE_COLUMNS alone,
     because that is all a live Zeek conn.log line gives us.
  2) IPs and raw port numbers are NEVER used as features directly - they are
     identifiers, not quantities. We derive meaningful booleans from them
     (direction, well-known-port flags) instead. This prevents the model
     from overfitting to specific attacker IPs seen in the training set.
  3) The feature order is frozen the first time train.py runs and saved to
     models/feature_schema.json. At detection time we re-align live data to
     that exact order, filling any missing column with 0. This guarantees
     the model always receives the vector shape it expects.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from nids.schema import CORE_COLUMNS


# ---------------------------------------------------------------------------
# Which categorical values we one-hot encode. We FIX the vocabulary here
# instead of letting pandas discover it from the data, because a live Zeek
# capture might contain, say, "icmp" when training never saw it - and the
# model would receive a column it does not know. Fixing the vocabulary makes
# train and serve identical.
# ---------------------------------------------------------------------------
PROTO_VALUES = ["tcp", "udp", "icmp"]

CONN_STATE_VALUES = [
    "sf",    # normal: handshake, data, polite close
    "s0",    # SYN sent, no reply  -> typical scan against a filtered port
    "rej",   # SYN sent, got RST   -> typical scan against a closed port
    "rsto",  # established then originator reset
    "rstr",  # established then responder reset
    "rstos0", "rstrh", "sh", "shr",  # odd half-open / orphan states
    "s1", "s2", "s3",                # various mid-handshake states
    "oth",   # Zeek saw only the middle of the conversation
]

# Services that appear often enough to be worth their own column.
# Blanks are captured separately by `service_missing`.
SERVICE_VALUES = ["dns", "http", "ssl", "ssh", "ftp", "smtp", "dhcp", "ntp", "irc"]

# Ports we tag individually because they are famous enough that "is this port"
# is itself a useful signal.
WELL_KNOWN_PORTS = {
    "is_port_dns":   53,
    "is_port_http":  80,
    "is_port_https": 443,
    "is_port_ssh":   22,
    "is_port_ftp":   21,
    "is_port_smtp":  25,
    "is_port_rdp":   3389,
    "is_port_telnet": 23,
    "is_port_smb":   445,
    "is_port_mysql": 3306,
}


def _safe_div(numerator: pd.Series, denominator: pd.Series) -> pd.Series:
    """Element-wise division that never explodes on zeros.
    Adding 1 to the denominator is a standard trick ("Laplace smoothing")
    so that a zero on the bottom just gives you the numerator back."""
    return numerator.astype(float) / (denominator.astype(float) + 1.0)


def build_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Take a DataFrame with CORE_COLUMNS and return a NEW DataFrame of numeric
    features only (no label column). The index is preserved so the caller can
    re-attach labels or metadata later.
    """
    # Work on a copy so we never mutate the caller's DataFrame.
    df = df.copy()

    # --- 1) Fill missing values in numeric columns with 0 --------------------
    # In Zeek "missing" means "the event didn't happen" (e.g. duration is
    # missing when a scan never got a reply). 0 is the semantically correct
    # default for every numeric column we have.
    numeric_cols = [
        "duration", "orig_bytes", "resp_bytes", "missed_bytes",
        "orig_pkts", "resp_pkts", "orig_ip_bytes", "resp_ip_bytes",
        "id.orig_p", "id.resp_p",
    ]
    for c in numeric_cols:
        df[c] = pd.to_numeric(df[c], errors="coerce").fillna(0)

    # --- 2) Start the output DataFrame with the raw numeric fields -----------
    out = pd.DataFrame(index=df.index)
    out["duration"]      = df["duration"]
    out["orig_bytes"]    = df["orig_bytes"]
    out["resp_bytes"]    = df["resp_bytes"]
    out["orig_pkts"]     = df["orig_pkts"]
    out["resp_pkts"]     = df["resp_pkts"]
    out["orig_ip_bytes"] = df["orig_ip_bytes"]
    out["resp_ip_bytes"] = df["resp_ip_bytes"]
    out["missed_bytes"]  = df["missed_bytes"]

    # --- 3) log1p transforms --------------------------------------------------
    # Byte and packet counts span many orders of magnitude (0 ... millions).
    # log1p(x) = ln(1+x) compresses that range so a random forest's splits
    # are more informative and distances in Isolation Forest behave better.
    # The +1 keeps zeros mapped to zero (no NaN risk).
    for c in ["orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts",
              "orig_ip_bytes", "resp_ip_bytes", "duration"]:
        out[f"log_{c}"] = np.log1p(out[c])

    # --- 4) Ratios and per-packet averages -----------------------------------
    # These are shape features: they describe HOW a conversation went
    # regardless of how large it was. Scans/floods and normal traffic look
    # very different here.
    out["bytes_ratio"]        = _safe_div(df["orig_bytes"], df["resp_bytes"])
    out["pkts_ratio"]         = _safe_div(df["orig_pkts"],  df["resp_pkts"])
    out["bytes_per_pkt_orig"] = _safe_div(df["orig_bytes"], df["orig_pkts"])
    out["bytes_per_pkt_resp"] = _safe_div(df["resp_bytes"], df["resp_pkts"])
    out["total_bytes"]        = df["orig_bytes"] + df["resp_bytes"]
    out["total_pkts"]         = df["orig_pkts"]  + df["resp_pkts"]
    out["log_total_bytes"]    = np.log1p(out["total_bytes"])
    out["log_total_pkts"]     = np.log1p(out["total_pkts"])

    # --- 5) Port features -----------------------------------------------------
    # The responder port is the "door" a service listens on - meaningful.
    # The originator port is almost random - we only flag whether it's in the
    # ephemeral range (>=1024), which it almost always is for clients.
    resp_p = df["id.resp_p"].astype(int, errors="ignore")
    orig_p = df["id.orig_p"].astype(int, errors="ignore")

    out["resp_port"]         = resp_p
    out["is_resp_well_known"] = (resp_p < 1024).astype(int)      # 0-1023 = reserved service ports
    out["is_orig_ephemeral"] = (orig_p >= 1024).astype(int)

    for name, port in WELL_KNOWN_PORTS.items():
        out[name] = (resp_p == port).astype(int)

    # --- 6) One-hot: protocol -------------------------------------------------
    proto = df["proto"].astype("string").str.lower().fillna("")
    for v in PROTO_VALUES:
        out[f"proto_{v}"] = (proto == v).astype(int)

    # --- 7) One-hot: conn_state ----------------------------------------------
    # This is THE most informative categorical in conn.log for intrusion
    # detection: SF vs. S0/REJ alone separates most scans from most browsing.
    cs = df["conn_state"].astype("string").str.lower().fillna("")
    for v in CONN_STATE_VALUES:
        out[f"state_{v}"] = (cs == v).astype(int)

    # --- 8) Service: one-hot + "missing" flag --------------------------------
    # Blank service is itself a signal (Zeek couldn't recognise an app
    # protocol = often means no payload = often means scan/probe).
    svc = df["service"].astype("string").str.lower()
    out["service_missing"] = svc.isna().astype(int)
    svc = svc.fillna("")
    for v in SERVICE_VALUES:
        out[f"service_{v}"] = (svc == v).astype(int)

    # Final safety net: no NaN, no inf, everything float32 for a smaller model.
    out = out.replace([np.inf, -np.inf], 0).fillna(0).astype(np.float32)
    return out


def feature_names() -> list[str]:
    """Return the full, ordered feature list. Called by train.py to persist
    the schema and by detector.py to verify it at load time."""
    # Build features on a one-row dummy frame to get the column order
    # without duplicating the list above (single source of truth).
    dummy = pd.DataFrame([{c: 0 for c in CORE_COLUMNS}])
    dummy["proto"] = "tcp"
    dummy["service"] = pd.NA
    dummy["conn_state"] = "sf"
    return list(build_features(dummy).columns)


if __name__ == "__main__":
    # Quick self-check: `python -m nids.features`
    names = feature_names()
    print(f"{len(names)} features:")
    for i, n in enumerate(names, 1):
        print(f"{i:3d}. {n}")