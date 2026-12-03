"""
schema.py
---------
Defines the UNIFIED column names used everywhere else in the project.

Why this file exists
====================
Our ML model is trained on the ToN_IoT dataset but must later make predictions
on connections captured by Zeek on this laptop. ToN_IoT and Zeek describe
the same thing (one connection per row) but use different column names
(e.g. ToN_IoT's `src_ip` is Zeek's `id.orig_h`).

If we just trained on ToN_IoT's names and later fed it Zeek's names, the
model would receive a completely different feature vector at prediction time
("train/serve skew") and produce garbage. To prevent that, every loader in
this project (ToN_IoT loader, Zeek-log loader, live-capture loader) must
return a DataFrame with EXACTLY the columns listed in CORE_COLUMNS below,
in the same meaning.

Nothing in this file runs; it's just constants other modules import.
"""

# ---- The 15 columns every connection record MUST have after loading -------
# These are Zeek conn.log field names. We pick Zeek's names (not ToN_IoT's)
# as the canonical ones because live detection reads Zeek output directly.
CORE_COLUMNS = [
    "ts",             # start time (epoch seconds, float)
    "id.orig_h",      # originator IP (the side that started the connection)
    "id.orig_p",      # originator port
    "id.resp_h",      # responder IP
    "id.resp_p",      # responder port
    "proto",          # transport protocol: tcp / udp / icmp
    "service",        # application protocol detected by Zeek: dns/http/ssl/...
    "duration",       # seconds between first and last packet of the connection
    "orig_bytes",     # payload bytes sent by the originator
    "resp_bytes",     # payload bytes sent by the responder
    "conn_state",     # summary of the TCP state machine: SF, S0, REJ, RSTO...
    "missed_bytes",   # bytes the capture lost
    "orig_pkts",      # packets sent by originator
    "resp_pkts",      # packets sent by responder
    "orig_ip_bytes",  # IP-layer bytes originator (payload + headers)
    "resp_ip_bytes",  # IP-layer bytes responder
]

# ---- Labels (only present during training; absent during live detection) ---
LABEL_BINARY = "label"      # 0 = benign, 1 = attack
LABEL_MULTI  = "attack_type" # "normal" / "scanning" / "dos" / ...

# ---- How ToN_IoT names map onto ours --------------------------------------
# Used by nids/dataset_loader.py to rename columns on load.
TON_IOT_RENAME = {
    "src_ip":       "id.orig_h",
    "src_port":     "id.orig_p",
    "dst_ip":       "id.resp_h",
    "dst_port":     "id.resp_p",
    "src_bytes":    "orig_bytes",
    "dst_bytes":    "resp_bytes",
    "src_pkts":     "orig_pkts",
    "dst_pkts":     "resp_pkts",
    "src_ip_bytes": "orig_ip_bytes",
    "dst_ip_bytes": "resp_ip_bytes",
    "type":         LABEL_MULTI,
    # label, proto, service, duration, conn_state, missed_bytes already match
}

# ToN_IoT has no `ts` column (flows are shuffled). We synthesize a fake
# timestamp during loading so downstream code can treat both sources the same.
TON_IOT_HAS_NO_TS = True

# How Zeek/ToN_IoT mark "no value" in text form. Converted to NaN on load.
MISSING_TOKENS = {"-", "", "(empty)", "nan", "NaN", "None", "null"}