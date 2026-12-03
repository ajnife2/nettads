"""
peek_logs.py - sanity check that Python can read Zeek's JSON logs.

Usage:  python scripts/peek_logs.py data/zeek_logs/conn.log

Zeek (with LogAscii::use_json=T) writes one JSON object per line.
Fields that are unset are omitted, hence the .get(..., "-") defaults.
"""
import json
import sys
from collections import Counter

path = sys.argv[1]
rows = []
with open(path) as f:
    for line in f:
        line = line.strip()
        if line:                       # skip blank lines
            rows.append(json.loads(line))

print(f"{len(rows)} connections in {path}")
print("Fields   :", list(rows[0].keys()))
print("Protocols:", Counter(r.get("proto") for r in rows))
print("Services :", Counter(r.get("service", "-") for r in rows).most_common(5))
print("States   :", Counter(r.get("conn_state", "-") for r in rows).most_common(5))