"""
classify_pcap.py <path/to/some.pcap>

Runs Zeek on the pcap into a temporary folder, parses conn.log, classifies
every connection, prints a summary and writes predictions to a CSV.
Lets you demo the detector against archived captures in your defense.
"""
import subprocess, sys, tempfile
from pathlib import Path
import pandas as pd

from nids.detector import Detector
from nids.zeek_parser import load_zeek_conn_log

pcap = Path(sys.argv[1]).resolve()
cfg  = Path(__file__).resolve().parent.parent / "zeek" / "ids-config.zeek"

with tempfile.TemporaryDirectory() as tmp:
    print(f"[+] zeek -r {pcap.name}  (logs -> {tmp})")
    subprocess.run(["zeek", "-r", str(pcap), str(cfg)], cwd=tmp, check=True)
    core = load_zeek_conn_log(Path(tmp) / "conn.log")

print(f"[+] {len(core)} connections parsed")
det = Detector.load()
verdicts = det.predict(core)
report = pd.concat([core.reset_index(drop=True),
                    verdicts.reset_index(drop=True)], axis=1)

out = pcap.with_suffix(".predictions.csv")
report.to_csv(out, index=False)
print(f"[+] alerts: {int(verdicts['is_alert'].sum())}/{len(verdicts)}")
print(f"[+] full predictions saved -> {out}")
print("\nTop alerts:")
print(report[report.is_alert == 1]
      .sort_values("rf_attack_prob", ascending=False)
      .head(10)[["id.orig_h","id.resp_h","id.resp_p","proto",
                 "conn_state","rf_attack_prob","rf_attack_type",
                 "iforest_score","alert_reason"]]
      .to_string(index=False))