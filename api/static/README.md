# NETTADS — Network Traffic Analyzer & Detection System

> Where Machine Learning Meets Cybersecurity.

NETTADS is a real-time network intrusion detection system built on Zeek, scikit-learn and FastAPI. It observes every connection on a monitored interface, extracts behavioural features, and classifies each flow using a Random Forest (known attacks) and an Isolation Forest (novel anomalies). Alerts stream to a glassmorphism dashboard with live charts, severity breakdowns, and a threat feed.

![Dashboard preview](reports/screenshot-dashboard.png)

---

## What it does

- **Captures** — Zeek passively observes packets on a network interface and summarises each conversation into a structured flow record (`conn.log`, JSON format).
- **Featurises** — 60+ numeric features are computed per flow (byte/packet ratios, protocol flags, connection-state one-hot, port buckets, log-scaled sizes…).
- **Classifies** — three models run in parallel:
  - **Binary Random Forest** — attack vs. benign (primary alert signal).
  - **Multi-class Random Forest** — one of 9 attack families (scanning, dos, ddos, backdoor, injection, password, xss, ransomware, mitm).
  - **Isolation Forest** — unsupervised anomaly detector trained on benign traffic only (catches novel attacks the RF has never seen).
- **Serves** — FastAPI backend reads from SQLite and pushes new alerts over WebSocket to a single-page dashboard (Chart.js, no build step).

Full architecture + feature list + training methodology are in `docs/` (see *Documentation* below).

---

## Quick start (local)

Requires Linux with Zeek installed. On Windows, use WSL2.

```bash
# 1. Clone
git clone https://github.com/<YOUR-USERNAME>/nettads.git
cd nettads

# 2. Python environment
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 3. Install Zeek  (Ubuntu 22.04 example)
echo 'deb http://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/ /' \
  | sudo tee /etc/apt/sources.list.d/security:zeek.list
curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_22.04/Release.key \
  | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null
sudo apt update && sudo apt install -y zeek-lts
export PATH=/opt/zeek/bin:$PATH
sudo setcap cap_net_raw,cap_net_admin=eip /opt/zeek/bin/zeek   # allow capture w/o sudo

# 4. Download the training dataset (ToN_IoT, Train_Test_Network.csv from Kaggle)
mkdir -p data/raw/ton_iot
# ...place Train_Test_Network.csv inside data/raw/ton_iot/...

# 5. Train the models  (2–5 min)
python -m nids.train data/raw/ton_iot/Train_Test_Network.csv

# 6. Launch the API + dashboard
uvicorn api.main:app --host 127.0.0.1 --port 8000
# Open http://localhost:8000




nmap -sT -Pn -p 1-200 $(ip route | awk '/default/ {print $3}')
cat > requirements.txt <<'EOF'
# NETTADS runtime dependencies
fastapi==0.115.0
uvicorn[standard]==0.32.0
jinja2==3.1.4
sqlalchemy==2.0.35

# ML
scikit-learn==1.5.2
pandas==2.2.3
numpy==2.1.2
joblib==1.4.2

# Reports (for `python -m nids.evaluate`)
matplotlib==3.9.2
pyarrow==17.0.0
