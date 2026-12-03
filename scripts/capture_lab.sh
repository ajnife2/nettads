#!/usr/bin/env bash
# =============================================================================
#  scripts/capture_lab.sh  -  one-command, one-terminal lab capture
#
#  1. starts tcpdump on the interface (recording to capture.pcap)
#  2. runs the traffic-generating command you pass in
#  3. stops tcpdump and runs Zeek on the recording
#  4. stores pcap + Zeek logs + the command (= ground truth) in data/samples/<name>/
#  5. prints a summary so you see immediately what Zeek saw
#
#  Usage:
#     scripts/capture_lab.sh <name> '<command that generates traffic>'
#
#  Why record first, then analyse (instead of live Zeek)?  The recording is
#  evidence you can re-analyse forever (new Zeek config, new features) and
#  always get identical logs - that is what "reproducible experiment" means.
# =============================================================================
set -euo pipefail                      # stop on error / unset variable / failed pipe

IFACE="${IFACE:-eth0}"                 # change with:  IFACE=wlan0 scripts/capture_lab.sh ...
SETTLE=5                               # keep recording this many seconds after the command ends
PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ZEEK_CFG="$PROJECT_DIR/zeek/ids-config.zeek"
LOG_DIR="$PROJECT_DIR/data/zeek_logs"  # must match Log::default_logdir in ids-config.zeek
ZEEK_BIN="$(command -v zeek || echo /opt/zeek/bin/zeek)"

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <sample-name> '<command generating traffic>'" >&2
    exit 1
fi
NAME="$1"; TRAFFIC_CMD="$2"
OUT_DIR="$PROJECT_DIR/data/samples/$NAME"
PCAP="$OUT_DIR/capture.pcap"

if pgrep -x zeek >/dev/null; then
    echo "A Zeek process is already running (a live capture?). Stop it with Ctrl+C first." >&2
    exit 1
fi
mkdir -p "$OUT_DIR"

echo "[1/5] sudo is needed for tcpdump (recording on $IFACE)"
sudo -v                                # ask for the password once, up front

echo "[2/5] recording -> $PCAP"
sudo tcpdump -i "$IFACE" -Z "$(id -un)" -w "$PCAP" >"$OUT_DIR/tcpdump.log" 2>&1 &
sleep 2                                # give tcpdump a moment to start listening

echo "[3/5] running: $TRAFFIC_CMD"
bash -c "$TRAFFIC_CMD" || echo "      (command returned an error; continuing)"
echo "      waiting ${SETTLE}s for late packets"
sleep "$SETTLE"

echo "[4/5] stopping recording"
sudo pkill -INT -x tcpdump || true     # same as pressing Ctrl+C in a tcpdump terminal
wait || true
if [[ ! -s "$PCAP" ]]; then
    echo "No recording produced. tcpdump said:" >&2; cat "$OUT_DIR/tcpdump.log" >&2; exit 1
fi

echo "[5/5] analysing with Zeek"
rm -f "$LOG_DIR"/*.log                 # stale logs from earlier runs would otherwise mix in (e.g. an old notice.log)
(cd "$PROJECT_DIR" && "$ZEEK_BIN" -r "$PCAP" "$ZEEK_CFG")
cp "$LOG_DIR"/*.log "$OUT_DIR"/
echo "$TRAFFIC_CMD" > "$OUT_DIR/label.txt"

echo; echo "================ $NAME ================"
CONN="$OUT_DIR/conn.log"
if [[ -f "$CONN" ]]; then
    echo "connections: $(wc -l < "$CONN")"
    echo; echo "count  source -> destination  proto  state"
    jq -r '"\(.["id.orig_h"]) -> \(.["id.resp_h"])  \(.proto)  \(.conn_state)"' "$CONN" \
        | sort | uniq -c | sort -rn | head -n 12
else
    echo "no conn.log produced (no connections seen)"
fi
echo
if [[ -f "$OUT_DIR/notice.log" ]]; then
    echo "Zeek's own notices:"; jq -r '"  \(.note): \(.msg)"' "$OUT_DIR/notice.log"
else
    echo "Zeek's own notices: none"
fi
echo; echo "saved in $OUT_DIR"