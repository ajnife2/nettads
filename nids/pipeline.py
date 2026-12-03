"""
nids/pipeline.py
----------------
Starts and stops the capture pipeline as subprocesses. This is what the
"Start / Stop monitoring" buttons on the dashboard call via the API.

Pipeline = two processes running in parallel:
    1) zeek -i <iface>  <config>          -> writes JSON into data/zeek_logs/conn.log
    2) python -m nids.live_monitor        -> tails that log, scores, writes to SQLite

We supervise them with a small singleton so the API can start/stop them
without the user having to open extra terminals.
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ZEEK_CONFIG  = PROJECT_ROOT / "zeek" / "ids-config.zeek"
LOG_DIR      = PROJECT_ROOT / "data" / "zeek_logs"
STATE_DIR    = PROJECT_ROOT / "data" / "state"
STATE_DIR.mkdir(parents=True, exist_ok=True)

DEFAULT_IFACE = os.environ.get("NIDS_IFACE", "eth0")


@dataclass
class ProcInfo:
    """Lightweight record about one managed subprocess."""
    name: str
    proc: subprocess.Popen | None = None
    started_at: float = 0.0
    log_file: Path | None = None


class Pipeline:
    """Singleton: only one capture pipeline runs at a time."""

    _instance: "Pipeline | None" = None
    _lock = threading.Lock()

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._init()
        return cls._instance

    def _init(self) -> None:
        self.zeek    = ProcInfo("zeek",    log_file=STATE_DIR / "zeek.out")
        self.monitor = ProcInfo("monitor", log_file=STATE_DIR / "monitor.out")

    # ---------- helpers -----------------------------------------------
    @staticmethod
    def _is_alive(pi: ProcInfo) -> bool:
        return pi.proc is not None and pi.proc.poll() is None

    def _spawn(self, pi: ProcInfo, argv: list[str], cwd: Path) -> None:
        pi.log_file.parent.mkdir(parents=True, exist_ok=True)
        fh = pi.log_file.open("ab", buffering=0)
        # start_new_session=True -> its own process group, so we can kill
        # the whole group (zeek plus any children) cleanly on stop.
        pi.proc = subprocess.Popen(
            argv, cwd=str(cwd), stdout=fh, stderr=fh,
            start_new_session=True,
        )
        pi.started_at = time.time()

    @staticmethod
    def _terminate(pi: ProcInfo, timeout: float = 5.0) -> None:
        if not pi.proc:
            return
        try:
            os.killpg(os.getpgid(pi.proc.pid), signal.SIGTERM)
            pi.proc.wait(timeout=timeout)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            try:
                os.killpg(os.getpgid(pi.proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
        pi.proc = None

    # ---------- public API --------------------------------------------
    def status(self) -> dict:
        return {
            "zeek_running":    self._is_alive(self.zeek),
            "monitor_running": self._is_alive(self.monitor),
            "zeek_pid":        self.zeek.proc.pid    if self._is_alive(self.zeek)    else None,
            "monitor_pid":     self.monitor.proc.pid if self._is_alive(self.monitor) else None,
            "zeek_uptime_s":   int(time.time() - self.zeek.started_at)    if self._is_alive(self.zeek)    else 0,
            "monitor_uptime_s":int(time.time() - self.monitor.started_at) if self._is_alive(self.monitor) else 0,
            "iface":           DEFAULT_IFACE,
        }

    def start(self, iface: str = DEFAULT_IFACE) -> dict:
        with self._lock:
            if self._is_alive(self.zeek) or self._is_alive(self.monitor):
                return {"ok": False, "error": "pipeline already running", **self.status()}

            LOG_DIR.mkdir(parents=True, exist_ok=True)

            # 1) Zeek: run from LOG_DIR so any stray logs land in one place.
            self._spawn(self.zeek,
                        argv=["zeek", "-i", iface, str(ZEEK_CONFIG)],
                        cwd=LOG_DIR)

            # Give Zeek a moment to open the interface before the monitor starts tailing.
            time.sleep(0.5)

            # 2) live_monitor: runs inside this venv's python.
            self._spawn(self.monitor,
                        argv=[sys.executable, "-m", "nids.live_monitor"],
                        cwd=PROJECT_ROOT)

            return {"ok": True, **self.status()}

    def stop(self) -> dict:
        with self._lock:
            self._terminate(self.monitor)
            self._terminate(self.zeek)
            return {"ok": True, **self.status()}