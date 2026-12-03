"""
api/main.py
-----------
FastAPI backend for the NIDS dashboard.

Endpoints:
  GET  /                    HTML dashboard (Jinja2 template)
  GET  /api/stats           aggregate numbers for the top cards + charts
  GET  /api/alerts          most recent alerts (JSON, paginated)
  GET  /api/connections     most recent connections (JSON, paginated)
  WS   /ws/alerts           pushes new alerts as they arrive
  GET  /docs                auto-generated Swagger UI (built into FastAPI)

The app is READ-ONLY with respect to the database; nids/live_monitor.py
is the only writer. The two processes communicate purely through SQLite.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from nids.pipeline import Pipeline
from nids.db import Alert, Connection, SessionLocal, init_db
from fastapi.responses import RedirectResponse
from fastapi import Cookie

import os
CLOUD_MODE = os.environ.get("NETTADS_CLOUD") == "1"
# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------
PROJECT_ROOT = Path(__file__).resolve().parent.parent
API_DIR      = PROJECT_ROOT / "api"

app = FastAPI(
    title="Zeek-ML NIDS",
    description="Real-time network intrusion detection dashboard.",
    version="1.0.0",
)
templates = Jinja2Templates(directory=str(API_DIR / "templates"))
app.mount("/static", StaticFiles(directory=str(API_DIR / "static")), name="static")

init_db()  # ensure tables exist even if monitor hasn't run yet

from fastapi.responses import Response

@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    return Response(status_code=204)
# ---------------------------------------------------------------------------
# WebSocket connection manager (push new alerts to every open browser)
# ---------------------------------------------------------------------------
class AlertHub:
    """Tiny broadcaster. One asyncio task polls the DB for new alert IDs;
    on each new alert it calls broadcast() which fans out to all websockets."""

    def __init__(self) -> None:
        self._clients: set[WebSocket] = set()
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._clients.add(ws)

    async def disconnect(self, ws: WebSocket) -> None:
        async with self._lock:
            self._clients.discard(ws)

    async def broadcast(self, payload: dict) -> None:
        dead: list[WebSocket] = []
        async with self._lock:
            for ws in self._clients:
                try:
                    await ws.send_json(payload)
                except Exception:
                    dead.append(ws)
            for ws in dead:
                self._clients.discard(ws)

hub = AlertHub()


async def _alert_poller() -> None:
    """Background task: every second, read alerts whose id > last seen and
    push them over all websockets. Lightweight and perfectly adequate for a
    student project; a production system would use LISTEN/NOTIFY or Redis."""
    last_id = 0
    # On startup, skip historical alerts so the UI shows only live events.
    with SessionLocal() as s:
        row = s.execute(select(func.max(Alert.id))).scalar()
        last_id = int(row) if row else 0

    while True:
        await asyncio.sleep(1.0)
        try:
            with SessionLocal() as s:
                rows = s.execute(
                    select(Alert).where(Alert.id > last_id).order_by(Alert.id)
                ).scalars().all()
            for a in rows:
                last_id = a.id
                await hub.broadcast(_alert_to_dict(a))
        except Exception as exc:
            # Keep the loop alive; log and continue.
            print(f"[alert_poller] {exc!r}")


@app.on_event("startup")
async def _startup() -> None:
    # Launch the poller once when the server boots.
    asyncio.create_task(_alert_poller())


# ---------------------------------------------------------------------------
# Row -> dict helpers (so JSON responses have stable, UI-friendly shapes)
# ---------------------------------------------------------------------------
def _alert_to_dict(a: Alert) -> dict[str, Any]:
    return {
        "id":              a.id,
        "ts":              a.ts,
        "when_utc":        datetime.fromtimestamp(a.ts, tz=timezone.utc).isoformat(),
        "src_ip":          a.src_ip,
        "dst_ip":          a.dst_ip,
        "dst_port":        a.dst_port,
        "proto":           a.proto,
        "service":         a.service,
        "conn_state":      a.conn_state,
        "rf_attack_prob":  a.rf_attack_prob,
        "rf_attack_type":  a.rf_attack_type,
        "iforest_score":   a.iforest_score,
        "reason":          a.reason,
    }

def _conn_to_dict(c: Connection) -> dict[str, Any]:
    return {
        "id":              c.id,
        "ts":              c.ts,
        "when_utc":        datetime.fromtimestamp(c.ts, tz=timezone.utc).isoformat(),
        "src_ip":          c.src_ip,
        "dst_ip":          c.dst_ip,
        "dst_port":        c.dst_port,
        "proto":           c.proto,
        "service":         c.service,
        "conn_state":      c.conn_state,
        "duration":        c.duration,
        "orig_bytes":      c.orig_bytes,
        "resp_bytes":      c.resp_bytes,
        "rf_attack_prob":  c.rf_attack_prob,
        "rf_verdict":      c.rf_verdict,
        "rf_attack_type":  c.rf_attack_type,
        "iforest_score":   c.iforest_score,
        "is_alert":        c.is_alert,
    }


# ---------------------------------------------------------------------------
# HTML dashboard
# ---------------------------------------------------------------------------
@app.get("/", include_in_schema=False)
async def root(request: Request, visited: str | None = Cookie(default=None)):
    """First time: send to /welcome. After that: straight to the dashboard."""
    if not visited:
        return RedirectResponse("/welcome")
    return templates.TemplateResponse(request, "dashboard.html")

@app.get("/dashboard", include_in_schema=False)
async def dashboard(request: Request):
    resp = templates.TemplateResponse(request, "dashboard.html")
    resp.set_cookie("visited", "1", max_age=60*60*24*365)   # remember for 1 year
    return resp

@app.get("/welcome", include_in_schema=False)
async def welcome(request: Request):
    return templates.TemplateResponse(request, "welcome.html")


# ---------------------------------------------------------------------------
# REST endpoints
# ---------------------------------------------------------------------------
@app.get("/api/stats")
async def stats(range_minutes: int = 60) -> JSONResponse:
    """Aggregate numbers consumed by the dashboard.
       range_minutes: window size for time chart + 'top talkers' (default 60)."""
    range_minutes = max(1, min(range_minutes, 1440))  # cap at 24h
    with SessionLocal() as s:
        total_conn   = s.execute(select(func.count(Connection.id))).scalar() or 0
        total_alerts = s.execute(select(func.count(Alert.id))).scalar() or 0

        now   = datetime.now(tz=timezone.utc)
        since = (now - timedelta(minutes=range_minutes)).timestamp()
        rows  = s.execute(select(Alert.ts).where(Alert.ts >= since)).scalars().all()

        type_rows = s.execute(
            select(Alert.rf_attack_type, func.count(Alert.id))
            .where(Alert.ts >= since).group_by(Alert.rf_attack_type)
        ).all()

        top_rows = s.execute(
            select(Alert.src_ip, func.count(Alert.id).label("n"))
            .where(Alert.ts >= since)
            .group_by(Alert.src_ip).order_by(func.count(Alert.id).desc()).limit(5)
        ).all()

    buckets: dict[str, int] = {}
    for i in range(range_minutes, 0, -1):
        key = (now - timedelta(minutes=i)).strftime("%H:%M")
        buckets[key] = 0
    for ts in rows:
        key = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%H:%M")
        if key in buckets:
            buckets[key] += 1

    return JSONResponse({
        "range_minutes":     range_minutes,
        "total_connections": total_conn,
        "total_alerts":      total_alerts,
        "alerts_in_range":   len(rows),
        "alerts_last_60m":   len(rows),  # kept for backwards compat
        "alerts_per_minute": [{"minute": k, "count": v} for k, v in buckets.items()],
        "attack_type_breakdown": [
            {"type": (t or "unknown"), "count": n} for t, n in type_rows
        ],
        "top_talkers": [{"src_ip": ip, "count": n} for ip, n in top_rows],
    })


@app.get("/api/alerts")
async def alerts(limit: int = 50, offset: int = 0) -> JSONResponse:
    limit = max(1, min(limit, 500))
    with SessionLocal() as s:
        rows = s.execute(
            select(Alert).order_by(Alert.id.desc()).offset(offset).limit(limit)
        ).scalars().all()
    return JSONResponse([_alert_to_dict(a) for a in rows])


@app.get("/api/connections")
async def connections(limit: int = 50, offset: int = 0) -> JSONResponse:
    limit = max(1, min(limit, 500))
    with SessionLocal() as s:
        rows = s.execute(
            select(Connection).order_by(Connection.id.desc()).offset(offset).limit(limit)
        ).scalars().all()
    return JSONResponse([_conn_to_dict(c) for c in rows])


# ---------------------------------------------------------------------------
# WebSocket: live alert push
# ---------------------------------------------------------------------------
@app.websocket("/ws/alerts")
async def ws_alerts(ws: WebSocket):
    await hub.connect(ws)
    try:
        # Keep the socket open; we only send server->client, so we just wait.
        while True:
            await ws.receive_text()   # discarded; clients may send pings
    except WebSocketDisconnect:
        pass
    finally:
        await hub.disconnect(ws)

# ---------------------------------------------------------------------------
# Pipeline control (used by the Start/Stop buttons on the dashboard)
# ---------------------------------------------------------------------------
@app.get("/api/pipeline/status")
async def pipeline_status():
    return Pipeline().status()

@app.post("/api/pipeline/start")
async def pipeline_start():
    try:
        return Pipeline().start()
    except FileNotFoundError as e:
        # Happens if `zeek` is not in PATH for the user running uvicorn.
        return JSONResponse(
            {"ok": False, "error": f"zeek not found in PATH ({e}). "
                                    "Make sure /opt/zeek/bin is in PATH."},
            status_code=500,
        )
    except PermissionError as e:
        return JSONResponse(
            {"ok": False, "error": f"permission denied: {e}. "
                                    "Did you run the setcap step on zeek?"},
            status_code=500,
        )

@app.post("/api/pipeline/stop")
async def pipeline_stop():
    return Pipeline().stop()        