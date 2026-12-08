"""
Demo backend for router-guard.

Three responsibilities:

  1. Serve the watchlist.
       GET  /domains   → text/plain, one domain per line (router-guard reads this)
       PUT  /domains   → update the watchlist (dashboard editor posts here)

  2. Receive alerts from router-guard.
       POST /alert     → application/json, appended to an in-memory ring and
                         broadcast to every connected SSE subscriber.

  3. Serve a tiny dashboard.
       GET  /          → HTML page: recent-alerts feed + watchlist editor
       GET  /alerts         → JSON of recent alerts (initial page load)
       GET  /alerts/stream  → text/event-stream, streams new alerts live

All state is in memory and resets on restart — this is a demo, not a product.
"""
from __future__ import annotations

import asyncio
import json
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.templating import Jinja2Templates


# ── State ─────────────────────────────────────────────────────────────────
# Default watchlist mirrors domains.txt so the committed sample pcap triggers
# visible alerts via DNS (play.google.com), HTTP (example.com), TLS (github.com).
DEFAULT_DOMAINS = ["google.com", "github.com", "example.com", "youtube.com"]

ALERT_RING_SIZE = 500   # most-recent alerts kept for new SSE subscribers

watchlist: list[str] = list(DEFAULT_DOMAINS)
alerts: deque[dict[str, Any]] = deque(maxlen=ALERT_RING_SIZE)

# Each SSE subscriber owns an asyncio.Queue. Broadcast = put on every queue.
_subscribers: set[asyncio.Queue] = set()


# ── App ───────────────────────────────────────────────────────────────────
app = FastAPI(title="Router Guard Demo Backend")
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


# ── Watchlist ─────────────────────────────────────────────────────────────
@app.get("/domains", response_class=PlainTextResponse)
def get_domains() -> str:
    """Plain text, one domain per line — matches the `-d` file format."""
    return "\n".join(watchlist) + "\n" if watchlist else ""


@app.put("/domains", response_class=PlainTextResponse)
async def put_domains(request: Request) -> str:
    """Replace the watchlist.  Body is plain text, one domain per line."""
    body = (await request.body()).decode("utf-8", errors="replace")
    new_list: list[str] = []
    seen: set[str] = set()
    for raw in body.splitlines():
        line = raw.strip().lower()
        if not line or line.startswith("#"):
            continue
        if line in seen:
            continue
        seen.add(line)
        new_list.append(line)
    watchlist[:] = new_list
    return get_domains()


# ── Alerts: receive from router-guard ─────────────────────────────────────
@app.post("/alert")
async def post_alert(request: Request) -> JSONResponse:
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid json"}, status_code=400)

    # Stamp our own received-at so the dashboard orders by server time even
    # when router-guard's clock is skewed.
    payload["_received_at"] = datetime.now(timezone.utc).isoformat()
    alerts.append(payload)

    # Fan out to all SSE subscribers without blocking if a queue is full.
    for q in list(_subscribers):
        try:
            q.put_nowait(payload)
        except asyncio.QueueFull:
            pass

    return JSONResponse({"ok": True})


@app.get("/alerts")
def get_alerts() -> list[dict[str, Any]]:
    """Snapshot used by the dashboard on initial page load."""
    return list(alerts)


@app.get("/alerts/stream")
async def alerts_stream(request: Request) -> StreamingResponse:
    """Server-Sent Events: each new alert is one `data: {...}` frame."""
    q: asyncio.Queue = asyncio.Queue(maxsize=256)
    _subscribers.add(q)

    async def gen():
        try:
            # Nudge to open the stream reliably through proxies.
            yield ": connected\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    item = await asyncio.wait_for(q.get(), timeout=15.0)
                    yield f"data: {json.dumps(item)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            _subscribers.discard(q)

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ── Dashboard ─────────────────────────────────────────────────────────────
@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request, "index.html", {})
