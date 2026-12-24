"""Overview API: status lights, timeline of the last hours, restarts and incidents in it."""
from __future__ import annotations

import time
from typing import Literal

from fastapi import APIRouter, Query, Request

from ..analysis import contract, line, overview as ov, presence
from ..database import repository as repo

router = APIRouter(prefix="/api")

# range → (seconds, bucket seconds): 144 cells for a day, 168 for a week
SPANS = {"24h": (86400, 600), "7d": (604800, 3600)}


@router.get("/overview")
async def overview(request: Request, range: Literal["24h", "7d"] = Query("24h")):
    core = request.app.state.core
    secs, bucket = SPANS[range]
    end = (int(time.time()) // bucket + 1) * bucket
    start = end - secs
    th, gateway = core.cfg.thresholds, core.gateway

    def q(c):
        tl = ov.timeline(c, th, gateway, start, end, bucket)
        incidents = [dict(r) for r in c.execute(
            """SELECT id, source, ts_start, ts_end, title, cause, category, confidence FROM incidents
               WHERE ts_start < ? AND COALESCE(ts_end, ts_start) >= ? ORDER BY ts_start""", (end, start))]
        log = repo.get_setting(c, ov.RESTART_LOG_KEY, [])
        events = [{"ts": r[0], "kind": r[1], "label": line.KIND_LABELS.get(r[1], r[1])} for r in c.execute(
            f"SELECT ts, kind FROM fritz_events WHERE ts>=? AND ts<? AND kind IN ({','.join('?' * len(line.LINE_KINDS))})",
            (start, end, *line.LINE_KINDS))]
        last = c.execute("SELECT id, source, ts_start, ts_end, title, cause FROM incidents "
                         "ORDER BY ts_start DESC LIMIT 1").fetchone()
        now = int(time.time())
        recent = c.execute("SELECT COUNT(*) FROM incidents WHERE ts_start >= ?", (now - 86400,)).fetchone()[0]
        extra = {"sparks": ov.sparklines(c, now, gateway), "bands": ov.normal_bands(c, now, gateway),
                 "last": dict(last) if last else None, "recent": recent, "paid": _paid_share(c, core, now)}
        return tl, incidents, log, events, repo.get_setting(c, presence.ACK_KEY, {}), extra

    tl, incidents, log, line_events, acked, extra = await core.db.read(q)
    devs = core.devices.all()
    new = presence.new_devices(devs, acked, start)
    lights = ov.lights(core) + [ov.devices_light(core, new, presence.unknown_devices(devs, acked))]
    return {"now": time.time(), "lights": lights, "timeline": tl, "incidents": incidents,
            "verdict": ov.verdict(lights, extra["last"], extra["recent"], _open_incident(core)), "sparks": extra["sparks"],
            "bands": extra["bands"], "paid": extra["paid"],
            "restarts": ov.restarts(log, start, end), "line_events": line_events,
            "new_devices": [{"ts": d["first_seen"], "name": d["name"], "mac": d["mac"]} for d in new],
            "note": "Each cell sums the stored per-minute measurements. Hatched: nothing was measured."}


PAID_DAYS = 7


def _paid_share(c, core, now: int) -> dict | None:
    """Share of the last week at the paid speed, for the line tile. None without a paid speed."""
    paid = core.cfg.contract
    if not paid.down_mbit and not paid.up_mbit:
        return None
    rows = [repo.decode_line(r) for r in c.execute(
        "SELECT ts, dsl_up, down_kbit, up_kbit, l2_down_kbit, l2_up_kbit FROM line_stats WHERE ts>=? AND ts<? ORDER BY ts",
        (now - PAID_DAYS * 86400, now))]
    res = contract.compliance(rows, {"down": paid.down_mbit * 1000 if paid.down_mbit else None,
                                     "up": paid.up_mbit * 1000 if paid.up_mbit else None}, now)
    d = res["directions"]
    return {"days": PAID_DAYS, "down": d["down"]["share"]["100"], "up": d["up"]["share"]["100"]}


@router.get("/baseline")
async def baseline(request: Request):
    """For the live page: what is normal here (7 days), the thresholds, and the line's rate."""
    core = request.app.state.core
    now = int(time.time())
    bands = await core.db.read(lambda c: ov.normal_bands(c, now, core.gateway))
    dsl = (core.line_status or {}).get("dsl") or {}
    th = core.cfg.thresholds
    return {"bands": bands,
            "thresholds": {"ping_warning": th.ping_warning, "ping_critical": th.ping_critical,
                           "jitter_warning": th.jitter_warning, "packet_loss_warning": th.packet_loss_warning,
                           "gateway_warning": th.gateway_warning},
            "line": {"down_kbit": dsl.get("down_kbit"), "up_kbit": dsl.get("up_kbit")} if dsl.get("status") == "Up" else None}


def _open_incident(core) -> dict | None:
    cur = getattr(getattr(core, "correlator", None), "current", None)
    return {"id": cur.id, "ts_start": cur.ts_start} if cur is not None else None
