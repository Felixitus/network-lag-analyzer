"""Internet line API: DSL values, FRITZ!Box events, outages, and the outage report as CSV."""
from __future__ import annotations

import asyncio
import time
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import StreamingResponse

from .. import __version__
from ..analysis import contract, line, monthly
from ..database import repository as repo
from ..util.tabular import CsvFormat, csv_stream

router = APIRouter(prefix="/api/line")

SPANS = {"24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
Span = Literal["24h", "7d", "30d"]


def _events(c, start: int, end: int, all_kinds: bool) -> list[dict]:
    rows = [dict(r) for r in c.execute(
        "SELECT ts, kind, grp, msg FROM fritz_events WHERE ts>=? AND ts<? ORDER BY ts DESC", (start, end))]
    if not all_kinds:
        rows = [r for r in rows if r["kind"] in line.LINE_KINDS]
    for r in rows:
        r["label"] = line.KIND_LABELS.get(r["kind"], r["kind"])
    return rows


@router.get("")
async def line_page(request: Request, range: Span = Query("24h"), all_events: bool = False):
    core = request.app.state.core
    end = int(time.time()) + 1
    start = end - SPANS[range]

    def q(c):
        stats = [repo.decode_line(r) for r in c.execute("SELECT * FROM line_stats WHERE ts>=? AND ts<? ORDER BY ts", (start, end))]
        events = _events(c, start, end, all_events)
        outs = line.outages(c, start, end)
        return stats, events, outs

    stats, events, outs = await core.db.read(q)
    for o in outs:
        o["events"] = line.match_events(o, events)
    deltas = line.error_deltas(stats)
    return {
        "status": core.line_status,
        "series": {
            "ts": [r["ts"] for r in stats],
            "down_kbit": [r["down_kbit"] for r in stats], "up_kbit": [r["up_kbit"] for r in stats],
            "down_max_kbit": [r["down_max_kbit"] for r in stats], "up_max_kbit": [r["up_max_kbit"] for r in stats],
            "l2_down_kbit": [r.get("l2_down_kbit") for r in stats], "l2_up_kbit": [r.get("l2_up_kbit") for r in stats],
            "down_snr_db": [r["down_snr_db"] for r in stats], "up_snr_db": [r["up_snr_db"] for r in stats],
            "crc": [d["crc"] for d in deltas], "errored_secs": [d["errored_secs"] for d in deltas],
            "retrains": [d["retrains"] for d in deltas],
        },
        "events": events,
        "outages": outs,
        "outage_minutes": sum(o["minutes"] for o in outs),
        "note": "Line values and events come from the FRITZ!Box; outages are minutes in which none of the "
                "internet targets answered a single ping from the Pi (per-minute values, kept "
                f"{core.cfg.retention.aggregate_days:g} days).",
    }


CONTRACT_SPANS = {"7d": 7, "30d": 30, "90d": 90, "365d": 365}


@router.get("/contract")
async def contract_stats(request: Request, range: Literal["7d", "30d", "90d", "365d"] = Query("30d")):
    """How much of the time the line's rate reached the paid speed, per direction and per day."""
    core = request.app.state.core
    end = int(time.time())
    start = end - CONTRACT_SPANS[range] * 86400
    paid = core.cfg.contract

    def q(c):
        rows = [repo.decode_line(r) for r in c.execute(
            "SELECT ts, dsl_up, down_kbit, up_kbit, l2_down_kbit, l2_up_kbit FROM line_stats "
            "WHERE ts>=? AND ts<? ORDER BY ts", (start, end))]
        # Highest 1-minute average actually used per day: context for the line rate, not a speed test
        peaks: dict[str, dict] = {}
        for r in c.execute("SELECT ts, down_bps, up_bps FROM measurements WHERE res=60 AND ts>=? AND ts<?", (start, end)):
            day = time.strftime("%Y-%m-%d", time.localtime(r["ts"]))
            p = peaks.setdefault(day, {"down": 0, "up": 0})
            p["down"] = max(p["down"], r["down_bps"] or 0)
            p["up"] = max(p["up"], r["up_bps"] or 0)
        return rows, peaks

    rows, peaks = await core.db.read(q)
    paid_kbit = {"down": paid.down_mbit * 1000 if paid.down_mbit else None,
                 "up": paid.up_mbit * 1000 if paid.up_mbit else None}
    res = contract.compliance(rows, paid_kbit, end, peaks)
    res.update(range=range, start=start, end=end, paid={"down_mbit": paid.down_mbit, "up_mbit": paid.up_mbit},
               first_ts=rows[0]["ts"] if rows else None,
               peak_days=core.cfg.retention.aggregate_days)
    return res


@router.get("/detail")
async def dsl_detail(request: Request):
    """Read live from the box: DSL profile, SNR per tone group, line diagnosis, layer-2 rates."""
    core = request.app.state.core
    src = core.fritz or core.demo_line
    if src is None:
        return {"available": False, "reason": "no FRITZ!Box access (enter it in Setup)"}
    out: dict = {"available": True}
    for key, fn in (("dsl", "dsl_detail"), ("addon", "addon_infos")):
        try:
            out[key] = await asyncio.to_thread(getattr(src, fn))
        except Exception as e:  # noqa: BLE001 - each part on its own: an old box may lack one
            out[key] = None
            out[f"{key}_error"] = str(e)
    if out.get("dsl") is None and out.get("addon") is None:
        out["available"] = False
        out["reason"] = out.get("dsl_error") or "the FRITZ!Box offers no DSL details"
    return out


@router.get("/priority")
async def wan_priority(request: Request, range: Literal["1h", "6h", "24h"] = Query("6h"),
                       start: int | None = Query(None, ge=0), end: int | None = Query(None, ge=0)):
    """Upload by the FRITZ!Box's priority classes, from its online monitor (5-second steps).
    start/end (at most a day apart) pick a window, e.g. around an incident."""
    core = request.app.state.core
    if start is not None and end is not None and 0 < end - start <= 86400:
        pass
    else:
        end = int(time.time()) + 1
        start = end - {"1h": 3600, "6h": 6 * 3600, "24h": 86400}[range]
    rows = await core.db.read(lambda c: [dict(r) for r in c.execute(
        "SELECT * FROM wan_prio WHERE ts>=? AND ts<? ORDER BY ts", (start, end))])
    keys = ("down_bps", "up_bps", "rt_bps", "high_bps", "def_bps", "low_bps")
    return {"status": core.wan_prio_status, "start": start, "end": end, "step": repo.WAN_PRIO_STEP,
            "series": {"ts": [r["ts"] for r in rows], **{k: [r[k] for r in rows] for k in keys}},
            "totals": {k: sum(r[k] or 0 for r in rows) for k in ("rt_bps", "high_bps", "def_bps", "low_bps")}}


def _t(ts) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


@router.get("/outages.csv")
async def outage_report(request: Request, days: int = Query(30, ge=1, le=730), locale: Literal["de", "en"] = "de"):
    """Outage report for the provider: our own measured outages plus the FRITZ!Box events around them."""
    core = request.app.state.core
    end = int(time.time()) + 1
    start = end - days * 86400

    def q(c):
        return line.outages(c, start, end), _events(c, start, end, False)

    outs, events = await core.db.read(q)
    rows: list[list] = [
        ["Outage report", f"Network Lag Analyzer {__version__}"],
        ["Created", _t(time.time())],
        ["Period", f"{_t(start)} - {_t(end)}"],
        ["Method", "Minutes in which none of the internet targets answered a ping from inside the home network; "
                   "events from the FRITZ!Box event log within 5 minutes of the outage"],
        [],
        ["Start", "End", "Minutes", "FRITZ!Box events"],
    ]
    for o in outs:
        evs = line.match_events(o, events)
        rows.append([_t(o["start"]), _t(o["end"]), o["minutes"],
                     " | ".join(f"{_t(e['ts'])} {e['label']}: {e['msg']}" for e in sorted(evs, key=lambda e: e["ts"]))])
    rows += [[], ["Total", "", sum(o["minutes"] for o in outs), f"{len(outs)} outages"]]
    fn = f"outages-{time.strftime('%Y%m%d')}.csv"
    return StreamingResponse(csv_stream(rows, CsvFormat(locale)), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="{fn}"', "Cache-Control": "no-store"})


@router.get("/report.csv")
async def monthly_report(request: Request, month: str | None = Query(None, pattern=r"^\d{4}-\d{2}$"),
                         locale: Literal["de", "en"] = "de"):
    """A month of the line per day, for the provider: outages, FRITZ!Box events, incidents, rate against
    the paid speed. Without month: the current one."""
    core = request.app.state.core
    now = time.time()
    month = month or time.strftime("%Y-%m", time.localtime(now))
    try:
        start, end = monthly.month_bounds(month)
    except ValueError as e:
        raise HTTPException(422, str(e)) from None
    if start > now:
        raise HTTPException(422, "This month has not begun yet")
    paid = core.cfg.contract
    paid_kbit = {"down": paid.down_mbit * 1000 if paid.down_mbit else None,
                 "up": paid.up_mbit * 1000 if paid.up_mbit else None}
    await core.db.flush()
    rep = await core.db.read(lambda c: monthly.collect(c, start, end, paid_kbit, now))
    rows = monthly.table(rep, {"down_mbit": paid.down_mbit, "up_mbit": paid.up_mbit}, __version__, now)
    return StreamingResponse(csv_stream(rows, CsvFormat(locale)), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="line-report-{month}.csv"',
                                      "Cache-Control": "no-store"})
