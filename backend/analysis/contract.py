"""Paid speed against what the line delivers: how much of the time the line's rate reached the
speed in the contract.

The line's rate is what the FRITZ!Box negotiated with the provider - the ceiling of every
download. Preferred is the net rate on layer 2 (what is left for data after the DSL framing),
the sync rate only where the box did not report it. A row stands for the time until the next
one, at most MAX_GAP: a longer pause was not measured and counts nowhere, instead of being
filled in. Minutes without DSL synchronization count as "no line", not as a rate of 0.
"""
from __future__ import annotations

import time
from statistics import median

MAX_GAP = 2 * 300 + 60          # two missed 5-minute polls
LEVELS = (100, 90, 50)          # shares of the paid speed that are counted


def _day(ts: int) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def compliance(rows: list[dict], paid_kbit: dict, end: int, peaks: dict | None = None) -> dict:
    """rows: line_stats rows (ts, dsl_up, down_kbit, up_kbit, l2_down_kbit, l2_up_kbit), oldest first.
    paid_kbit: {"down": kbit|None, "up": kbit|None}. peaks: {day: {"down": bps, "up": bps}} of the
    highest 1-minute average actually used (context, not a speed test)."""
    out = {"directions": {}, "days": [], "measured_s": 0, "no_line_s": 0}
    spans = []
    for i, r in enumerate(rows):
        nxt = rows[i + 1]["ts"] if i + 1 < len(rows) else end
        dur = min(nxt - r["ts"], MAX_GAP)
        if dur > 0:
            spans.append((r, dur))
    days: dict[str, dict] = {}
    for d in ("down", "up"):
        paid = paid_kbit.get(d)
        rates, at = [], {lvl: 0 for lvl in LEVELS}
        synced = no_line = 0
        basis = set()
        for r, dur in spans:
            day = days.setdefault(_day(r["ts"]), {"day": _day(r["ts"])})
            if r.get("dsl_up") == 0:
                no_line += dur
                day[f"{d}_no_line_s"] = day.get(f"{d}_no_line_s", 0) + dur
                continue
            v = r.get(f"l2_{d}_kbit")
            if v is not None:
                basis.add("l2")
            else:
                v = r.get(f"{d}_kbit")
                if v is not None:
                    basis.add("sync")
            if v is None:
                continue
            synced += dur
            rates.append(v)
            day.setdefault(f"{d}_rates", []).append(v)
            day[f"{d}_s"] = day.get(f"{d}_s", 0) + dur
            if paid:
                for lvl in LEVELS:
                    if v >= paid * lvl / 100:
                        at[lvl] += dur
                        if lvl == 100:
                            day[f"{d}_ok_s"] = day.get(f"{d}_ok_s", 0) + dur
        out["directions"][d] = {
            "paid_kbit": paid,
            "basis": "l2" if basis == {"l2"} else "sync" if basis == {"sync"} else "mixed" if basis else None,
            "measured_s": synced, "no_line_s": no_line,
            "min_kbit": min(rates) if rates else None, "median_kbit": median(rates) if rates else None,
            "max_kbit": max(rates) if rates else None,
            "share": {str(lvl): (round(100 * at[lvl] / synced, 1) if paid and synced else None) for lvl in LEVELS},
            "min_pct": round(100 * min(rates) / paid, 1) if paid and rates else None,
        }
        out["measured_s"] = max(out["measured_s"], synced)
        out["no_line_s"] = max(out["no_line_s"], no_line)
    for key in sorted(days):
        dd = days[key]
        row = {"day": key}
        for d in ("down", "up"):
            rs = dd.get(f"{d}_rates") or []
            row[f"{d}_min_kbit"] = min(rs) if rs else None
            row[f"{d}_median_kbit"] = median(rs) if rs else None
            row[f"{d}_ok_pct"] = (round(100 * dd.get(f"{d}_ok_s", 0) / dd[f"{d}_s"], 1)
                                  if paid_kbit.get(d) and dd.get(f"{d}_s") else None)
            row[f"{d}_no_line_s"] = dd.get(f"{d}_no_line_s", 0)
            pk = (peaks or {}).get(key, {}).get(d)
            row[f"{d}_peak_kbit"] = round(pk / 1000) if pk else None
        out["days"].append(row)
    return out


STALE_S = 3 * 300 + 60          # three missed polls: the line values no longer say how the line is now


def shortfall(status: dict | None, paid_kbit: dict, pct: float, now: float) -> dict | None:
    """The current line rate against the paid speed, for the alarm.

    None = cannot be told (no FRITZ!Box values, stale values, no paid speed entered, no DSL sync):
    the alarm then keeps its state instead of reporting an all-clear nobody measured.
    Otherwise {"below": bool, "text": str, "dirs": [...]}, "below" when a direction lies under pct %."""
    st = status or {}
    dsl, addon = st.get("dsl") or {}, st.get("addon") or {}
    if not st.get("ts") or now - st["ts"] > STALE_S or not dsl:
        return None
    if str(dsl.get("status") or "").lower() != "up":
        return None                 # no sync is the line alarm's business, not a slow line
    dirs, seen = [], False
    for d, label in (("down", "Download"), ("up", "Upload")):
        paid = paid_kbit.get(d)
        rate = addon.get(f"l2_{d}_kbit")
        if rate is None:
            rate = dsl.get(f"{d}_kbit")
        if not paid or rate is None:
            continue
        seen = True
        share = 100 * rate / paid
        if share < pct:
            dirs.append(f"{label} {rate / 1000:.1f} Mbit/s - {share:.0f} % of the paid {paid / 1000:g} Mbit/s")
    if not seen:
        return None
    return {"below": bool(dirs), "dirs": dirs,
            "text": ("; ".join(dirs) + ". Line rate from the FRITZ!Box: no download can be faster.") if dirs else ""}
