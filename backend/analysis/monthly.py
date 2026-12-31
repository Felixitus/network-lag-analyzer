"""A month of the internet line in one table, for the provider: per day how long the Pi measured,
the outages, what the FRITZ!Box logged, the incidents, and the line rate against the paid speed.

A day the Pi did not measure stays empty - not "0 minutes of outage". A provider reads an
empty cell as "no data", and a zero as "the line was fine", which nobody knows.
"""
from __future__ import annotations

import re
import time

from . import contract, line

MONTH_RE = re.compile(r"^(\d{4})-(0[1-9]|1[0-2])$")


def _day(ts: float) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def month_bounds(ym: str) -> tuple[int, int]:
    """'2026-12' → local midnight of the 1st up to local midnight of the next month's 1st."""
    m = MONTH_RE.match(ym)
    if not m:
        raise ValueError("month must look like 2026-12")
    y, mo = int(m[1]), int(m[2])
    if not 2000 <= y <= 2100:       # mktime overflows far outside (year 1 was a server error)
        raise ValueError("month must lie between 2000 and 2100")
    ny, nmo = (y + 1, 1) if mo == 12 else (y, mo + 1)
    start = int(time.mktime((y, mo, 1, 0, 0, 0, 0, 0, -1)))
    end = int(time.mktime((ny, nmo, 1, 0, 0, 0, 0, 0, -1)))
    return start, end


def collect(conn, start: int, end: int, paid_kbit: dict, now: float) -> dict:
    end = int(min(end, now))
    days: dict[str, dict] = {}
    t = start
    while t < end:                  # every day of the month up to now, measured or not
        days[_day(t)] = {"day": _day(t), "measured_min": 0, "down_min": 0, "outages": 0, "dsl_down": 0,
                         "disconnected": 0, "incidents": 0, "reports": 0}
        t = int(time.mktime(time.localtime(t)[:2] + (time.localtime(t)[2] + 1, 0, 0, 0, 0, 0, -1)))

    for ts, probes, lost in conn.execute(
            "SELECT ts, probes, lost FROM measurements WHERE res=60 AND ts>=? AND ts<?", (start, end)):
        d = days.get(_day(ts))
        if d is None or not probes:
            continue
        d["measured_min"] += 1
        if lost == probes:
            d["down_min"] += 1
    for o in line.outages(conn, start, end):
        d = days.get(_day(o["start"]))
        if d is not None:
            d["outages"] += 1
    for ts, kind in conn.execute("SELECT ts, kind FROM fritz_events WHERE ts>=? AND ts<? "
                                 "AND kind IN ('dsl_down', 'disconnected')", (start, end)):
        d = days.get(_day(ts))
        if d is not None:
            d[kind] += 1
    for ts, source in conn.execute("SELECT ts_start, source FROM incidents WHERE ts_start>=? AND ts_start<?",
                                   (start, end)):
        d = days.get(_day(ts))
        if d is not None:
            d["incidents" if source == "auto" else "reports"] += 1

    rows = [dict(r) for r in conn.execute(
        "SELECT ts, dsl_up, down_kbit, up_kbit, l2_down_kbit, l2_up_kbit FROM line_stats "
        "WHERE ts>=? AND ts<? ORDER BY ts", (start, end))]
    comp = contract.compliance(rows, paid_kbit, end)
    for r in comp["days"]:
        if r["day"] in days:
            days[r["day"]].update({k: v for k, v in r.items() if k != "day"})
    for d in days.values():
        if not d["measured_min"]:
            d["down_min"] = d["outages"] = None          # not measured, not "no outage"
    return {"start": start, "end": end, "days": list(days.values()), "contract": comp,
            "line_rows": len(rows)}


def _mbit(kbit):
    return None if kbit is None else round(kbit / 1000, 1)


def table(rep: dict, paid: dict, version: str, created: float) -> list[list]:
    """The report as rows for the CSV writer."""
    def t(ts):
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))
    pd, pu = paid.get("down_mbit"), paid.get("up_mbit")
    paid_txt = (f"Download {pd:g} Mbit/s, upload {pu:g} Mbit/s" if pd and pu else
                f"Download {pd:g} Mbit/s" if pd else f"Upload {pu:g} Mbit/s" if pu else
                "not entered (Line page → paid speed)")
    out: list[list] = [
        ["Monthly line report", f"Network Lag Analyzer {version}"],
        ["Period", f"{t(rep['start'])} - {t(rep['end'])}"],
        ["Created", t(created)],
        ["Paid speed", paid_txt],
        ["Method", "Outage minutes: minutes in which none of the internet targets answered a single ping from "
                   "inside the home network. Line rate: what the FRITZ!Box negotiated (net rate on layer 2 where "
                   "reported), the ceiling of every download - not a speed test. Empty cells were not measured."],
        [],
        ["Day", "Minutes measured", "Outage minutes", "Outages", "DSL sync lost", "Internet disconnected",
         "Incidents", "Lag reports", "Download min (Mbit/s)", "Download median (Mbit/s)",
         "Download at paid speed (% of time)", "Upload min (Mbit/s)", "Upload median (Mbit/s)",
         "Upload at paid speed (% of time)"],
    ]
    for d in rep["days"]:
        out.append([d["day"], d["measured_min"], d["down_min"], d["outages"], d["dsl_down"], d["disconnected"],
                    d["incidents"], d["reports"],
                    _mbit(d.get("down_min_kbit")), _mbit(d.get("down_median_kbit")), d.get("down_ok_pct"),
                    _mbit(d.get("up_min_kbit")), _mbit(d.get("up_median_kbit")), d.get("up_ok_pct")])
    days = rep["days"]
    measured = [d for d in days if d["measured_min"]]

    def total(k, rows=days):
        return sum(d[k] or 0 for d in rows)
    dirs = rep["contract"]["directions"]
    out += [[], ["Total", total("measured_min"), total("down_min", measured) if measured else None,
                 total("outages", measured) if measured else None, total("dsl_down"), total("disconnected"),
                 total("incidents"), total("reports"),
                 _mbit(dirs.get("down", {}).get("min_kbit")), _mbit(dirs.get("down", {}).get("median_kbit")),
                 dirs.get("down", {}).get("share", {}).get("100"),
                 _mbit(dirs.get("up", {}).get("min_kbit")), _mbit(dirs.get("up", {}).get("median_kbit")),
                 dirs.get("up", {}).get("share", {}).get("100")]]
    possible = (rep["end"] - rep["start"]) // 60
    # a number, not text: the CSV writer gives it the locale's decimal sign
    out.append(["Measured share (% of the period)", round(100 * total("measured_min") / possible, 1) if possible else None])
    return out
