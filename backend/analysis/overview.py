"""Overview page: one status light per area, and a timeline of the last hours.

Every light and every timeline cell is computed from measurements only. A cell
without measurements is `None` (shown hatched), never "good": an empty hour is not
a quiet hour.
"""
from __future__ import annotations

import time

from ..database.repository import dec, decode_pi_health
from . import pi_health

LEVELS = ("good", "warning", "critical")
RESTART_LOG_KEY = "restart_log"
RESTART_LOG_MAX = 200


def worst(*levels: str | None) -> str | None:
    known = [lv for lv in levels if lv in LEVELS]
    return max(known, key=LEVELS.index) if known else None


def _light(key: str, label: str, level: str | None, value: str, detail: str = "", href: str | None = None) -> dict:
    return {"key": key, "label": label, "level": level or "unknown", "value": value, "detail": detail, "href": href}


def loss_level(pct: float | None, th) -> str | None:
    if pct is None:
        return None
    return "critical" if pct >= 5 else "warning" if pct >= th.packet_loss_warning else "good"


def rtt_level(ms: float | None, warn: float, crit: float | None = None) -> str | None:
    if ms is None:
        return None
    if crit is not None and ms >= crit:
        return "critical"
    return "warning" if ms >= warn else "good"


# ------------------------------------------------------------------ lights (now)
def internet_light(core) -> dict:
    th = core.cfg.thresholds
    online = core.hub.internet_online()
    if online is None:
        return _light("internet", "Internet", None, "Not available", "No ping measurements in the last seconds", "#/dashboard")
    if online is False:
        return _light("internet", "Internet", "critical", "Offline", "No internet target answers", "#/dashboard")
    last = core.hub.ring[-1] if core.hub.ring else {}
    loss = core.hub.loss_windows().get("60s")
    rtt = last.get("rtt_avg")
    level = worst(loss_level(loss, th), rtt_level(rtt, th.ping_warning, th.ping_critical))
    parts = [f"Ping {rtt:.0f} ms" if rtt is not None else None, f"loss {loss:.1f} % (60 s)" if loss is not None else None]
    return _light("internet", "Internet", level, "Online", " · ".join(p for p in parts if p), "#/dashboard")


def router_light(core) -> dict:
    """The Pi's own path to the router. Losses here look like internet trouble, but are not."""
    th = core.cfg.thresholds
    gw = [t for t in core.hub.target_health() if t["kind"] == "gateway" and t["address"] == core.gateway]
    if not gw or not gw[0]["probes"]:
        return _light("router", "Link to router", None, "Not available", "The router is not measured", "#/dashboard")
    t = gw[0]
    if t["unreachable"]:
        return _light("router", "Link to router", "critical", "No answer", f"{t['address']} does not answer pings", "#/dashboard")
    level = worst(loss_level(t["loss_pct"], th), rtt_level(t["rtt_avg"], th.gateway_warning))
    detail = f"{t['rtt_avg']:.1f} ms · loss {t['loss_pct']:.1f} % ({t['window_seconds']} s)" if t["rtt_avg"] is not None \
        else f"loss {t['loss_pct']:.1f} %"
    verdict = core.link_verdict() if hasattr(core, "link_verdict") else None
    if verdict and verdict.get("text"):
        detail = verdict["text"]
    value = "OK" if level == "good" else "Packet loss" if (t["loss_pct"] or 0) >= th.packet_loss_warning else "Slow"
    return _light("router", "Link to router", level, value, detail, "#/dashboard")


def dns_light(core) -> dict:
    ph = core.pihole_status or {}
    probe = (core.dns.last if core.dns else {}) or {}
    local = next((v for k, v in probe.items() if k.startswith("127.") or k == "::1"), None)
    if local is not None and time.time() - local["ts"] < 60:
        if local["ms"] is None or local["status"] not in ("ok", "nxdomain"):
            return _light("dns", "Pi-hole (DNS)", "critical", "Not answering",
                          f"Last test query: {local['status']}", "#/dns")
        return _light("dns", "Pi-hole (DNS)", "warning" if local["ms"] >= 200 else "good", "Answering",
                      f"Test query {local['ms']:.0f} ms", "#/dns")
    if not ph.get("enabled"):
        return _light("dns", "Pi-hole (DNS)", None, "Not available", "Pi-hole integration is off", "#/settings")
    return _light("dns", "Pi-hole (DNS)", "good" if ph.get("ok") else "critical",
                  "Readable" if ph.get("ok") else "Not available", ph.get("message") or "", "#/dns")


def fritz_light(core) -> dict:
    fs = core.fritz_status or {}
    if not fs.get("enabled"):
        return _light("fritzbox", "FRITZ!Box", None, "Not available", "No FRITZ!Box access configured", "#/settings")
    model = " ".join(x for x in (fs.get("model"), fs.get("firmware")) if x)
    if fs.get("ok") is None:
        return _light("fritzbox", "FRITZ!Box", None, "Connecting…", model, "#/settings")
    if not fs.get("ok"):
        return _light("fritzbox", "FRITZ!Box", "warning", "Error", fs.get("error") or "", "#/settings")
    return _light("fritzbox", "FRITZ!Box", "good", "Connected", model, "#/settings")


def capture_light(core) -> dict:
    cap = core.capture_status or {}
    state = cap.get("state") or "off"
    if state == "running":
        return _light("capture", "Traffic per device", "good", "Measuring", cap.get("source") or "", "#/devices")
    if state in ("disabled", "off", "stopped"):
        return _light("capture", "Traffic per device", None, "Not available", cap.get("error") or f"Capture {state}", "#/settings")
    return _light("capture", "Traffic per device", "warning", state.capitalize(), cap.get("error") or "", "#/settings")


def pi_light(core) -> dict:
    ph = getattr(core, "pi_health", None) or {}
    s = {**(core.loadguard.last or {}), **{k: v for k, v in ph.items() if v is not None}}
    guard = {0: "good", 1: "warning", 2: "warning", 3: "critical"}.get(core.loadguard.level)
    level = worst(guard, ph.get("level"))
    parts = [f"CPU {s['cpu_pct']:.0f} %" if s.get("cpu_pct") is not None else None,
             f"{s['mem_available_mb']} MB free" if s.get("mem_available_mb") is not None else None,
             f"{s['temp_c']:.0f} °C" if s.get("temp_c") is not None else None]
    notes = ph.get("notes") or []
    value = "OK" if level == "good" else (f"Load Guard {core.loadguard.level}" if guard != "good" else "Check")
    return _light("pi", "Raspberry Pi", level, value, notes[0] if notes else " · ".join(p for p in parts if p), "#/pi")


def line_light(core) -> dict:
    ls = core.line_status or {}
    if not ls.get("enabled"):
        return _light("line", "Internet line", None, "Not available", "No FRITZ!Box access configured", "#/line")
    dsl, wan = ls.get("dsl"), ls.get("wan")
    if dsl is None and wan is None:
        return _light("line", "Internet line", None, "Not available", ls.get("error") or "Waiting for the first values", "#/line")
    if wan and (wan.get("status") or "").lower() not in ("connected", ""):
        return _light("line", "Internet line", "critical", wan["status"], "Connection state of the FRITZ!Box", "#/line")
    if dsl:
        detail = f"{(dsl.get('down_kbit') or 0) / 1000:.0f}/{(dsl.get('up_kbit') or 0) / 1000:.0f} Mbit/s"
        if dsl.get("down_snr_db") is not None:
            detail += f" · margin {dsl['down_snr_db']:.0f} dB"
        return _light("line", "Internet line", ls.get("level"), "DSL " + (dsl.get("status") or "?"),
                      (ls.get("notes") or [detail])[0], "#/line")
    return _light("line", "Internet line", "good", wan.get("status") or "?", "", "#/line")


LIGHTS = [internet_light, router_light, line_light, dns_light, fritz_light, capture_light, pi_light]


def lights(core) -> list[dict]:
    return [fn(core) for fn in LIGHTS]


def devices_light(core, new: list[dict], unknown: list[dict]) -> dict:
    devs = core.devices.all()
    online = sum(1 for d in devs if d["active"])
    todo = len({d["mac"] for d in new + unknown})
    if not devs:
        return _light("devices", "Devices", None, "Not available", "No device seen yet", "#/devices")
    detail = f"{len(new)} new, {len(unknown)} without a name - please check" if todo else f"{len(devs)} known"
    return _light("devices", "Devices", "warning" if new else "good", f"{online} online", detail,
                  "#/devices/presence" if new else "#/devices")


# ------------------------------------------------------------------ timeline (history)
def _bucket_rows(conn, start: int, end: int, bucket: int, gateway: str | None) -> dict[int, dict]:
    out: dict[int, dict] = {}

    def cell(ts: int) -> dict:
        return out.setdefault(start + (ts - start) // bucket * bucket, {
            "probes": 0, "lost": 0, "outage_min": 0, "rtt_max": None, "dns_fail": None, "dns_fail_min": 0,
            "gw_probes": 0, "gw_lost": 0, "gw_rtt_max": None})

    for ts, probes, lost, rtt, dns_fail in conn.execute(
            "SELECT ts, probes, lost, rtt_avg, dns_fail FROM measurements WHERE res=60 AND ts>=? AND ts<?", (start, end)):
        c = cell(ts)
        if probes:
            c["probes"] += probes
            c["lost"] += lost or 0
            c["outage_min"] += 1 if lost == probes else 0
        if rtt is not None:
            c["rtt_max"] = max(c["rtt_max"] or 0, dec(rtt, "rtt_avg"))
        if dns_fail is not None:
            c["dns_fail"] = (c["dns_fail"] or 0) + dns_fail
            c["dns_fail_min"] += 1 if dns_fail else 0
    if gateway:
        for ts, probes, lost, rtt in conn.execute(
                """SELECT m.ts, m.probes, m.lost, m.rtt_avg FROM target_measurements m JOIN targets t ON t.id = m.target_id
                   WHERE m.res=60 AND t.kind='gateway' AND t.address=? AND m.ts>=? AND m.ts<?""", (gateway, start, end)):
            c = cell(ts)
            c["gw_probes"] += probes or 0
            c["gw_lost"] += lost or 0
            if rtt is not None:
                c["gw_rtt_max"] = max(c["gw_rtt_max"] or 0, dec(rtt, "rtt_avg"))
    return out


def _pct(lost: int, probes: int) -> float | None:
    return 100.0 * lost / probes if probes else None


def timeline(conn, th, gateway: str | None, start: int, end: int, bucket: int) -> dict:
    """Rows of cells {level, text}; level None = no measurements in that bucket."""
    agg = _bucket_rows(conn, start, end, bucket, gateway)
    starts = list(range(start, end, bucket))
    rows = {"internet": [], "latency": [], "router": [], "dns": []}
    for t in starts:
        c = agg.get(t)
        if c is None:
            for r in rows.values():
                r.append(None)
            continue
        loss = _pct(c["lost"], c["probes"])
        lvl = "critical" if c["outage_min"] else loss_level(loss, th)
        rows["internet"].append(None if loss is None else {
            "level": lvl, "text": (f"{c['outage_min']} min offline · " if c["outage_min"] else "") + f"loss {loss:.1f} %"})
        rows["latency"].append(None if c["rtt_max"] is None else {
            "level": rtt_level(c["rtt_max"], th.ping_warning, th.ping_critical), "text": f"worst minute {c['rtt_max']:.0f} ms"})
        gl = _pct(c["gw_lost"], c["gw_probes"])
        rows["router"].append(None if gl is None else {
            "level": worst(loss_level(gl, th), rtt_level(c["gw_rtt_max"], th.gateway_warning)),
            "text": f"loss {gl:.1f} %" + (f" · worst minute {c['gw_rtt_max']:.1f} ms" if c["gw_rtt_max"] is not None else "")})
        # A failed test query in a single minute is a hiccup; in three or more minutes of
        # the same bucket names stopped resolving for long enough to be noticed.
        rows["dns"].append(None if c["dns_fail"] is None else {
            "level": "good" if not c["dns_fail"] else "critical" if c["dns_fail_min"] >= 3 else "warning",
            "text": f"{c['dns_fail']} failed test queries" if c["dns_fail"] else "all test queries answered"})
    rows["pi"] = pi_cells(conn, starts, bucket)
    labels = {"internet": "Internet", "latency": "Latency", "router": "Link to router", "dns": "DNS", "pi": "Raspberry Pi"}
    return {"start": start, "end": end, "bucket": bucket, "starts": starts,
            "rows": [{"key": k, "label": labels[k], "cells": v} for k, v in rows.items()]}


def pi_cells(conn, starts: list[int], bucket: int) -> list[dict | None]:
    """Worst state of the Pi per bucket: heat, under-voltage, link drops and receive errors on its port."""
    if not starts:
        return []
    rows = [decode_pi_health(r) for r in conn.execute(
        "SELECT * FROM pi_health WHERE ts>=? AND ts<? ORDER BY ts", (starts[0] - 120, starts[-1] + bucket))]
    agg: dict[int, dict] = {}
    for r, d in zip(rows, pi_health.deltas(rows)):
        if r["ts"] < starts[0]:
            continue
        c = agg.setdefault(starts[0] + (r["ts"] - starts[0]) // bucket * bucket,
                           {"temp": None, "undervolt": False, "flaps": 0, "rx_errors": 0, "ftl_down": False})
        if r["temp_c"] is not None:
            c["temp"] = max(c["temp"] or 0, r["temp_c"])
        c["undervolt"] |= bool(r["undervolt"])
        c["ftl_down"] |= r["pihole_active"] == 0
        c["flaps"] += d["carrier_changes"] or 0
        c["rx_errors"] += d["rx_errors"] or 0
    out = []
    for t in starts:
        c = agg.get(t)
        if c is None:
            out.append(None)
            continue
        level, parts = "good", []
        if c["undervolt"] or c["ftl_down"] or (c["temp"] or 0) >= pi_health.TEMP_CRIT:
            level = "critical"
        elif c["flaps"] or c["rx_errors"] or (c["temp"] or 0) >= pi_health.TEMP_WARN:
            level = "warning"
        if c["temp"] is not None:
            parts.append(f"max {c['temp']:.0f} °C")
        if c["undervolt"]:
            parts.append("under-voltage")
        if c["ftl_down"]:
            parts.append("pihole-FTL not running")
        if c["flaps"]:
            parts.append(f"link dropped {c['flaps']}×")
        if c["rx_errors"]:
            parts.append(f"{c['rx_errors']} receive errors")
        out.append({"level": level, "text": " · ".join(parts) or "OK"})
    return out


# ------------------------------------------------------------------ restarts
CLEAN_STOP_KEY = "last_clean_stop"


def record_start(log: list[dict], now: float, boot: float | None, unclean: bool = False,
                 boot_id: str | None = None) -> list[dict]:
    """Appends this service start; a boot time newer than the previous start means the Pi rebooted."""
    log = list(log or [])
    log.append({"ts": now, "boot": boot, **({"boot_id": boot_id} if boot_id else {}),
                **({"unclean": True} if unclean else {})})
    return log[-RESTART_LOG_MAX:]


def boot_id(path: str = "/proc/sys/kernel/random/boot_id") -> str | None:
    """The kernel's id of this boot. Unlike the boot time it does not depend on the clock, which on a Pi
    without a battery clock starts from the last saved time after a power cut - often before the
    previous run's last start, so comparing times says "no reboot" where there was one."""
    try:
        with open(path, encoding="ascii") as f:
            return f.read().strip() or None
    except OSError:
        return None


def unclean_stop(log: list[dict], clean_stop: float | None, now: float, boot: float | None,
                 last_measured: float | None, this_boot: str | None = None) -> dict | None:
    """Did the run before this one end without the service stopping itself?

    The service writes its stop time when it shuts down; a previous start after that time means it
    never got there: a power cut, a hang that needed one, a crash, the out-of-memory killer. None when
    it stopped properly - or when that cannot be told (first start, or a version that did not record
    its stops yet: 0 is the marker for "recording from now on")."""
    if clean_stop is None or not log:
        return None
    prev = log[-1]["ts"]
    if clean_stop >= prev:
        return None
    before = log[-1].get("boot_id")
    if before and this_boot:
        rebooted = before != this_boot
    else:
        rebooted = boot is not None and prev < boot <= now
    return {"last_seen": last_measured if last_measured and last_measured >= prev else None, "rebooted": rebooted}


def unclean_message(u: dict, boot: float | None, start: float) -> tuple[str, str]:
    """Title and text of the message about an unclean stop. `boot` and `start` are read when the message
    goes out, not at the start: by then NTP has set the clock, and the times stored at the start may
    still be the battery-less Pi's stale ones. A gap that comes out negative says only that the clock
    was off, so it is left out."""
    def at(ts):
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))
    seen = f"Last measurement {at(u['last_seen'])}, " if u.get("last_seen") else ""
    back = boot if u["rebooted"] and boot is not None else start
    gap = back - u["last_seen"] if u.get("last_seen") else None
    gap_txt = f" Nothing was measured for {_gap(gap)}." if gap is not None and gap > 0 else ""
    if u["rebooted"]:
        since = f"running again since {at(boot)}" if boot is not None else "running again"
        return ("The Pi restarted without shutting down",
                f"{seen}{since}. A power cut, or a hang that needed one.{gap_txt}")
    return ("The service stopped unexpectedly",
            f"{seen}restarted {at(start)}: a crash or the out-of-memory killer "
            f"(journalctl -u network-lag-analyzer).{gap_txt}")


def _gap(s: float) -> str:
    s = int(s)
    return f"{s // 60} min" if s < 7200 else f"{s // 3600} h {(s % 3600) // 60} min"


def restarts(log: list[dict], start: float, end: float) -> list[dict]:
    """Service starts and Pi reboots in [start, end). The boot time comes from the kernel's uptime and
    is only trusted when it lies before the service start (the clock may jump after boot)."""
    out, prev_boot = [], None
    for e in log or []:
        boot = e.get("boot")
        rebooted = boot is not None and boot <= e["ts"] and (prev_boot is None or boot - prev_boot > 60)
        if rebooted and start <= boot < end:
            out.append({"ts": boot, "kind": "boot",
                        "label": "Pi started after a power cut or hang" if e.get("unclean") else "Pi started"})
        if start <= e["ts"] < end:
            out.append({"ts": e["ts"], "kind": "service", "label": "Service restarted after a crash"
                        if e.get("unclean") and not rebooted else "Service started"})
        if boot is not None:
            prev_boot = boot
    return out


# ------------------------------------------------------------------ sparklines, normal range, verdict
SPARK_MINUTES = 60
BAND_DAYS = 7
BAND_MIN_MINUTES = 360          # under 6 h of history the "normal" range would be a guess


def sparklines(conn, end: int, gateway: str | None, minutes: int = SPARK_MINUTES) -> dict:
    """The last hour per minute on a fixed grid. A minute without a stored value stays None:
    the tile draws a gap there, never a line through time nobody measured."""
    start = end // 60 * 60 - minutes * 60
    idx = {start + 60 * i: i for i in range(minutes)}
    internet, loss, router = [None] * minutes, [None] * minutes, [None] * minutes
    for ts, rtt, probes, lost in conn.execute(
            "SELECT ts, rtt_avg, probes, lost FROM measurements WHERE res=60 AND ts>=? AND ts<?",
            (start, start + minutes * 60)):
        i = idx.get(ts)
        if i is None:
            continue
        internet[i] = dec(rtt, "rtt_avg") if rtt is not None else None
        loss[i] = _pct(lost or 0, probes) if probes else None
    if gateway:
        for ts, rtt in conn.execute(
                """SELECT m.ts, m.rtt_avg FROM target_measurements m JOIN targets t ON t.id = m.target_id
                   WHERE m.res=60 AND t.kind='gateway' AND t.address=? AND m.ts>=? AND m.ts<?""",
                (gateway, start, start + minutes * 60)):
            i = idx.get(ts)
            if i is not None and rtt is not None:
                router[i] = dec(rtt, "rtt_avg")
    return {"start": start, "step": 60, "internet": internet, "loss": loss, "router": router}


def _band(conn, sql: str, args: tuple, col: str) -> dict | None:
    vals = sorted(dec(r[0], col) for r in conn.execute(sql, args) if r[0] is not None)
    if len(vals) < BAND_MIN_MINUTES:
        return None
    pick = lambda p: vals[min(len(vals) - 1, int(len(vals) * p))]   # noqa: E731
    return {"low": pick(0.10), "high": pick(0.90), "minutes": len(vals)}


def normal_bands(conn, now: int, gateway: str | None, days: int = BAND_DAYS) -> dict:
    """What is normal for this line: the middle 80 % of the per-minute values of the last days.
    Minutes with a total outage are left out - they are the exception, not the normal."""
    t0 = now - days * 86400
    base = "FROM measurements WHERE res=60 AND ts>=? AND ts<? AND (probes IS NULL OR lost < probes)"
    out = {"days": days,
           "ping": _band(conn, f"SELECT rtt_avg {base}", (t0, now), "rtt_avg"),
           "jitter": _band(conn, f"SELECT jitter {base}", (t0, now), "jitter"),
           "router": None}
    if gateway:
        out["router"] = _band(conn, """SELECT m.rtt_avg FROM target_measurements m JOIN targets t ON t.id = m.target_id
                                       WHERE m.res=60 AND t.kind='gateway' AND t.address=? AND m.ts>=? AND m.ts<?""",
                              (gateway, t0, now), "rtt_avg")
    return out


CORE_LIGHTS = ("internet", "router", "line")


def verdict(lights: list[dict], last_incident: dict | None, recent: int, open_incident: dict | None = None) -> dict:
    """One sentence for the top of the overview: is everything fine, and since when?

    open_incident is the correlator's incident in progress (memory only): its database row already
    has an end that moves along, so the row alone would read "fine for 40 s" in the middle of it."""
    by = {l["key"]: l for l in lights}
    inet = by.get("internet")
    base = {"last_incident": last_incident, "recent": recent}
    if inet is None or inet["level"] == "unknown":
        return {**base, "kind": "unknown", "level": "unknown", "light": "internet",
                "text": "Not available", "detail": (inet or {}).get("detail") or "No ping measurements yet"}
    for lvl, kind in (("critical", "problem"), ("warning", "watch")):
        for key in CORE_LIGHTS:
            l = by.get(key)
            if l and l["level"] == lvl:
                return {**base, "kind": kind, "level": lvl, "light": key, "text": f"{l['label']}: {l['value']}",
                        "detail": l["detail"]}
    if open_incident:
        # the lights may look fine for a second, the incident is not over
        return {**base, "kind": "watch", "level": "warning", "light": None, "text": "Incident in progress",
                "detail": f"since {time.strftime('%H:%M:%S', time.localtime(open_incident['ts_start']))}"}
    since = last_incident["ts_end"] if last_incident else None
    return {**base, "kind": "fine", "level": "good", "light": None, "since": since,
            "text": "All fine", "detail": None}
