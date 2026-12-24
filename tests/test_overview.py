"""Overview page: status lights and the timeline of stored measurements."""
import os
import time

import pytest
from fastapi.testclient import TestClient

from backend.analysis import overview as ov
from backend.config import Thresholds
from backend.database.repository import Database

GW = "192.0.2.1"
T0 = 1_792_000_800          # multiple of 600


@pytest.fixture
def db(tmp_path):
    d = Database(str(tmp_path / "x.sqlite3"))
    d.init_sync()
    d.write_sync(lambda c: c.execute("INSERT INTO targets(id, address, name, kind) VALUES (1, ?, 'Router', 'gateway')", (GW,)))
    yield d
    d.close()


def minute(c, ts, probes=60, lost=0, rtt=20.0, dns_fail=0, gw_lost=0):
    c.execute("INSERT INTO measurements(res, ts, rtt_avg, probes, lost, dns_fail) VALUES (60,?,?,?,?,?)",
              (ts, int(rtt * 100), probes, lost, dns_fail))
    c.execute("INSERT INTO target_measurements(res, ts, target_id, rtt_avg, probes, lost) VALUES (60,?,1,80,60,?)", (ts, gw_lost))


def cells(db, key, n=3):
    tl = db.read_sync(lambda c: ov.timeline(c, Thresholds(), GW, T0, T0 + 600 * n, 600))
    return [(x or {}).get("level") if x else None for x in next(r for r in tl["rows"] if r["key"] == key)["cells"]]


def test_a_bucket_without_measurements_is_not_reported_as_good(db):
    db.write_sync(lambda c: [minute(c, T0 + 60 * i) for i in range(10)])
    assert cells(db, "internet") == ["good", None, None]
    assert cells(db, "dns") == ["good", None, None]


def test_one_offline_minute_makes_the_bucket_critical(db):
    db.write_sync(lambda c: [minute(c, T0 + 60 * i, lost=60 if i == 3 else 0) for i in range(10)])
    tl = db.read_sync(lambda c: ov.timeline(c, Thresholds(), GW, T0, T0 + 600, 600))
    cell = tl["rows"][0]["cells"][0]
    assert cell["level"] == "critical" and "1 min offline" in cell["text"]


def test_loss_on_the_link_to_the_router_shows_up_in_its_own_row(db):
    # the lesson from a week of silent loss on the Pi's own cable: internet and router rows differ
    db.write_sync(lambda c: [minute(c, T0 + 60 * i, lost=6, gw_lost=6) for i in range(10)])
    assert cells(db, "router", 1) == ["critical"]
    assert cells(db, "internet", 1) == ["critical"]


def test_latency_uses_the_worst_minute_and_the_configured_thresholds(db):
    db.write_sync(lambda c: [minute(c, T0 + 60 * i, rtt=120.0 if i == 5 else 15.0) for i in range(10)])
    assert cells(db, "latency", 1) == ["critical"]


def test_dns_failures_in_several_minutes_are_critical_a_single_one_a_warning(db):
    db.write_sync(lambda c: [minute(c, T0 + 60 * i, dns_fail=1 if i < 3 else 0) for i in range(10)]
                  + [minute(c, T0 + 600 + 60 * i, dns_fail=2 if i == 0 else 0) for i in range(10)])
    assert cells(db, "dns", 2) == ["critical", "warning"]


def test_reboots_are_recognized_from_a_new_boot_time():
    log = ov.record_start([], 1000.0, 900.0)
    log = ov.record_start(log, 2000.0, 900.0)       # service restart only
    log = ov.record_start(log, 5000.0, 4950.0)      # Pi rebooted
    kinds = [(r["kind"], r["ts"]) for r in ov.restarts(log, 0, 10_000)]
    assert kinds == [("boot", 900.0), ("service", 1000.0), ("service", 2000.0), ("boot", 4950.0), ("service", 5000.0)]


def test_a_boot_time_after_the_start_is_not_trusted():
    # clock jumped after boot: the computed boot time would lie in the future of the start
    log = ov.record_start([], 1000.0, 1500.0)
    assert [r["kind"] for r in ov.restarts(log, 0, 10_000)] == ["service"]


def test_restart_log_is_bounded():
    log = []
    for i in range(ov.RESTART_LOG_MAX + 20):
        log = ov.record_start(log, float(i), None)
    assert len(log) == ov.RESTART_LOG_MAX and log[-1]["ts"] == ov.RESTART_LOG_MAX + 19


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    d = tmp_path_factory.mktemp("nla-overview")
    os.environ["NLA_DEV_MODE"] = "1"
    os.environ["NLA_DATA_DIR"] = str(d)
    os.environ["NLA_CONFIG"] = str(d / "missing.yaml")
    from backend.api import create_app
    from backend.core import Core
    with TestClient(create_app(Core())) as c:
        c.get("/")
        time.sleep(1.5)
        yield c
    for k in ("NLA_DEV_MODE", "NLA_DATA_DIR", "NLA_CONFIG"):
        os.environ.pop(k, None)


def test_overview_api_has_lights_timeline_and_this_start(client):
    r = client.get("/api/overview").json()
    keys = [l["key"] for l in r["lights"]]
    assert keys[:2] == ["internet", "router"] and {"dns", "pi"} <= set(keys)
    assert all(l["level"] in ("good", "warning", "critical", "unknown") for l in r["lights"])
    tl = r["timeline"]
    assert len(tl["starts"]) == 144 and all(len(row["cells"]) == 144 for row in tl["rows"])
    assert any(x["kind"] == "service" for x in r["restarts"])
    assert len(client.get("/api/overview?range=7d").json()["timeline"]["starts"]) == 168
    assert client.get("/api/overview?range=1y").status_code == 422


def test_the_last_hour_keeps_unmeasured_minutes_as_gaps(db):
    now = T0 + 3600
    db.write_sync(lambda c: [minute(c, T0 + 60 * i, rtt=20.0 + i) for i in (0, 1, 2, 50)])
    s = db.read_sync(lambda c: ov.sparklines(c, now, GW))
    assert s["start"] == T0 and len(s["internet"]) == 60
    assert s["internet"][:4] == [20.0, 21.0, 22.0, None] and s["internet"][50] == 70.0
    assert s["router"][0] == 0.8 and s["router"][3] is None
    assert s["loss"][0] == 0.0 and s["loss"][3] is None          # not measured is not "0 % loss"


def test_the_normal_range_needs_six_hours_and_leaves_outages_out(db):
    now = T0 + 86400
    db.write_sync(lambda c: [minute(c, T0 + 60 * i, rtt=20.0) for i in range(300)])
    assert db.read_sync(lambda c: ov.normal_bands(c, now, GW))["ping"] is None
    db.write_sync(lambda c: [minute(c, T0 + 60 * i, rtt=10.0 + i % 20) for i in range(300, 700)])
    db.write_sync(lambda c: [minute(c, T0 + 60 * i, rtt=900.0, lost=60) for i in range(700, 760)])  # total outage
    b = db.read_sync(lambda c: ov.normal_bands(c, now, GW))
    assert b["ping"]["minutes"] == 700 and b["ping"]["high"] < 900
    assert b["router"]["low"] == b["router"]["high"] == 0.8


def _l(key, level, value="x", detail="d"):
    return {"key": key, "label": key.title(), "level": level, "value": value, "detail": detail}


def test_the_verdict_names_the_worst_core_light_and_otherwise_since_when_all_is_fine():
    fine = [_l("internet", "good"), _l("router", "good"), _l("line", "good"), _l("pi", "critical")]
    last = {"id": 3, "source": "auto", "ts_start": T0, "ts_end": T0 + 120, "title": "t", "cause": "c"}
    v = ov.verdict(fine, last, 2)
    assert v["kind"] == "fine" and v["since"] == T0 + 120 and v["recent"] == 2   # the Pi is not a core light
    v = ov.verdict([_l("internet", "warning"), _l("router", "critical", "No answer"), _l("line", "good")], last, 0)
    assert v["kind"] == "problem" and v["light"] == "router" and v["text"] == "Router: No answer"
    assert ov.verdict([_l("internet", "unknown")], None, 0)["kind"] == "unknown"
    assert ov.verdict(fine, None, 0)["since"] is None
    # an incident in progress is not "fine", although its row already has a (moving) end
    v = ov.verdict(fine, last, 1, {"id": 4, "ts_start": T0 + 600})
    assert v["kind"] == "watch" and v["text"] == "Incident in progress"


def test_overview_and_baseline_carry_the_tile_data(client):
    r = client.get("/api/overview").json()
    assert r["verdict"]["kind"] in ("fine", "watch", "problem", "unknown")
    assert len(r["sparks"]["internet"]) == 60 and set(r["bands"]) >= {"ping", "jitter", "router"}
    b = client.get("/api/baseline").json()
    assert b["thresholds"]["ping_warning"] > 0 and "bands" in b
    assert b["line"] is None or b["line"]["down_kbit"] > 0
