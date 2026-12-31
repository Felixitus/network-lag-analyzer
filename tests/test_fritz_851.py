"""FRITZ!OS 8.5x data points: online monitor, layer-2 rates, DSL details, and the paid-speed statistic."""
import os
import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from backend.analysis import contract
from backend.database import migrations
from backend.database import repository as repo
from backend.database.repository import Database
from test_line import box
from test_security import csrf

T0 = 1_792_000_800


def test_online_monitor_is_read_in_bit_per_second_newest_first():
    fb = box({("WANCommonInterfaceConfig", "X_AVM-DE_GetOnlineMonitor"): {
        "NewSyncGroupMode": "VDSL", "Newds_current_bps": "1000,2000", "Newus_current_bps": "500,600",
        "Newprio_realtime_bps": "400,0", "Newprio_high_bps": "0,0", "Newprio_default_bps": "100,600",
        "Newprio_low_bps": "0,", "Newmc_current_bps": "0,0"}})
    m = fb.online_monitor()
    # the box calls them bps, but they are bytes per second
    assert m["down"] == [8000, 16000] and m["up"] == [4000, 4800]
    assert m["realtime"] == [3200, 0] and m["default"] == [800, 4800]
    assert m["low"] == [0, None]           # an empty field is not measured, not zero
    assert m["mode"] == "VDSL"


def test_layer2_rates_and_an_unreported_tariff():
    fb = box({("WANCommonInterfaceConfig", "X_AVM-DE_GetAddonInfos"): {
        "NewX_AVM-DE_L2Downstream": "55319000", "NewX_AVM-DE_L2Upstream": "22338000",
        "NewX_AVM-DE_SyncDownstream": "56668000", "NewX_AVM-DE_SyncUpstream": "23007000",
        "NewX_AVM-DE_TariffDataRateDownstream": "0", "NewX_AVM-DE_TariffDataRateUpstream": "0",
        "NewX_AVM-DE_WANAccessType": "DSL"}})
    a = fb.addon_infos()
    assert (a["l2_down_kbit"], a["l2_up_kbit"]) == (55319, 22338)
    assert a["tariff_down_kbit"] is None and a["tariff_up_kbit"] is None


def test_dsl_detail_keeps_unused_tones_out_of_the_values():
    fb = box({("WANDSLInterfaceConfig", "X_AVM-DE_GetDSLInfo"): {
        "NewCurrentProfile": "35b", "NewModulationType": "VDSL", "NewLinkStatus": "Up", "NewSNRGds": "16",
        "NewSNRGus": "16", "NewSNRpsds": "0,0,90,255,101", "NewSNRpsus": "0,88,0,0,0"},
        ("WANDSLInterfaceConfig", "X_AVM-DE_GetDSLDiagnoseInfo"): {
        "NewX_AVM-DE_DSLSignalLossTime": "0", "NewX_AVM-DE_CableNokDistance": "0", "NewX_AVM-DE_DSLDiagnoseState": "NONE"}})
    d = fb.dsl_detail()
    assert d["profile"] == "35b" and d["group_down"] == 16
    assert d["snr_down"] == [None, None, 90, None, 101] and d["snr_up"] == [None, 88, None, None, None]
    assert d["signal_loss"] == 0 and d["cable_fault_m"] is None


def test_dsl_detail_is_none_on_a_box_without_dsl():
    assert box({}).dsl_detail() is None


def test_online_monitor_rows_land_on_a_five_second_grid():
    mon = {"down": [8, 9, None], "up": [1, 2, None], "realtime": [1, 1, None], "high": [0, 0, None],
           "default": [0, 1, None], "low": [0, 0, None]}
    rows = repo.wan_prio_rows(T0 + 7.9, mon)
    assert [r[0] for r in rows] == [T0 + 5, T0]          # the all-empty step is left out
    assert rows[0][1:] == (8, 1, 1, 0, 0, 0)


def test_a_box_event_read_again_after_its_clock_was_corrected_is_stored_once(tmp_path):
    db = Database(str(tmp_path / "x.sqlite3"))
    db.init_sync()
    ev = {"ts": T0, "kind": "dsl", "grp": "dsl", "msg": "DSL-Synchronisierung beginnt (Training)."}
    assert db.write_sync(lambda c: repo.insert_fritz_events(c, [ev])) == 1
    # one second later after the NTP correction: the same entry
    assert db.write_sync(lambda c: repo.insert_fritz_events(c, [{**ev, "ts": T0 + 1}])) == 0
    # the same message ten minutes later is a real repeat
    assert db.write_sync(lambda c: repo.insert_fritz_events(c, [{**ev, "ts": T0 + 600}])) == 1
    assert db.read_sync(lambda c: c.execute("SELECT COUNT(*) FROM fritz_events").fetchone()[0]) == 2
    db.close()


def test_layer2_columns_are_added_to_an_older_database():
    c = sqlite3.connect(":memory:")
    c.execute("CREATE TABLE line_stats (ts INTEGER PRIMARY KEY, down_kbit INTEGER)")
    migrations._v15_line_l2(c)
    migrations._v15_line_l2(c)          # a second run changes nothing
    cols = [r[1] for r in c.execute("PRAGMA table_info(line_stats)")]
    assert cols == ["ts", "down_kbit", "l2_down_kbit", "l2_up_kbit"]


def _row(ts, down, up=None, l2d=None, l2u=None, dsl_up=1):
    return {"ts": ts, "dsl_up": dsl_up, "down_kbit": down, "up_kbit": up, "l2_down_kbit": l2d, "l2_up_kbit": l2u}


def test_paid_speed_share_counts_time_and_prefers_the_net_rate():
    rows = [_row(T0, 56000, 23000, 55000, 22000), _row(T0 + 300, 56000, 23000, 45000, 22000),
            _row(T0 + 600, 56000, 23000, 55000, 22000)]
    r = contract.compliance(rows, {"down": 50000, "up": 25000}, T0 + 900)
    d, u = r["directions"]["down"], r["directions"]["up"]
    assert d["basis"] == "l2" and d["measured_s"] == 900
    assert d["share"]["100"] == pytest.approx(66.7) and d["share"]["90"] == 100.0
    assert d["min_kbit"] == 45000 and d["min_pct"] == 90.0
    assert u["share"]["100"] == 0.0 and u["share"]["50"] == 100.0


def test_unmeasured_time_and_a_lost_line_are_not_counted_as_slow():
    rows = [_row(T0, 56000), _row(T0 + 300, None, dsl_up=0), _row(T0 + 600, 56000), _row(T0 + 10_000, 56000)]
    r = contract.compliance(rows, {"down": 50000, "up": None}, T0 + 10_300)
    d = r["directions"]["down"]
    assert d["basis"] == "sync"
    assert d["no_line_s"] == 300                       # without DSL: "no line", not a rate of 0
    # the long pause after T0+600 counts only up to MAX_GAP
    assert d["measured_s"] == 300 + contract.MAX_GAP + 300
    assert d["share"]["100"] == 100.0
    assert r["directions"]["up"]["share"]["100"] is None     # nothing entered: no share


def test_without_a_paid_speed_the_rates_are_still_shown():
    r = contract.compliance([_row(T0, 56000)], {"down": None, "up": None}, T0 + 300)
    assert r["directions"]["down"]["median_kbit"] == 56000 and r["directions"]["down"]["share"]["100"] is None


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    d = tmp_path_factory.mktemp("nla-851")
    os.environ["NLA_DEV_MODE"] = "1"
    os.environ["NLA_DATA_DIR"] = str(d)
    os.environ["NLA_CONFIG"] = str(d / "missing.yaml")
    from backend.api import create_app
    from backend.core import Core
    with TestClient(create_app(Core())) as c:
        c.get("/")
        time.sleep(1.0)
        yield c
    for k in ("NLA_DEV_MODE", "NLA_DATA_DIR", "NLA_CONFIG"):
        os.environ.pop(k, None)


def test_paid_speed_is_saved_and_compared(client):
    r = client.get("/api/line/contract?range=7d").json()
    assert r["paid"] == {"down_mbit": None, "up_mbit": None}
    assert client.put("/api/settings", json={"contract": {"down_mbit": 50, "up_mbit": 10}}, headers=csrf(client)).status_code == 200
    r = client.get("/api/line/contract?range=7d").json()
    assert r["paid"] == {"down_mbit": 50, "up_mbit": 10}
    assert r["directions"]["down"]["share"]["100"] is not None and r["days"]
    assert client.put("/api/settings", json={"contract": {"down_mbit": -5}}, headers=csrf(client)).status_code == 422


def test_dsl_detail_and_priority_in_dev_mode(client):
    d = client.get("/api/line/detail").json()
    assert d["available"] and d["dsl"]["profile"] == "35b" and d["addon"]["l2_down_kbit"]
    p = client.get("/api/line/priority?range=1h").json()
    assert p["series"]["ts"] and p["totals"]["rt_bps"] > 0
    w = client.get(f"/api/line/priority?start={p['start']}&end={p['start'] + 600}").json()
    assert w["start"] == p["start"]


def _status(now, down=None, up=None, l2d=None, l2u=None, sync="Up", age=0):
    return {"ts": now - age, "dsl": {"status": sync, "down_kbit": down, "up_kbit": up},
            "addon": {"l2_down_kbit": l2d, "l2_up_kbit": l2u}}


def test_the_slow_line_alarm_compares_the_net_rate_with_the_paid_speed():
    paid = {"down": 50000, "up": 10000}
    ok = contract.shortfall(_status(T0, 56000, 11000, 52000, 10500), paid, 90, T0)
    assert ok == {"below": False, "dirs": [], "text": ""}
    # the sync rate looks fine, the net rate on layer 2 is what is left for data
    slow = contract.shortfall(_status(T0, 56000, 11000, 41000, 10500), paid, 90, T0)
    assert slow["below"] and slow["dirs"] == ["Download 41.0 Mbit/s - 82 % of the paid 50 Mbit/s"]


def test_the_slow_line_alarm_says_nothing_when_it_cannot_tell():
    paid = {"down": 50000, "up": None}
    assert contract.shortfall(None, paid, 90, T0) is None
    assert contract.shortfall(_status(T0, 20000, age=2000), paid, 90, T0) is None      # stale values
    assert contract.shortfall(_status(T0, 20000, sync="Down"), paid, 90, T0) is None   # the line alarm's case
    assert contract.shortfall(_status(T0, 20000), {"down": None, "up": None}, 90, T0) is None
    assert contract.shortfall(_status(T0, None, 9000), paid, 90, T0) is None           # only upload known, not paid
