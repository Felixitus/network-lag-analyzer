"""The way from the Pi to the gaming PC, and game gaps as context only."""
from types import SimpleNamespace

from backend.analysis import events as ev
from backend.analysis.correlation import Correlator
from backend.analysis.root_cause import Window, analyze, local_stats, pc_affected, target_impact
from backend.config import Config

GW, PC, LAN, I1, I2 = 1, 2, 3, 4, 5
TARGETS = {GW: {"address": "192.0.2.1", "name": "Router", "kind": "gateway"},
           PC: {"address": "192.0.2.20", "name": "Gaming-PC", "kind": "pc"},
           LAN: {"address": "192.0.2.5", "name": "LAN reference", "kind": "lan"},
           I1: {"address": "203.0.113.1", "name": "A", "kind": "internet"},
           I2: {"address": "203.0.113.2", "name": "B", "kind": "internet"}}


def row(ts, pc_lost=0, pc_rtt=4.0, gw_lost=0, lan_lost=0, inet_lost=0):
    t = {GW: {"rtt": None if gw_lost else 1.0, "max": None if gw_lost else 1.0, "probes": 1, "lost": gw_lost},
         PC: {"rtt": None if pc_lost else pc_rtt, "max": None if pc_lost else pc_rtt, "probes": 1, "lost": pc_lost},
         LAN: {"rtt": None if lan_lost else 1.0, "max": None if lan_lost else 1.0, "probes": 1, "lost": lan_lost},
         I1: {"rtt": None if inet_lost else 20.0, "max": None if inet_lost else 20.0, "probes": 1, "lost": inet_lost},
         I2: {"rtt": 21.0, "max": 21.0, "probes": 1, "lost": 0}}
    return {"ts": ts, "targets": t, "rtt_avg": 20.5, "rtt_max": 21.0, "gw_rtt": None if gw_lost else 1.0,
            "gw_probes": 1, "gw_lost": gw_lost, "probes": 2, "lost": inet_lost, "jitter": 0.5,
            "pc_rtt": None if pc_lost else pc_rtt, "pc_probes": 1, "pc_lost": pc_lost}


def window(rows, t0, t1):
    return Window(rows=rows, t0=t0, t1=t1, targets=TARGETS, thresholds=Config().thresholds)


# ---------------------------------------------------------------- events
def engine(gaming=False):
    ids = iter(range(1, 10_000))
    e = ev.EventEngine(Config().thresholds, lambda: (None, None), lambda: next(ids), gaming_active_fn=lambda: gaming)
    seen = []
    e.on_start.append(seen.append)
    return e, seen


def test_lost_pings_to_a_running_pc_are_an_event_that_opens_an_incident():
    e, seen = engine()
    for s in range(100, 160):
        e.process(row(s))
    for s in range(160, 165):
        e.process(row(s, pc_lost=1))
    assert [x.type for x in seen] == [ev.PC_LINK]
    assert ev.PC_LINK in ev.INCIDENT_TYPES


def test_a_pc_that_is_off_or_asleep_is_no_network_problem():
    e, seen = engine()
    for s in range(100, 400):                       # never answered: switched off
        e.process(row(s, pc_lost=1))
    assert seen == []
    e, seen = engine()
    for s in range(100, 120):
        e.process(row(s))
    for s in range(120, 400):                       # went to sleep: silent for longer than a minute
        e.process(row(s, pc_lost=1))
    assert len(seen) == 1 and seen[0].type == ev.PC_LINK
    assert e.state[ev.PC_LINK].active is None       # ended once the PC counts as off


def test_during_a_gaming_session_a_silent_pc_still_counts():
    e, seen = engine(gaming=True)
    for s in range(100, 103):
        e.process(row(s, pc_lost=1))
    assert [x.type for x in seen] == [ev.PC_LINK]


def test_a_slow_answer_from_the_pc_counts_like_a_lost_one():
    e, seen = engine()
    for s in range(100, 160):
        e.process(row(s))
    for s in range(160, 164):
        e.process(row(s, pc_rtt=180.0))
    assert [x.type for x in seen] == [ev.PC_LINK]


def test_a_game_gap_alone_opens_no_incident():
    assert ev.GAME_FLOW_GAP not in ev.INCIDENT_TYPES
    opened = []
    c = Correlator(lambda a, b: None, iter(range(1, 99)).__next__, on_close=lambda i, e: None,
                   on_open=opened.append)
    c.event_started(ev.Event(id=1, type=ev.GAME_FLOW_GAP, ts_start=100.0))
    assert opened == [] and c.current is None


# ---------------------------------------------------------------- cause
def test_the_pc_losing_pings_while_the_router_is_fine_points_at_the_way_to_the_pc():
    rows = [row(s) for s in range(100, 130)] + [row(s, pc_lost=1) for s in range(130, 140)] + \
        [row(s) for s in range(140, 150)]
    a = analyze(window(rows, 130, 139))
    assert a["category"] == "pc_path"
    assert "gaming PC" in a["cause"]
    assert any("Router answered normally" in e for e in a["evidence"])
    assert a["recommendation"]["scope"] == "self"


def test_a_router_problem_says_whether_the_pc_was_fine():
    rows = [row(s) for s in range(100, 130)] + [row(s, gw_lost=1, inet_lost=1) for s in range(130, 140)]
    a = analyze(window(rows, 130, 139))
    assert a["category"] == "local"
    assert any("gaming PC" in e and "without loss" in e for e in a["evidence"])


def test_a_pc_that_was_off_before_the_incident_is_not_rated():
    rows = [row(s, pc_lost=1) for s in range(100, 140)]
    assert pc_affected(local_stats(window(rows, 130, 139), "pc")) is None


def test_targets_inside_the_home_network_are_no_internet_targets():
    """A lossy LAN reference alone was read as "a problem at the target LAN reference or the routing to it"."""
    rows = [row(s) for s in range(100, 130)] + [row(s, lan_lost=1) for s in range(130, 140)]
    w = window(rows, 130, 139)
    assert set(target_impact(w)) == {I1, I2}
    assert analyze(w)["category"] != "target"


def test_the_gaming_pc_is_pinged_as_a_target_of_its_own(tmp_path, monkeypatch):
    import asyncio
    monkeypatch.setenv("NLA_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("NLA_DEV_MODE", "1")
    from backend.core import Core
    core = Core(str(tmp_path / "none.yaml"))
    core.cfg = core.cfg.model_copy(update={"gaming_pc": SimpleNamespace(ip="192.0.2.20", name="Gaming-PC")})

    async def go():
        await core.db.init()
        core.gateway, core.pi_ip = "192.0.2.1", "192.0.2.2"
        await core._setup_targets()
        return core.targets
    targets = asyncio.run(go())
    assert {(t["address"], t["kind"]) for t in targets.values()} >= {("192.0.2.20", "pc"), ("192.0.2.1", "gateway")}


def test_the_game_servers_ping_only_counts_during_a_session():
    def run(gaming):
        e, seen = engine(gaming=gaming)
        for s in range(100, 160):
            e.process({**row(s), "game_rtt": 27.0})
        for s in range(160, 165):
            e.process({**row(s), "game_rtt": 110.0})
        return [x.type for x in seen]
    assert run(True) == [ev.GAME_LATENCY]
    assert run(False) == []
