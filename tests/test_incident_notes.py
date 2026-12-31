"""The user's own note on an incident: saved, shown, and not lost when the incident is written again."""
import asyncio
import os
import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from backend.database import migrations


def test_the_note_column_is_added_to_an_older_database():
    c = sqlite3.connect(":memory:")
    c.execute("CREATE TABLE incidents (id INTEGER PRIMARY KEY, source TEXT NOT NULL, ts_start REAL NOT NULL)")
    migrations._v16_incident_note(c)
    migrations._v16_incident_note(c)          # a second run changes nothing
    assert [r[1] for r in c.execute("PRAGMA table_info(incidents)")] == ["id", "source", "ts_start", "note"]


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    d = tmp_path_factory.mktemp("nla-notes")
    os.environ["NLA_DEV_MODE"] = "1"
    os.environ["NLA_DATA_DIR"] = str(d)
    os.environ["NLA_CONFIG"] = str(d / "missing.yaml")
    from backend.api import create_app
    from backend.core import Core
    with TestClient(create_app(Core())) as c:
        c.get("/")
        time.sleep(1)
        yield c
    for k in ("NLA_DEV_MODE", "NLA_DATA_DIR", "NLA_CONFIG"):
        os.environ.pop(k, None)


def H(client):
    return {"X-CSRF-Token": client.cookies.get("nla_csrf")}


def test_a_note_written_while_the_incident_was_open_survives_its_close(client):
    from backend.analysis.correlation import Incident
    core = client.app.state.core
    inc = Incident(id=990001, source="auto", ts_start=time.time() - 60)
    write = lambda: asyncio.run_coroutine_threadsafe(   # noqa: E731 - on the service's own writer thread
        core.db.write(lambda c: c.execute(core.INCIDENT_SQL, core._incident_params(inc))), core.loop).result(5)
    write()
    r = client.put(f"/api/incidents/{inc.id}/note", json={"note": "  updates were running  "}, headers=H(client))
    assert r.status_code == 200 and r.json()["note"] == "updates were running"
    inc.ts_end, inc.title = time.time(), "Closed"                 # written again when it closes
    write()
    assert client.get(f"/api/incidents/{inc.id}").json()["note"] == "updates were running"
    listed = next(i for i in client.get("/api/incidents?limit=500").json()["incidents"] if i["id"] == inc.id)
    assert listed["note"] == "updates were running" and listed["title"] == "Closed"
    assert client.put(f"/api/incidents/{inc.id}/note", json={"note": "   "}, headers=H(client)).json()["note"] is None


def test_a_note_needs_an_incident_and_stays_short(client):
    assert client.put("/api/incidents/123456789/note", json={"note": "x"}, headers=H(client)).status_code == 404
    assert client.put("/api/incidents/1/note", json={"note": "x" * 1001}, headers=H(client)).status_code == 422
