"""Mandatory login, server-side sessions, throttling, bind address, FRITZ!Box password."""
import io
import os
import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

USER = "owner"
PW = "a-properly-long-password"


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    """Dev mode (demo data) but with the login enforced like in production."""
    d = tmp_path_factory.mktemp("nla-sec")
    (d / "config.yaml").write_text("security:\n  require_login_in_dev: true\n  idle_hours: 1\n", encoding="utf-8")
    os.environ["NLA_DEV_MODE"] = "1"
    os.environ["NLA_DATA_DIR"] = str(d)
    os.environ["NLA_CONFIG"] = str(d / "config.yaml")
    yield d
    for k in ("NLA_DEV_MODE", "NLA_DATA_DIR", "NLA_CONFIG"):
        os.environ.pop(k, None)


@pytest.fixture(scope="module")
def client(env):
    from backend.api import create_app
    from backend.core import Core
    core = Core()
    with TestClient(create_app(core)) as c:
        c.get("/")   # CSRF cookie
        yield c


@pytest.fixture(autouse=True)
def _no_failed_attempts():
    from backend.api import auth
    auth._login_fails.clear()
    auth._last_ok_ip = None
    yield
    auth._login_fails.clear()
    auth._last_ok_ip = None


def csrf(c):
    return {"X-CSRF-Token": c.cookies.get("nla_csrf")}


def account_cli(*args, stdin=None, monkeypatch=None):
    from backend import account
    if stdin is not None:
        monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    return account.main(list(args))


def login(c, user=USER, pw=PW):
    return c.post("/api/auth/login", json={"username": user, "password": pw}, headers=csrf(c))


def logout(c):
    c.post("/api/auth/logout", json={}, headers=csrf(c))
    c.cookies.pop("nla_session", None)


# --- order matters in this block: it starts without an account ----------------

def test_without_account_everything_but_health_and_state_is_locked(client):
    assert client.get("/api/health").json() == {"status": "ok"}
    st = client.get("/api/auth/state").json()
    assert st == {"login_required": True, "account_exists": False, "logged_in": False, "username": None}
    r = client.get("/api/status")
    assert r.status_code == 403 and r.json()["setup_required"] is True
    assert client.get("/api/dns/clients").status_code == 403
    assert login(client).status_code == 403              # there is nothing to log in to


def test_account_can_only_be_created_on_the_pi_not_through_the_api(client):
    # No endpoint creates an account; the old setup endpoint is gone.
    assert client.post("/api/auth/setup", json={"enabled": True, "password": PW}, headers=csrf(client)).status_code in (403, 404)
    assert client.post("/api/auth/password", json={"current_password": "", "new_password": PW},
                       headers=csrf(client)).status_code == 403


def test_account_cli_rejects_weak_credentials(client, monkeypatch, capsys):
    assert account_cli("set", "--username", USER, "--password-stdin", stdin="short\n", monkeypatch=monkeypatch) == 2
    assert account_cli("set", "--username", "bad name", "--password-stdin", stdin=PW + "\n", monkeypatch=monkeypatch) == 2
    assert account_cli("set", "--username", USER, "--password-stdin", stdin=USER + "\n", monkeypatch=monkeypatch) == 2
    assert "nothing changed" in capsys.readouterr().err


def test_account_cli_creates_the_account_and_the_api_requires_login(client, monkeypatch):
    assert account_cli("set", "--username", USER, "--password-stdin", stdin=PW + "\n", monkeypatch=monkeypatch) == 0
    assert client.get("/api/status").status_code == 401
    assert client.get("/api/stream").status_code == 401
    assert client.get("/api/dns/export?kind=clients&format=csv").status_code == 401
    assert client.get("/api/health").status_code == 200   # still open, says nothing
    assert client.get("/").status_code == 200            # the page itself (login form) loads


def test_login_with_username_and_password_opens_the_api(client):
    assert login(client, USER, "wrong-password").status_code == 401
    assert login(client, "someone", PW).status_code == 401
    r = login(client)
    assert r.status_code == 200 and r.json()["username"] == USER
    cookie = next(c for c in client.cookies.jar if c.name == "nla_session")
    assert cookie.has_nonstandard_attr("HttpOnly") or "httponly" in str(cookie._rest).lower()
    assert client.get("/api/status").status_code == 200
    assert client.get("/api/auth/state").json()["username"] == USER
    logout(client)


def test_wrong_username_and_wrong_password_get_the_same_answer(client):
    a, b = login(client, "nobody", PW), login(client, USER, "nope-nope-nope")
    assert a.status_code == b.status_code == 401 and a.json() == b.json()


def test_logout_ends_the_session_on_the_server(client):
    login(client)
    token = client.cookies.get("nla_session")
    client.post("/api/auth/logout", json={}, headers=csrf(client))
    client.cookies.set("nla_session", token)             # a copied cookie must not work any more
    assert client.get("/api/status").status_code == 401
    client.cookies.pop("nla_session", None)


def test_only_a_hash_of_the_session_token_is_stored(client):
    login(client)
    token = client.cookies.get("nla_session")
    db = client.app.state.core.db.path
    rows = sqlite3.connect(db).execute("SELECT id FROM auth_sessions").fetchall()
    assert rows and all(token not in r[0] for r in rows)
    logout(client)


def test_after_five_failed_attempts_even_the_right_password_is_rejected(client):
    for _ in range(5):
        assert login(client, USER, "guessed-guessed").status_code == 401
    r = login(client)
    assert r.status_code == 429 and "Retry-After" in r.headers


def test_many_addresses_together_are_throttled_too(client):
    from backend.api import auth
    now = time.time()
    for i in range(auth.LOGIN_MAX_FAILS_TOTAL):
        auth._login_fails.setdefault(f"198.51.100.{i}", []).append(now)   # other addresses
    assert login(client).status_code == 429


def test_failures_of_other_devices_do_not_lock_out_the_last_successful_address(client):
    from backend.api import auth
    assert login(client).status_code == 200
    logout(client)
    now = time.time()
    for i in range(auth.LOGIN_MAX_FAILS_TOTAL):
        auth._login_fails.setdefault(f"198.51.100.{i}", []).append(now)
    assert login(client).status_code == 200
    logout(client)
    for _ in range(auth.LOGIN_MAX_FAILS):                 # its own limit still applies
        login(client, USER, "guessed-guessed")
    assert login(client).status_code == 429


def test_guessing_the_current_password_with_a_session_is_throttled(client):
    login(client)
    for _ in range(5):
        assert client.post("/api/auth/password", json={"current_password": "guessed-guessed", "new_password": "x" * 12},
                           headers=csrf(client)).status_code == 403
    r = client.post("/api/auth/password", json={"current_password": PW, "new_password": "x" * 12}, headers=csrf(client))
    assert r.status_code == 429
    logout(client)


def test_session_expires_after_the_idle_time(client):
    login(client)
    core = client.app.state.core
    core.db.write_sync(lambda c: c.execute("UPDATE auth_sessions SET last_seen = last_seen - 7200"))
    assert client.get("/api/status").status_code == 401   # idle_hours: 1 in this test config
    client.cookies.pop("nla_session", None)


def test_password_change_needs_the_current_password_and_ends_other_sessions(client):
    from fastapi.testclient import TestClient as TC
    other = TC(client.app)
    other.get("/")
    assert login(other).status_code == 200
    login(client)
    assert client.post("/api/auth/password", json={"current_password": "wrong", "new_password": "x" * 12},
                       headers=csrf(client)).status_code == 403
    assert client.post("/api/auth/password", json={"current_password": PW, "new_password": "short"},
                       headers=csrf(client)).status_code == 400
    new = "another-long-password"
    r = client.post("/api/auth/password", json={"current_password": PW, "new_password": new}, headers=csrf(client))
    assert r.status_code == 200
    assert client.get("/api/status").status_code == 200   # this session stays
    assert other.get("/api/status").status_code == 401    # the other one is gone
    assert login(other, USER, PW).status_code == 401 and login(other, USER, new).status_code == 200
    # back to the original password for the following tests
    client.post("/api/auth/password", json={"current_password": new, "new_password": PW}, headers=csrf(client))
    logout(client)


def test_logout_everywhere_and_cli_logout_all(client, monkeypatch, capsys):
    login(client)
    client.post("/api/auth/logout", json={"everywhere": True}, headers=csrf(client))
    login(client)
    assert account_cli("logout-all") == 0 and "Ended 1" in capsys.readouterr().out
    assert client.get("/api/status").status_code == 401
    client.cookies.pop("nla_session", None)


def test_login_and_writes_need_the_csrf_token(client):
    assert client.post("/api/auth/login", json={"username": USER, "password": PW}).status_code == 403
    login(client)
    assert client.put("/api/settings", json={"thresholds": {"ping_warning": 60}}).status_code == 403
    assert client.put("/api/settings", json={"thresholds": {"ping_warning": 60}}, headers={
        **csrf(client), "Origin": "http://evil.example"}).status_code == 403
    logout(client)


def test_api_responses_are_not_cached_and_carry_security_headers(client):
    r = client.get("/api/health")
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-frame-options"] == "DENY" and "frame-ancestors 'none'" in r.headers["content-security-policy"]


def test_stored_fritzbox_password_is_not_sent_to_a_new_address(client):
    login(client)
    try:
        r = client.put("/api/settings", json={"fritzbox": {"host": "auto", "password": "fritz-secret"}},
                       headers=csrf(client))
        assert r.status_code == 200
        assert r.json()["config"]["fritzbox"]["password"] == "********"
        r = client.put("/api/settings", json={"fritzbox": {"host": "203.0.113.66", "password": "********"}},
                       headers=csrf(client))
        assert r.status_code == 422
        r = client.put("/api/settings", json={"gateway": "203.0.113.66"}, headers=csrf(client))
        assert r.status_code == 422
        r = client.post("/api/setup/fritzbox-test", json={"host": "203.0.113.66", "password": "********"},
                        headers=csrf(client))
        assert r.status_code == 400
        r = client.put("/api/settings", json={"fritzbox": {"host": "203.0.113.66", "password": "new"}},
                       headers=csrf(client))
        assert r.status_code == 200
        assert client.app.state.core.cfg.fritzbox.password == "new"
    finally:
        logout(client)


def test_settings_never_contain_password_hashes(client):
    login(client)
    s = client.get("/api/settings").json()["config"]["security"]
    assert "password_hash" not in s
    logout(client)


# --- independent of the app ----------------------------------------------------

def test_legacy_password_becomes_user_admin(tmp_path):
    from backend.api import security as s
    from backend.database.repository import Database
    db = Database(str(tmp_path / "x.sqlite3"))
    db.init_sync()
    legacy = s.hash_password(PW)
    assert db.write_sync(lambda c: s.migrate_legacy(c, legacy)) is True
    acc = db.read_sync(s.get_account)
    assert acc["username"] == "admin" and s.verify_login(acc, "admin", PW)
    assert db.write_sync(lambda c: s.migrate_legacy(c, legacy)) is False   # only once
    db.close()


def test_bind_address_auto_never_means_every_interface(monkeypatch):
    from backend import main
    from backend.util import netinfo
    assert main.bind_address("auto", dev_mode=True) == "127.0.0.1"
    monkeypatch.setattr(netinfo, "default_route", lambda: netinfo.DefaultRoute("eth0", "192.0.2.1"))
    monkeypatch.setattr(netinfo, "primary_ipv4", lambda iface=None: "192.0.2.55")
    assert main.bind_address("auto", dev_mode=False) == "192.0.2.55"
    monkeypatch.setattr(netinfo, "default_route", lambda: None)
    monkeypatch.setattr(netinfo, "primary_ipv4", lambda iface=None: None)
    with pytest.raises(SystemExit):
        main.bind_address("auto", dev_mode=False)
    assert main.bind_address("0.0.0.0", dev_mode=False) == "0.0.0.0"   # only if explicitly configured


def test_web_ui_answers_only_to_names_a_web_page_cannot_point_at_the_pi():
    from backend.api.security import host_allowed
    for ok in ("192.0.2.10:8088", "192.0.2.10", "[2001:db8::1]:8443", "raspberrypi", "raspberrypi:8088",
               "localhost:8088", "pi.local", "nla.lan:8088", "pi.fritz.box", "pi.home.arpa", "pi.hole:8088", "testserver"):
        assert host_allowed(ok), ok
    # a public name: could resolve to the Pi from a foreign web page (DNS rebinding)
    for bad in ("attacker.example", "attacker.example:8088", "local.attacker.example", "", None):
        assert not host_allowed(bad), bad
    assert host_allowed("nla.example:8088", ["NLA.example"])


def test_a_request_with_a_foreign_host_name_is_refused(client):
    r = client.get("/api/health", headers={"Host": "attacker.example"})
    assert r.status_code == 421 and "allowed_hosts" in r.text
    assert client.get("/api/health").status_code == 200


def test_a_password_from_the_web_ui_is_stored_encrypted_and_read_back_on_start(client, env):
    import asyncio
    core = client.app.state.core
    login(client)
    try:
        r = client.put("/api/settings", json={"pihole": {"api_password": "pihole-app-pw"}}, headers=csrf(client))
        assert r.status_code == 200
    finally:
        logout(client)
    db = sqlite3.connect(str(env / "nla.sqlite3"))
    stored = db.execute("SELECT value FROM settings WHERE key='config_overrides'").fetchone()[0]
    db.close()
    assert "pihole-app-pw" not in stored and "enc:v1:" in stored
    # what a restart reads
    over = asyncio.run_coroutine_threadsafe(core._read_overrides(), core.loop).result(10)
    assert over["pihole"]["api_password"] == "pihole-app-pw"
    assert core.cfg.pihole.api_password == "pihole-app-pw"



def test_the_home_screen_files_are_served_without_a_login(client):
    # The phone fetches the manifest and the icons before anybody signs in; they hold no data.
    jar = dict(client.cookies)
    client.cookies.clear()
    try:
        m = client.get("/manifest.webmanifest")
        assert m.status_code == 200 and m.json()["display"] == "standalone"
        assert m.headers["content-type"].startswith("application/manifest+json")
        for icon in m.json()["icons"]:
            r = client.get("/" + icon["src"])
            assert r.status_code == 200 and r.content[:8] == b"\x89PNG\r\n\x1a\n"
        assert client.get("/icons/apple-touch-icon.png").status_code == 200
        assert client.get("/api/status").status_code == 401        # the data still needs the login
    finally:
        client.cookies.clear()
        client.cookies.update(jar)


def test_the_widget_key_opens_only_the_status_summary(client):
    assert login(client).status_code == 200
    key = client.post("/api/widget/key", json={}, headers=csrf(client)).json()["key"]
    assert client.get("/api/widget/key").json()["exists"] is True
    jar = dict(client.cookies)
    client.cookies.clear()
    try:
        bearer = {"Authorization": f"Bearer {key}"}
        st = client.get("/api/widget/status", headers=bearer)
        assert st.status_code == 200 and {"verdict", "lights", "ping_ms", "last_incident"} <= set(st.json())
        assert "devices" not in st.text and "mac" not in st.json()
        assert client.get("/api/widget/status").status_code == 401
        assert client.get("/api/widget/status", headers={"Authorization": f"Bearer {key}x"}).status_code == 401
        # the key is no session: everything else stays locked, making or revoking a key too
        assert client.get("/api/status", headers=bearer).status_code == 401
        assert client.get("/api/widget/key", headers=bearer).status_code == 401
        assert client.get("/api/widget/root.crt", headers=bearer).status_code == 401
    finally:
        client.cookies.clear()          # the open requests got a CSRF cookie of their own
        client.cookies.update(jar)
    assert client.get("/api/widget/key").json()["last_used"] is not None
    new = client.post("/api/widget/key", json={}, headers=csrf(client)).json()["key"]
    assert client.get("/api/widget/status", headers={"Authorization": f"Bearer {key}"}).status_code == 401
    client.delete("/api/widget/key", headers=csrf(client))
    assert client.get("/api/widget/status", headers={"Authorization": f"Bearer {new}"}).status_code == 401


def test_the_widget_script_is_served_and_holds_no_secret(client):
    jar = dict(client.cookies)
    client.cookies.clear()
    try:
        r = client.get("/widget/network-lag-widget.js")
        assert r.status_code == 200 and "api/widget/status" in r.text and "nlaw_" not in r.text
    finally:
        client.cookies.clear()          # the open requests got a CSRF cookie of their own
        client.cookies.update(jar)


def test_the_root_certificate_can_be_downloaded_once_https_is_on(client):
    pytest.importorskip("cryptography")
    from backend.util import tls_cert
    core = client.app.state.core
    assert client.get("/api/widget/root.crt").status_code == 404          # HTTPS off: nothing to trust
    core.cfg.server.https = True
    try:
        d = os.path.join(core.cfg.data_dir, "tls")
        tls_cert.ensure(d, ["192.0.2.55"])
        r = client.get("/api/widget/root.crt")
        assert r.status_code == 200 and r.content == tls_cert.ca_der(d)
        assert r.headers["content-type"] == "application/x-x509-ca-cert"
        assert client.get("/api/widget/tls").json()["fingerprint"] == tls_cert.fingerprint(d)
    finally:
        core.cfg.server.https = False


def test_noting_the_last_use_never_brings_a_revoked_widget_key_back(tmp_path):
    from backend.api import widget
    from backend.database import repository as repo
    from backend.database.repository import Database
    db = Database(str(tmp_path / "x.sqlite3"))
    db.init_sync()
    db.write_sync(lambda c: repo.set_setting(c, widget.KEY_SETTING, {"hash": "aa", "created": 1, "last_used": None}))
    assert db.write_sync(lambda c: widget.touch_key(c, "aa", 5)) is True
    db.write_sync(lambda c: c.execute("DELETE FROM settings WHERE key=?", (widget.KEY_SETTING,)))   # revoked meanwhile
    assert db.write_sync(lambda c: widget.touch_key(c, "aa", 9)) is False
    assert db.read_sync(lambda c: repo.get_setting(c, widget.KEY_SETTING, None)) is None
    db.close()


def test_the_report_key_reports_lag_and_opens_nothing_else(client, monkeypatch):
    from backend.api import widget
    if not client.get("/api/auth/state").json().get("logged_in"):
        assert login(client).status_code == 200
    rk = client.post("/api/widget/key?kind=report", json={}, headers=csrf(client)).json()["key"]
    wk = client.post("/api/widget/key?kind=widget", json={}, headers=csrf(client)).json()["key"]
    assert rk.startswith("nlar_") and wk.startswith("nlaw_")
    core = client.app.state.core

    async def fake_report(window):
        return {"id": 4711, "cause": "Upload saturates the line", "confidence": "low", "window": window}
    monkeypatch.setattr(core, "report_lag", fake_report)
    monkeypatch.setattr(widget, "_last_report", 0.0)
    jar = dict(client.cookies)
    client.cookies.clear()
    try:
        # a Shortcut sends no cookie and no CSRF token: the key in the header is the proof
        r = client.post("/api/widget/lag", json={"window": 30}, headers={"Authorization": f"Bearer {rk}"})
        assert r.status_code == 200 and r.json()["id"] == 4711
        assert r.json()["text"] == "Lag reported. Possible cause: Upload saturates the line - confidence low."
        again = client.post("/api/widget/lag", headers={"Authorization": f"Bearer {rk}"})
        assert again.status_code == 429                                  # run twice: one lag
        widget._last_report = 0.0
        # each key opens its own door only
        assert client.post("/api/widget/lag", headers={"Authorization": f"Bearer {wk}"}).status_code == 401
        assert client.get("/api/widget/status", headers={"Authorization": f"Bearer {rk}"}).status_code == 401
        assert client.post("/api/widget/lag").status_code == 401
        # the exemption from the CSRF token is for this path only
        assert client.post("/api/lag-report", json={}, headers={"Authorization": f"Bearer {rk}"}).status_code == 403
    finally:
        client.cookies.clear()
        client.cookies.update(jar)
    assert client.get("/api/widget/key?kind=report").json()["last_used"] is not None
    client.delete("/api/widget/key?kind=report", headers=csrf(client))
    client.delete("/api/widget/key?kind=widget", headers=csrf(client))
    assert client.post("/api/widget/lag", headers={"Authorization": f"Bearer {rk}"}).status_code == 401


def test_the_spoken_answer_says_when_no_cause_was_found():
    from backend.api import widget
    assert widget.spoken({"cause": None}) == "Lag reported. The analysis named no cause."
    assert widget.spoken({"cause": "Wi-Fi.", "confidence": None}) == "Lag reported. Possible cause: Wi-Fi."
    nothing = {"cause": "No network anomalies were measured in the reported time span", "category": "unknown",
               "confidence": "low"}
    assert widget.spoken(nothing) == "Lag reported. No network anomalies were measured in the reported time span."
