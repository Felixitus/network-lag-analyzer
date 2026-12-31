"""The phone: a widget, "I just had lag" by Siri, and the root certificate to trust.

A widget (Scriptable) or a Shortcut cannot log in: it has no cookies, and the account password
does not belong on the phone. Each gets a key of its own that opens one thing only:

* the widget key: GET /api/widget/status - the lights and the last incident, nothing that changes
  anything, no device list, no DNS;
* the report key: POST /api/widget/lag - "I just had lag", from a Shortcut (Siri, the Action
  button, a tap on the home screen), answered with one sentence to speak.

Two keys, not one with both rights: the widget key sits in a script that runs every few minutes,
the report key in a Shortcut - losing one does not hand out the other. Only the SHA-256 of a key is
stored; a new key replaces the old one, and "revoke" ends it at once.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
import time

from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel

from ..analysis import overview as ov
from ..database import repository as repo

router = APIRouter(prefix="/api/widget")
log = logging.getLogger(__name__)
_last_warning = 0.0         # wrong keys are logged at most once a minute

KEY_SETTING = "widget_key"
# kind → (settings key, prefix of the key; the prefix says what a key found somewhere is for)
KINDS = {"widget": (KEY_SETTING, "nlaw_"), "report": ("report_key", "nlar_")}
Kind = Literal["widget", "report"]
TOUCH_S = 300              # last use is written at most this often
REPORT_GAP_S = 15          # one report per this many seconds: a Shortcut run twice is one lag
_last_report = 0.0


def _digest(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def key_matches(stored: dict | None, header: str | None) -> bool:
    if not stored or not stored.get("hash") or not header:
        return False
    scheme, _, key = header.partition(" ")
    if scheme.lower() != "bearer" or not key.strip():
        return False
    return hmac.compare_digest(_digest(key.strip()), stored["hash"])


def touch_key(c, digest: str, now: float, setting: str = KEY_SETTING) -> bool:
    """Notes the key's last use. Read again inside the write: a key revoked or replaced while the
    request ran must not come back by writing the copy read at its start."""
    cur = repo.get_setting(c, setting, None)
    if not cur or cur.get("hash") != digest:
        return False
    repo.set_setting(c, setting, {**cur, "last_used": now})
    return True


async def _require(request: Request, kind: str) -> None:
    """The request's bearer key must be the current key of this kind - 401 otherwise."""
    core = request.app.state.core
    setting = KINDS[kind][0]
    stored = await core.db.read(lambda c: repo.get_setting(c, setting, None))
    header = request.headers.get("authorization")
    now = time.time()
    if not key_matches(stored, header):
        global _last_warning
        if header and now - _last_warning > 60:
            _last_warning = now
            log.warning("%s key wrong or revoked, from %s", kind.capitalize(),
                        request.client.host if request.client else "?")
        raise HTTPException(401, f"{kind.capitalize()} key missing or wrong - make a new one in Setup → Phone & widget")
    if not stored.get("last_used") or now - stored["last_used"] > TOUCH_S:
        await core.db.write(lambda c: touch_key(c, stored["hash"], now, setting))


@router.get("/key")
async def key_state(request: Request, kind: Kind = Query("widget")):
    core = request.app.state.core
    k = await core.db.read(lambda c: repo.get_setting(c, KINDS[kind][0], None))
    return {"kind": kind, "exists": bool(k), "created": (k or {}).get("created"),
            "last_used": (k or {}).get("last_used")}


@router.post("/key")
async def key_new(request: Request, kind: Kind = Query("widget")):
    """A new key, shown once. The old one of this kind stops working."""
    core = request.app.state.core
    setting, prefix = KINDS[kind]
    key = prefix + secrets.token_urlsafe(32)
    await core.db.write(lambda c: repo.set_setting(c, setting, {"hash": _digest(key), "created": time.time(),
                                                                "last_used": None}))
    log.info("New %s key made by %s", kind, getattr(request.state, "username", None) or "-")
    return {"kind": kind, "key": key, "url": core.ui_url("") or ""}


@router.delete("/key")
async def key_revoke(request: Request, kind: Kind = Query("widget")):
    core = request.app.state.core
    await core.db.write(lambda c: c.execute("DELETE FROM settings WHERE key=?", (KINDS[kind][0],)))
    log.info("%s key revoked by %s", kind.capitalize(), getattr(request.state, "username", None) or "-")
    return {"kind": kind, "exists": False}


class Lag(BaseModel):
    window: Literal[10, 30, 60, 300] = 30


def spoken(inc: dict) -> str:
    """One sentence for Siri or a notification: what the analysis found, as carefully as the page."""
    cause = (inc.get("cause") or "").strip().rstrip(".")
    conf = inc.get("confidence")
    if not cause:
        return "Lag reported. The analysis named no cause."
    if inc.get("category") == "unknown":
        # "Possible cause: no anomalies" would sound like a finding; it is the absence of one
        return f"Lag reported. {cause}."
    return f"Lag reported. Possible cause: {cause}" + (f" - confidence {conf}." if conf else ".")


@router.post("/lag")
async def lag(request: Request, body: Lag | None = None):
    """'I just had lag' from a Shortcut. Open without a session and without the CSRF token (see
    security.BEARER_ONLY): the report key in the Authorization header is the proof, and a browser
    on another site cannot set that header."""
    global _last_report
    await _require(request, "report")
    core = request.app.state.core
    now = time.time()
    if now - _last_report < REPORT_GAP_S:
        raise HTTPException(429, "Lag was reported a moment ago - that report covers it")
    _last_report = now
    inc = await core.report_lag((body or Lag()).window)
    return {"id": inc["id"], "text": spoken(inc), "cause": inc.get("cause"), "confidence": inc.get("confidence"),
            "url": core.ui_url(f"#/incident/{inc['id']}") or ""}


@router.get("/status")
async def status(request: Request):
    """Open without a login session (see security.OPEN_API), but only with the widget key."""
    core = request.app.state.core
    await _require(request, "widget")
    now = time.time()

    def q(c):
        last = c.execute("SELECT id, source, ts_start, ts_end, title, cause FROM incidents "
                         "ORDER BY ts_start DESC LIMIT 1").fetchone()
        recent = c.execute("SELECT COUNT(*) FROM incidents WHERE ts_start >= ?", (now - 86400,)).fetchone()[0]
        return dict(last) if last else None, recent
    last, recent = await core.db.read(q)
    lights = ov.lights(core)
    cur = getattr(getattr(core, "correlator", None), "current", None)
    v = ov.verdict(lights, last, recent, {"id": cur.id, "ts_start": cur.ts_start} if cur is not None else None)
    ring = core.hub.ring[-1] if core.hub.ring else {}
    return {
        "ts": now, "demo": bool(core.cfg.dev_mode),
        "verdict": {k: v.get(k) for k in ("level", "kind", "text", "detail", "since")},
        "lights": [{k: l[k] for k in ("key", "label", "level", "value")} for l in lights],
        # None when not measured - the widget shows a dash, never 0
        "ping_ms": ring.get("rtt_avg"), "gateway_ms": ring.get("gw_rtt"),
        "loss_pct": core.hub.loss_windows().get("60s"),
        "last_incident": {"id": last["id"], "ts": last["ts_start"], "title": last["title"], "cause": last["cause"],
                          "source": last["source"]} if last else None,
        "incidents_24h": recent,
    }


@router.get("/root.crt")
async def root_certificate(request: Request):
    """The Pi's root certificate (public, no secret) to install on the phone as a profile."""
    core = request.app.state.core
    if not core.cfg.server.https:
        raise HTTPException(404, "HTTPS is off - there is no certificate to trust (server.https in config.yaml)")
    from ..util import tls_cert
    der = tls_cert.ca_der(os.path.join(core.cfg.data_dir, "tls"))
    if der is None:
        raise HTTPException(404, "No root certificate yet - it is made at the next start of the service")
    return Response(der, media_type="application/x-x509-ca-cert",
                    headers={"Content-Disposition": 'attachment; filename="network-lag-analyzer-root.crt"'})


@router.get("/tls")
async def tls_state(request: Request):
    core = request.app.state.core
    if not core.cfg.server.https:
        return {"https": False}
    from ..util import tls_cert
    d = os.path.join(core.cfg.data_dir, "tls")
    try:
        return {"https": True, "fingerprint": tls_cert.fingerprint(d)}
    except FileNotFoundError:
        return {"https": True, "fingerprint": None}
