"""The phone widget: a read-only summary behind a key of its own, and the root certificate to trust.

A widget (Scriptable on the iPhone) cannot log in: it has no cookies, and the account password
does not belong in a script on the phone. It gets a key that opens only GET /api/widget/status -
the lights and the last incident, nothing that changes anything, no device list, no DNS. Only the
key's SHA-256 is stored; a new key replaces the old one, and "revoke" ends it at once.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
import time

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

from ..analysis import overview as ov
from ..database import repository as repo

router = APIRouter(prefix="/api/widget")
log = logging.getLogger(__name__)
_last_warning = 0.0         # wrong keys are logged at most once a minute

KEY_SETTING = "widget_key"
STATUS_PATH = "/api/widget/status"
TOUCH_S = 300              # last use is written at most this often


def _digest(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def key_matches(stored: dict | None, header: str | None) -> bool:
    if not stored or not stored.get("hash") or not header:
        return False
    scheme, _, key = header.partition(" ")
    if scheme.lower() != "bearer" or not key.strip():
        return False
    return hmac.compare_digest(_digest(key.strip()), stored["hash"])


def touch_key(c, digest: str, now: float) -> bool:
    """Notes the key's last use. Read again inside the write: a key revoked or replaced while the
    request ran must not come back by writing the copy read at its start."""
    cur = repo.get_setting(c, KEY_SETTING, None)
    if not cur or cur.get("hash") != digest:
        return False
    repo.set_setting(c, KEY_SETTING, {**cur, "last_used": now})
    return True


@router.get("/key")
async def key_state(request: Request):
    core = request.app.state.core
    k = await core.db.read(lambda c: repo.get_setting(c, KEY_SETTING, None))
    return {"exists": bool(k), "created": (k or {}).get("created"), "last_used": (k or {}).get("last_used")}


@router.post("/key")
async def key_new(request: Request):
    """A new key, shown once. The old one stops working."""
    core = request.app.state.core
    key = "nlaw_" + secrets.token_urlsafe(32)
    await core.db.write(lambda c: repo.set_setting(c, KEY_SETTING, {"hash": _digest(key), "created": time.time(),
                                                                     "last_used": None}))
    return {"key": key, "url": core.ui_url("") or ""}


@router.delete("/key")
async def key_revoke(request: Request):
    core = request.app.state.core
    await core.db.write(lambda c: c.execute("DELETE FROM settings WHERE key=?", (KEY_SETTING,)))
    return {"exists": False}


@router.get("/status")
async def status(request: Request):
    """Open without a login session (see security.OPEN_API), but only with the widget key."""
    core = request.app.state.core
    stored = await core.db.read(lambda c: repo.get_setting(c, KEY_SETTING, None))
    header = request.headers.get("authorization")
    now = time.time()
    if not key_matches(stored, header):
        global _last_warning
        if header and now - _last_warning > 60:
            _last_warning = now
            log.warning("Widget status asked with a wrong or revoked key from %s",
                        request.client.host if request.client else "?")
        raise HTTPException(401, "Widget key missing or wrong - make a new one in Setup → Phone & widget")
    if not stored.get("last_used") or now - stored["last_used"] > TOUCH_S:
        await core.db.write(lambda c: touch_key(c, stored["hash"], now))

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
