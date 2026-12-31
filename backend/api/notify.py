"""Notifications: state, the last messages, and a test message to every configured channel."""
from __future__ import annotations

import time

import logging

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from ..analysis.alerts import SNOOZE_KEY, SNOOZE_MAX_S, Message
from ..collectors import notify as nt
from ..database import repository as repo

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/notify")


@router.get("")
async def notify_state(request: Request):
    core = request.app.state.core
    n = core.cfg.notify
    until = await core.db.read(lambda c: repo.get_setting(c, SNOOZE_KEY, 0)) or 0
    return {"enabled": n.enabled, "channels": nt.channels(n), "active": core.alerts.active(),
            "snooze_until": until if until > time.time() else None, "log": list(core.notify_log)}


class Snooze(BaseModel):
    minutes: int = Field(..., ge=0, le=SNOOZE_MAX_S // 60)     # 0 = notifications on again


@router.post("/snooze")
async def notify_snooze(request: Request, body: Snooze):
    """Pause every notification for a while (at most a day, so it cannot be forgotten)."""
    core = request.app.state.core
    until = time.time() + body.minutes * 60 if body.minutes else 0
    await core.db.write(lambda c: repo.set_setting(c, SNOOZE_KEY, until))
    who = getattr(request.state, "username", None) or "-"
    if until:
        log.info("Notifications paused until %s by %s", time.strftime("%Y-%m-%d %H:%M", time.localtime(until)), who)
    else:
        log.info("Notification pause ended by %s", who)
    return {"snooze_until": until or None}


@router.post("/test")
async def notify_test(request: Request):
    core = request.app.state.core
    if not nt.channels(core.cfg.notify):
        raise HTTPException(400, "No channel configured - enter an ntfy address, a Telegram bot or an SMTP server first.")
    res = await core._send(Message("test", "Test message",
                                   "If you can read this, notifications from the Network Lag Analyzer arrive.", "default", "test"))
    return {"result": res}


@router.get("/report")
async def weekly_report_preview(request: Request):
    """The weekly report as it would be sent now - without sending it."""
    core = request.app.state.core
    r = await core.weekly_report(time.time())
    return {"title": r["title"], "text": r["text"], "start": r["start"], "end": r["end"]}


@router.post("/report")
async def weekly_report_send(request: Request):
    core = request.app.state.core
    if not nt.channels(core.cfg.notify):
        raise HTTPException(400, "No channel configured - enter an ntfy address, a Telegram bot or an SMTP server first.")
    return {"result": await core.send_weekly_report(time.time())}
