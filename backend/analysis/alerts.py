"""When to notify: alert states with a minimum duration, a cooldown and an "all clear".

A condition is checked every round. It becomes an alert only after it held for its
minimum duration (one lost burst is no message), is repeated at most once per cooldown
while it lasts, and ends with one "resolved" message that says how long it lasted.
One-shot events (a new device, a DSL resync) are sent once each.
"""
from __future__ import annotations

from dataclasses import dataclass, field

# Until when no message goes out (epoch seconds, in the settings table): a pause for a night of
# known work on the network, without switching every alert off and forgetting to switch it on again.
SNOOZE_KEY = "notify_snooze_until"
SNOOZE_MAX_S = 24 * 3600


@dataclass
class Message:
    key: str
    title: str
    body: str
    priority: str = "default"         # low | default | high
    kind: str = "alert"               # alert | repeat | resolved | event | test | report


@dataclass
class _State:
    since: float | None = None        # condition true since
    active: bool = False              # message sent, alert is on
    last_sent: float = 0.0
    text: str = ""


@dataclass
class Alerts:
    cooldown_s: float = 1800
    states: dict[str, _State] = field(default_factory=dict)

    def condition(self, key: str, now: float, true: bool, title: str, text: str, min_s: float = 0,
                  priority: str = "high") -> list[Message]:
        st = self.states.setdefault(key, _State())
        out: list[Message] = []
        if true:
            st.since = st.since if st.since is not None else now
            st.text = text
            if not st.active and now - st.since >= min_s:
                st.active, st.last_sent = True, now
                out.append(Message(key, title, text, priority, "alert"))
            elif st.active and now - st.last_sent >= self.cooldown_s:
                st.last_sent = now
                out.append(Message(key, f"Still: {title}", text, priority, "repeat"))
        else:
            if st.active:
                lasted = now - (st.since if st.since is not None else now)
                out.append(Message(key, f"Resolved: {title}", f"Lasted {_dur(lasted)}. {st.text}".strip(), "low", "resolved"))
            st.since, st.active = None, False
        return out

    def active(self) -> list[str]:
        return [k for k, s in self.states.items() if s.active]

    def wake(self) -> None:
        """After a pause: an alert that is still on is repeated in the next round instead of after its
        cooldown - its first message may have been held back."""
        for s in self.states.values():
            if s.active:
                s.last_sent = float("-inf")


def delivered(result: dict) -> bool:
    """At least one channel took the message. No channel configured counts as delivered: there is
    nothing to send again."""
    return not result or any(err is None for err in result.values())


@dataclass
class Outbox:
    """Messages no channel could take. The usual reason is the Pi's own network: on 2026-12-24 its link
    lost packets for half an hour and then dropped, and every alert about it went nowhere. They are
    kept for a day and sent once the network is back, marked as late. Repeats are not kept - the
    alert and its all-clear tell the story."""
    max_items: int = 20
    max_age_s: float = 86400
    items: list[tuple[float, Message]] = field(default_factory=list)

    def keep(self, ts: float, m: Message) -> None:
        if m.kind == "repeat":
            return
        self.items.append((ts, m))
        del self.items[:-self.max_items]

    def take(self, now: float) -> list[tuple[float, Message]]:
        out = [(ts, m) for ts, m in self.items if now - ts <= self.max_age_s]
        self.items = []
        return out


def _dur(s: float) -> str:
    s = int(s)
    if s < 120:
        return f"{s} s"
    if s < 7200:
        return f"{s // 60} min"
    return f"{s // 3600} h {(s % 3600) // 60} min"
