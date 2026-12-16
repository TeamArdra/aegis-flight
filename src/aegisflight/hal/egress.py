"""Send queues for the inline bridge: one bounded queue and one writer thread per direction.

Why: ``send()`` on a serial link blocks while the link is slower than the stream. On the forwarding thread that
also stopped it reading the flight controller, feeding the detectors and passing ground-station commands. With a
writer thread per link, only that link's writer ever waits for it.

The rule
--------
**Order is first in, first out. A message's class decides only what is dropped, never what is sent first.**
Reordering would reach the receiver as sequence-number gaps and out-of-order frames. Nothing is dropped while the
link keeps up.

========== ===================================================== ===================================================
class      messages                                              when it is dropped
========== ===================================================== ===================================================
protected  HEARTBEAT, commands and their ACKs, SET_MODE, the     never for age; only when protected frames alone fill
           mission and parameter protocols, STATUSTEXT, and      the queue (the newest is refused). Heartbeats also
           everything the bridge writes itself                   have a per-sender limit while the queue is behind
live       RC_CHANNELS_OVERRIDE, MANUAL_CONTROL                  per-stream limit; older than the age limit when its
                                                                 turn comes; evicted for space after all bulk
bulk       everything else                                       per-stream limit; older than the age limit when its
                                                                 turn comes; evicted oldest first when full
========== ===================================================== ===================================================

**Per-stream limit.** The queue is *behind* when its oldest frame has waited ``behind_s``. While it is, a stream
(sysid, compid, message id) that already has its share queued (one frame; four for heartbeats) has the NEW one
refused: the queued one is on its way out. So every stream keeps getting through, slow ones complete and fast ones
thinned. Only when the queued one has waited past the age limit (it would expire anyway; heartbeats, which never
expire: twice the limit) is it replaced by the new one, so that after a stall each stream is represented by a
recent sample.

**An age limit alone is not enough, and "keep only the newest" is wrong.** With only an age limit, an overloaded
writer keeps choosing whatever frame sits at the age boundary; with telemetry arriving in bursts in a fixed order,
whole message types then never get through (`SIM`: tests/unit/test_bridge_egress_queue.py). Replacing the queued frame of a
stream with each newer one starves it too: behind a slow link each is replaced before it reaches the head.

The age limit is the hard bound: no live or bulk frame is handed to the link after waiting longer. The byte limit
bounds memory, whatever arrives.

Priority comes from the message id, which the sender controls. A flood of protected ids therefore cannot grow
memory (protected frames have their own byte limit, with room left for heartbeats and telemetry), but it can
crowd out genuine protected frames; every refusal is counted.

An optional :class:`Pacer` limits the byte rate of one link. A queue can only act on the bottleneck if ``send()``
slows down at it: where a serial port accepts bytes faster than the radio carries them, the radio drops them
blindly unless the writer is paced below the radio's rate.
"""

from __future__ import annotations

import math
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

PROTECTED, LIVE, BULK = "protected", "live", "bulk"

HEARTBEAT_MSGID = 0
#: MANUAL_CONTROL, RC_CHANNELS_OVERRIDE
LIVE_MSGIDS = frozenset({69, 70})
PROTECTED_MSGIDS = frozenset({
    HEARTBEAT_MSGID,
    11, 75, 76, 77, 80, 256,  # SET_MODE, COMMAND_INT / LONG / ACK / CANCEL, SETUP_SIGNING
    20, 21, 22, 23, 320, 321, 322, 323, 324,  # parameter and extended-parameter protocol
    37, 38, 39, 40, 41, 43, 44, 45, 46, 47, 51, 73,  # mission protocol (not the periodic MISSION_CURRENT)
    253,  # STATUSTEXT
})

# What happened to a frame handed to a writer.
SENT = "sent"
FAILED = "failed"  # the link did not accept the write
FULL = "full"  # live / bulk, no room
EXPIRED = "expired"  # live / bulk, waited longer than the age limit
THINNED = "thinned"  # live / bulk, its stream already had a frame waiting in a queue that was behind
PROTECTED_FULL = "protected_full"
HEARTBEAT_CAP = "heartbeat_cap"
PURGED = "purged"  # a counter-frame withdrawn because the bridge left active-ips
DISCARDED = "discarded_at_close"

#: Loss outcomes that mean "the link could not carry the stream", with their status counter names.
LOSS_COUNTERS = {THINNED: "dropped_thinned", EXPIRED: "dropped_expired", FULL: "dropped_full",
                 PROTECTED_FULL: "dropped_protected", HEARTBEAT_CAP: "dropped_heartbeat_cap"}
_COUNTERS = {**LOSS_COUNTERS, PURGED: "purged", DISCARDED: "discarded_at_close", FAILED: "send_failures", SENT: "sent"}
#: Distinct message ids counted in ``dropped_by_msgid``; the id comes from the wire, so the rest share "other".
MAX_TRACKED_MSGIDS = 64
#: Largest burst a pacer lets through at once, at least one maximum-size MAVLink 2 frame.
_MIN_BURST_BYTES = 280


def classify(msgid: int) -> str:
    if msgid in PROTECTED_MSGIDS:
        return PROTECTED
    return LIVE if msgid in LIVE_MSGIDS else BULK


@dataclass(frozen=True)
class EgressLimits:
    """Per direction. Starting values, not tuned on a link."""

    max_bytes: int = 64 * 1024
    protected_max_bytes: int = 48 * 1024  # protected frames other than heartbeats
    bulk_max_age_s: float = 1.0  # bulk and live
    behind_s: float = 0.15  # the queue is behind once its oldest frame has waited this long
    heartbeats_per_sender: int = 4  # per (sysid, compid, msgid), while behind

    def __post_init__(self) -> None:
        if not 0 < self.protected_max_bytes <= self.max_bytes:
            raise ValueError("egress limits need 0 < protected_max_bytes <= max_bytes")
        if not (math.isfinite(self.bulk_max_age_s) and 0 < self.behind_s <= self.bulk_max_age_s):
            raise ValueError("egress limits need 0 < behind_s <= bulk_max_age_s, both finite")
        if self.heartbeats_per_sender < 1:
            raise ValueError("heartbeats_per_sender must be >= 1")


class Item:
    """One whole frame waiting to be written. The bytes are never modified."""

    __slots__ = ("frame", "msgid", "key", "cls", "on_done", "guard", "purgeable", "enqueued", "seq", "finished")

    def __init__(self, frame: bytes, msgid: int, key: tuple[int, int, int], cls: str,
                 on_done: Callable[[str], None] | None = None, guard: Callable[[], bool] | None = None,
                 purgeable: bool = False) -> None:
        self.frame, self.msgid, self.key, self.cls = frame, msgid, key, cls
        self.on_done, self.guard, self.purgeable = on_done, guard, purgeable
        self.enqueued = 0.0
        self.seq = 0
        self.finished = False


class EgressQueue:
    """The bounded queue and its drop rule. NOT thread-safe: :class:`EgressWriter` holds a lock around it.

    ``put`` and ``pop`` return the items they dropped with the reason; the caller reports them."""

    def __init__(self, limits: EgressLimits | None = None, *, clock: Callable[[], float] = time.monotonic) -> None:
        self.limits = limits or EgressLimits()
        self._clock = clock
        self._fifo: OrderedDict[int, Item] = OrderedDict()
        # eviction order per class, and what each limited stream has queued: sequence numbers, oldest first
        self._bulk: OrderedDict[int, None] = OrderedDict()
        self._live: OrderedDict[int, None] = OrderedDict()
        self.streams: dict[tuple[int, int, int], OrderedDict[int, None]] = {}  # bulk, live and heartbeats
        self._seq = 0
        self.bytes = 0
        self.protected_bytes = 0  # protected frames other than heartbeats
        self.high_water_bytes = 0

    def __len__(self) -> int:
        return len(self._fifo)

    def _remove(self, it: Item) -> Item:
        del self._fifo[it.seq]
        size = len(it.frame)
        self.bytes -= size
        if it.cls == BULK:
            del self._bulk[it.seq]
        elif it.cls == LIVE:
            del self._live[it.seq]
        if self._limited(it):
            same = self.streams[it.key]
            del same[it.seq]
            if not same:
                del self.streams[it.key]
        else:
            self.protected_bytes -= size
        return it

    @staticmethod
    def _limited(it: Item) -> bool:
        """Everything but protected frames other than heartbeats has a per-stream limit."""
        return it.cls != PROTECTED or it.msgid == HEARTBEAT_MSGID

    def behind(self, now: float) -> bool:
        return bool(self._fifo) and now - next(iter(self._fifo.values())).enqueued > self.limits.behind_s

    def put(self, item: Item) -> list[tuple[Item, str]]:
        """Append ``item``. Returns what was dropped to do so; ``item`` itself is in that list if it was refused."""
        now = self._clock()
        lim = self.limits
        size = len(item.frame)
        dropped: list[tuple[Item, str]] = []
        limited = self._limited(item)
        refusal = PROTECTED_FULL if item.cls == PROTECTED else FULL
        if size > lim.max_bytes or (not limited and self.protected_bytes + size > lim.protected_max_bytes):
            return [(item, refusal)]
        if limited and self.behind(now):
            heartbeat = item.cls == PROTECTED
            same = self.streams.get(item.key)
            if same is not None and len(same) >= (lim.heartbeats_per_sender if heartbeat else 1):
                why = HEARTBEAT_CAP if heartbeat else THINNED
                oldest = self._fifo[next(iter(same))]
                # past this the link has stalled. Live / bulk: it would expire anyway. Heartbeats never expire.
                if now - oldest.enqueued <= lim.bulk_max_age_s * (2 if heartbeat else 1):
                    return [(item, why)]  # the queued one is still moving: let it get out
                dropped.append((self._remove(oldest), why))  # the newest is the one worth keeping
        while self.bytes + size > lim.max_bytes:
            # bulk goes first; only live and protected newcomers may push out stick input
            victims = self._bulk or (self._live if item.cls != BULK else None)
            if not victims:
                dropped.append((item, refusal))
                return dropped
            dropped.append((self._remove(self._fifo[next(iter(victims))]), FULL))
        self._seq += 1
        item.seq, item.enqueued = self._seq, now
        self._fifo[item.seq] = item
        self.bytes += size
        if item.cls == BULK:
            self._bulk[item.seq] = None
        elif item.cls == LIVE:
            self._live[item.seq] = None
        if limited:
            self.streams.setdefault(item.key, OrderedDict())[item.seq] = None
        else:
            self.protected_bytes += size
        self.high_water_bytes = max(self.high_water_bytes, self.bytes)
        return dropped

    def pop(self) -> tuple[Item | None, list[tuple[Item, str]]]:
        """The next frame to write, oldest first, after dropping live / bulk frames that waited too long."""
        now = self._clock()
        dropped: list[tuple[Item, str]] = []
        while self._fifo:
            it = self._remove(self._fifo[next(iter(self._fifo))])
            if it.cls != PROTECTED and now - it.enqueued > self.limits.bulk_max_age_s:
                dropped.append((it, EXPIRED))
                continue
            return it, dropped
        return None, dropped

    def take(self, wanted: Callable[[Item], bool]) -> list[Item]:
        """Remove and return every queued item ``wanted`` accepts."""
        return [self._remove(it) for it in [it for it in self._fifo.values() if wanted(it)]]


class Pacer:
    """Holds one link to ``bytes_per_s``, allowing a short burst. Used by one writer thread."""

    def __init__(self, bytes_per_s: float, *, clock: Callable[[], float] = time.monotonic) -> None:
        if not (isinstance(bytes_per_s, (int, float)) and math.isfinite(bytes_per_s) and bytes_per_s > 0):
            raise ValueError(f"the send rate limit must be a finite number of bytes/s > 0, got {bytes_per_s!r}")
        self.rate = float(bytes_per_s)
        self._burst_s = max(_MIN_BURST_BYTES, 0.05 * self.rate) / self.rate
        self._clock = clock
        self._busy_until = clock()

    def delay(self) -> float:
        """Seconds to wait before the next frame may be written."""
        return max(0.0, self._busy_until - self._burst_s - self._clock())

    def wrote(self, n: int) -> None:
        self._busy_until = max(self._busy_until, self._clock()) + n / self.rate


class EgressWriter:
    """The queue of one link plus the only thread that calls that link's ``send``.

    Every frame handed to :meth:`put` gets exactly one ``on_done(outcome)`` call, from the writer thread, from
    the caller of ``put`` (a drop made to fit the new frame) or from :meth:`close`. Callbacks run without the
    queue lock held."""

    def __init__(self, name: str, send: Callable[[bytes], Any], *, limits: EgressLimits | None = None,
                 max_bytes_per_s: float | None = None) -> None:
        self.name = name
        self._send = send
        self._queue = EgressQueue(limits)
        self._pacer = None if max_bytes_per_s is None else Pacer(max_bytes_per_s)
        self._cv = threading.Condition()
        self._stop = threading.Event()
        self._closed = False
        self._in_flight: Item | None = None
        self._counts = dict.fromkeys(_COUNTERS.values(), 0)
        self._by_msgid: dict[int | str, int] = {}
        self.last_error: str | None = None
        self.thread = threading.Thread(target=self._run, name=name, daemon=True)

    @property
    def alive(self) -> bool:
        return self.thread.is_alive()

    def start(self) -> None:
        self.thread.start()

    def put(self, frame: bytes, msgid: int, key: tuple[int, int, int], cls: str,
            on_done: Callable[[str], None] | None, *, guard: Callable[[], bool] | None = None,
            purgeable: bool = False) -> bool:
        """Queue a frame; never blocks on the link. False if it was refused (``on_done`` has then been told).
        ``guard`` is asked right before the write: False withdraws the frame."""
        item = Item(frame, msgid, key, cls, on_done, guard, purgeable)
        with self._cv:
            if self._closed:
                dropped = [(item, DISCARDED)]
            else:
                dropped = self._queue.put(item)
                self._cv.notify_all()
        self._finish_all(dropped)
        return all(it is not item for it, _ in dropped)

    def purge(self) -> None:
        """Withdraw every queued purgeable frame. A write already inside ``send()`` cannot be recalled."""
        with self._cv:
            gone = self._queue.take(lambda it: it.purgeable)
        self._finish_all([(it, PURGED) for it in gone])

    def idle(self) -> bool:
        with self._cv:
            return not len(self._queue) and self._in_flight is None

    def drain(self, deadline: float) -> None:
        """Wait until everything queued has been written, or until ``time.monotonic()`` reaches ``deadline``."""
        with self._cv:
            while (len(self._queue) or self._in_flight is not None) and self.alive:
                left = deadline - time.monotonic()
                if left <= 0:
                    return
                self._cv.wait(min(left, 0.05))

    def close(self, *, drain_s: float = 0.5, join_s: float = 1.5) -> None:
        """Refuse new frames, give the queue ``drain_s`` to empty, then discard and count what is left. A write
        still stuck in ``send()`` after ``join_s`` is counted as discarded too (the thread is a daemon)."""
        with self._cv:
            self._closed = True
        self.drain(time.monotonic() + drain_s)
        self._stop.set()
        with self._cv:
            left = self._queue.take(lambda _it: True)
            self._cv.notify_all()
        self._finish_all([(it, DISCARDED) for it in left])
        if self.thread.ident is not None and self.thread is not threading.current_thread():
            self.thread.join(timeout=join_s)
        with self._cv:
            stuck = self._in_flight
        if stuck is not None:
            self._finish_all([(stuck, DISCARDED)])

    def _finish_all(self, results: list[tuple[Item, str]]) -> None:
        for item, outcome in results:
            self._finish(item, outcome)

    def _finish(self, item: Item, outcome: str) -> None:
        with self._cv:
            if item.finished:
                return
            item.finished = True
            self._counts[_COUNTERS[outcome]] += 1
            if outcome in LOSS_COUNTERS:
                key: int | str = item.msgid
                if key not in self._by_msgid and len(self._by_msgid) >= MAX_TRACKED_MSGIDS:
                    key = "other"
                self._by_msgid[key] = self._by_msgid.get(key, 0) + 1
        if item.on_done is not None:
            try:
                item.on_done(outcome)
            except Exception as exc:  # noqa: BLE001 - bookkeeping must never stop the link
                self.last_error = f"send callback: {exc!r}"

    def _run(self) -> None:
        while not self._stop.is_set():
            with self._cv:
                if not len(self._queue):
                    self._cv.wait(0.1)
                    continue
            if self._pacer is not None:
                # wait BEFORE choosing the frame, so its age is judged when it is really about to be written
                wait = self._pacer.delay()
                if wait > 0:
                    self._stop.wait(min(wait, 0.1))
                    continue
            with self._cv:
                item, dropped = self._queue.pop()
                self._in_flight = item
            self._finish_all(dropped)
            if item is not None:
                self._write(item)
            with self._cv:
                self._in_flight = None
                self._cv.notify_all()

    def _write(self, item: Item) -> None:
        try:
            if item.guard is not None and not item.guard():
                self._finish(item, PURGED)
                return
            ok = bool(self._send(item.frame))
        except Exception as exc:  # noqa: BLE001 - the writer outlives any single bad write
            self.last_error = repr(exc)
            ok = False
        if ok and self._pacer is not None:
            self._pacer.wrote(len(item.frame))
        self._finish(item, SENT if ok else FAILED)

    def stats(self) -> dict[str, Any]:
        with self._cv:
            q = self._queue
            return {"queued": len(q), "queued_bytes": q.bytes, "high_water_bytes": q.high_water_bytes, **self._counts,
                    "dropped_by_msgid": {str(k): v for k, v in self._by_msgid.items()},
                    "max_bytes_per_s": None if self._pacer is None else self._pacer.rate,
                    "writer_alive": self.alive, "closed": self._closed, "last_error": self.last_error}


def percentiles_ms(samples: deque[float]) -> dict[str, Any]:
    try:
        snap = sorted(samples)
    except RuntimeError:  # appended to while being copied
        snap = []

    def pct(q: float) -> float | None:
        return round(snap[min(len(snap) - 1, int(q * len(snap)))], 1) if snap else None

    return {"p50": pct(0.50), "p95": pct(0.95), "max": round(snap[-1], 1) if snap else None, "samples": len(snap)}


def egress_notice(egress: dict[str, dict[str, Any] | None], seen: dict[str, int]) -> str | None:
    """One console line when a send queue has dropped frames (or its writer died) since the last call."""
    parts, lossy = [], False
    for direction, link in (("down", "to the GCS link"), ("up", "to the FC link")):
        st = egress.get(direction)
        if st is None:
            continue
        total = sum(st[name] for name in LOSS_COUNTERS.values())
        grew = total - seen.get(direction, 0)
        if grew > 0:
            seen[direction], lossy = total, True
            detail = ", ".join(f"{name.removeprefix('dropped_')} {st[name]}" for name in LOSS_COUNTERS.values() if st[name])
            parts.append(f"{link}: {total} frames dropped (+{grew}; {detail})")
        if not st["writer_alive"] and not st["closed"] and not seen.get(f"{direction}_dead"):
            seen[f"{direction}_dead"] = 1
            parts.append(f"{link}: the writer thread is not running")
    if not parts:
        return None
    why = (" The link is not keeping up, so the bridge is choosing what to lose; the detectors still see every frame the "
           "bridge reads.") if lossy else ""
    return "WARNING send queue " + "; ".join(parts) + "." + why
