"""The inline bridge's send queue (``hal/egress.py``): what it keeps, what it drops, and what it counts.

SYNTHETIC: the queue is driven with an injected clock and made-up frames. Nothing here measures a link.
"""

from __future__ import annotations

import threading
import time

import pytest
from pymavlink.dialects.v20 import common as mav2

from aegisflight.hal import egress
from aegisflight.hal.egress import (
    BULK,
    LIVE,
    PROTECTED,
    EgressLimits,
    EgressQueue,
    EgressWriter,
    Item,
    classify,
)
from aegisflight.mitigation.inline_policy import _COMMAND_MSGIDS, CONTROL_MSGIDS


class Clock:
    def __init__(self) -> None:
        self.t = 100.0

    def __call__(self) -> float:
        return self.t


def item(tag: int, msgid: int = mav2.MAVLINK_MSG_ID_ATTITUDE, size: int = 40, sender: int = 1,
         **kw) -> Item:
    return Item(bytes([tag % 256]) * size, msgid, (sender, 1, msgid), kw.pop("cls", classify(msgid)), **kw)


def queue(clock: Clock, **limits) -> EgressQueue:
    return EgressQueue(EgressLimits(**limits), clock=clock)


def drain(q: EgressQueue) -> tuple[list[Item], list[tuple[Item, str]]]:
    out, lost = [], []
    while True:
        it, dropped = q.pop()
        lost += dropped
        if it is None:
            return out, lost
        out.append(it)


# -- classes -------------------------------------------------------------------- #


@pytest.mark.parametrize("name", [
    "HEARTBEAT", "SET_MODE", "COMMAND_LONG", "COMMAND_INT", "COMMAND_ACK", "STATUSTEXT",
    "PARAM_SET", "PARAM_VALUE", "PARAM_REQUEST_LIST", "PARAM_REQUEST_READ", "MISSION_COUNT", "MISSION_ITEM_INT",
    "MISSION_ITEM", "MISSION_REQUEST_INT", "MISSION_REQUEST", "MISSION_ACK", "MISSION_CLEAR_ALL",
    "MISSION_SET_CURRENT", "MISSION_REQUEST_LIST", "SETUP_SIGNING",
])
def test_commands_heartbeats_and_protocol_messages_are_protected(name):
    assert classify(getattr(mav2, f"MAVLINK_MSG_ID_{name}")) == PROTECTED


@pytest.mark.parametrize("name", ["RC_CHANNELS_OVERRIDE", "MANUAL_CONTROL"])
def test_stick_input_is_live_control(name):
    assert classify(getattr(mav2, f"MAVLINK_MSG_ID_{name}")) == LIVE


@pytest.mark.parametrize("name", [
    "ATTITUDE", "GLOBAL_POSITION_INT", "HIGHRES_IMU", "GPS_RAW_INT", "VFR_HUD", "MISSION_CURRENT",
    "SET_POSITION_TARGET_LOCAL_NED", "SET_ATTITUDE_TARGET",
])
def test_streams_are_bulk(name):
    assert classify(getattr(mav2, f"MAVLINK_MSG_ID_{name}")) == BULK


def test_every_command_the_policy_guards_is_protected_or_a_stream():
    """A new entry in the policy's command sets must be classified on purpose, not fall into bulk unnoticed."""
    streams = {mav2.MAVLINK_MSG_ID_SET_POSITION_TARGET_LOCAL_NED,
               mav2.MAVLINK_MSG_ID_SET_POSITION_TARGET_GLOBAL_INT, mav2.MAVLINK_MSG_ID_SET_ATTITUDE_TARGET}
    for msgid in (CONTROL_MSGIDS | _COMMAND_MSGIDS) - streams:
        assert classify(msgid) in (PROTECTED, LIVE), msgid


# -- order and drops ------------------------------------------------------------ #


def test_order_is_fifo_whatever_the_class():
    clk = Clock()
    q = queue(clk)
    items = [item(0), item(1, 0), item(2, 70), item(3, 76), item(4), item(5, 253)]
    for it in items:
        assert q.put(it) == []
    out, lost = drain(q)
    assert out == items and lost == [] and q.bytes == 0 and len(q) == 0


def test_a_queue_that_is_keeping_up_drops_nothing_even_for_bursts():
    clk = Clock()
    q = queue(clk)
    burst = [item(i, m) for i, m in enumerate([70] * 10 + [0] * 4 + [30] * 50 + [76] * 10)]
    for it in burst:
        assert q.put(it) == []
    out, lost = drain(q)
    assert out == burst and lost == []


def test_full_queue_drops_the_oldest_bulk_first():
    clk = Clock()
    q = queue(clk, max_bytes=200, protected_max_bytes=120)
    first = [item(i, sender=i) for i in range(5)]  # 200 bytes, five streams
    for it in first:
        q.put(it)
    assert q.put(item(9, sender=9)) == [(first[0], egress.FULL)]
    cmd = item(10, 76)
    assert q.put(cmd) == [(first[1], egress.FULL)]
    out, _ = drain(q)
    assert out[:3] == first[2:] and out[-1] is cmd


def test_bulk_older_than_the_age_limit_is_dropped_at_send_time_but_protected_never():
    clk = Clock()
    q = queue(clk, bulk_max_age_s=1.0)
    old_bulk, old_cmd, old_beat, old_stick = item(1), item(2, 76), item(3, 0), item(4, 70)
    for it in (old_bulk, old_cmd, old_beat, old_stick):
        q.put(it)
    clk.t += 30.0
    fresh = item(5, 33)  # another stream: a repeat of the stalled one would replace it at once
    q.put(fresh)
    out, lost = drain(q)
    assert out == [old_cmd, old_beat, fresh]
    assert lost == [(old_bulk, egress.EXPIRED), (old_stick, egress.EXPIRED)]


def test_bulk_never_evicts_protected_or_stick_input():
    clk = Clock()
    q = queue(clk, max_bytes=120, protected_max_bytes=120)
    held = [item(1, 76), item(2, 70), item(3, 76)]
    for it in held:
        q.put(it)
    newcomer = item(4)
    assert q.put(newcomer) == [(newcomer, egress.FULL)]
    assert drain(q)[0] == held


def test_protected_frames_alone_overflowing_refuses_the_newest():
    clk = Clock()
    q = queue(clk, max_bytes=200, protected_max_bytes=120)
    held = [item(i, 76) for i in range(3)]
    for it in held:
        assert q.put(it) == []
    newest = item(9, 76)
    assert q.put(newest) == [(newest, egress.PROTECTED_FULL)]
    assert drain(q)[0] == held


def test_a_protected_flood_leaves_room_for_heartbeats_and_telemetry():
    clk = Clock()
    q = queue(clk, max_bytes=400, protected_max_bytes=120)
    for i in range(50):
        q.put(item(i, 76))
    beat, tele = item(60, 0), item(61)
    assert q.put(beat) == [] and q.put(tele) == []
    assert q.protected_bytes == 120 and q.bytes == 200


def test_memory_stays_bounded_under_any_flood():
    clk = Clock()
    q = queue(clk, max_bytes=1000, protected_max_bytes=600)
    for i in range(5000):
        q.put(item(i, (0, 30, 70, 76, 253)[i % 5], sender=i % 251))
        assert q.bytes <= 1000 and q.protected_bytes <= 600
    assert len(q) * 40 == q.bytes
    drain(q)
    assert (q.bytes, q.protected_bytes, len(q)) == (0, 0, 0) and not q.streams


def test_a_frame_larger_than_the_queue_is_refused_without_emptying_it():
    clk = Clock()
    q = queue(clk, max_bytes=100, protected_max_bytes=80)
    keep = item(1)
    q.put(keep)
    huge = item(2, size=280)
    assert q.put(huge) == [(huge, egress.FULL)]
    assert drain(q)[0] == [keep]


# -- heartbeats ------------------------------------------------------------------ #


def test_heartbeats_of_one_sender_are_capped_and_after_a_stall_the_newest_survive():
    clk = Clock()
    q = queue(clk, heartbeats_per_sender=4, bulk_max_age_s=1.0)
    other = item(200, 0, sender=2)
    q.put(other)
    lost = []
    for i in range(60):  # a 60 s stall, one heartbeat a second
        lost += q.put(item(i, 0))
        clk.t += 1.0
    out, _ = drain(q)
    assert out[0] is other, "another sender's heartbeat is untouched"
    kept = [it.frame[0] for it in out[1:]]
    assert len(kept) == 4 and kept[-1] == 59 and min(kept) >= 55
    assert len(lost) == 56 and {why for _, why in lost} == {egress.HEARTBEAT_CAP}


def test_a_fast_heartbeat_stream_behind_a_slow_link_still_gets_through():
    """Replacing the oldest at once would push every heartbeat out before it reached the head of the queue."""
    clk = Clock()
    q = queue(clk, heartbeats_per_sender=4, bulk_max_age_s=1.0)
    sent = 0
    filler = 0
    for step in range(2000):  # 20 s in 10 ms steps: 50 heartbeats/s in, a link that takes 33 frames/s
        if step % 2 == 0:
            q.put(item(step, 0))
        filler += 1
        q.put(item(filler))
        if step % 3 == 0:
            it, _ = q.pop()
            sent += it is not None and it.msgid == 0
        clk.t += 0.01
    assert sent >= 20


def test_stick_input_keeps_flowing_when_the_queue_is_congested_for_a_long_time():
    """The rule must bound how old a stick position can be without ever shutting stick input out."""
    clk = Clock()
    q = queue(clk, bulk_max_age_s=1.0)
    ages = []
    stamps: dict[int, float] = {}
    n = 0
    for step in range(3000):  # 30 s in 10 ms steps: 20 Hz sticks + 400 frames/s of bulk, a link taking 50 frames/s
        for _ in range(4):
            q.put(item(step))
        if step % 5 == 0:
            it = item(step, 70)
            stamps[id(it)] = clk.t
            q.put(it)
        if step % 2 == 0:
            it, _ = q.pop()
            if it is not None and it.msgid == 70 and step > 300:
                ages.append(clk.t - stamps[id(it)])
                n += 1
        clk.t += 0.01
    assert n >= 25, "stick input was starved"
    assert max(ages) <= 1.0 + 1e-9


# -- writer ----------------------------------------------------------------------- #


def wait_for(cond, timeout_s: float = 3.0) -> bool:
    end = time.monotonic() + timeout_s
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.005)
    return cond()


class Sink:
    def __init__(self) -> None:
        self.gate = threading.Event()
        self.gate.set()
        self.entered = threading.Event()
        self.sent: list[bytes] = []
        self.times: list[float] = []
        self.result: object = True

    def send(self, data: bytes) -> bool:
        self.entered.set()
        self.gate.wait()
        if isinstance(self.result, BaseException):
            raise self.result
        if self.result:
            self.sent.append(data)
            self.times.append(time.monotonic())
        return bool(self.result)


def outcomes_of(w: EgressWriter, frames: list[bytes], outcomes: list[tuple[bytes, str]], msgid: int = 30,
                **kw) -> list[bool]:
    return [w.put(f, msgid, (1, 1, msgid), classify(msgid), lambda o, f=f: outcomes.append((f, o)), **kw)
            for f in frames]


def test_writer_sends_in_order_and_reports_each_frame_once():
    sink, got = Sink(), []
    w = EgressWriter("t", sink.send)
    w.start()
    frames = [bytes([i]) * 20 for i in range(100)]
    assert all(outcomes_of(w, frames, got))
    assert wait_for(lambda: len(got) == 100)
    w.close(drain_s=1.0)
    assert sink.sent == frames and got == [(f, egress.SENT) for f in frames] and not w.alive


@pytest.mark.parametrize("result", [False, OSError("port gone")])
def test_writer_survives_a_link_that_refuses_or_raises(result):
    sink, got = Sink(), []
    sink.result = result
    w = EgressWriter("t", sink.send)
    w.start()
    outcomes_of(w, [b"a" * 20, b"b" * 20], got)
    assert wait_for(lambda: len(got) == 2)
    assert w.alive and [o for _, o in got] == [egress.FAILED] * 2 and w.stats()["send_failures"] == 2
    w.close(drain_s=0.1)


def test_writer_survives_a_raising_callback():
    sink = Sink()
    w = EgressWriter("t", sink.send)
    w.start()

    def boom(_outcome: str) -> None:
        raise RuntimeError("callback")

    w.put(b"a" * 20, 30, (1, 1, 30), BULK, boom)
    w.put(b"b" * 20, 30, (1, 1, 30), BULK, None)
    assert wait_for(lambda: len(sink.sent) == 2) and w.alive and "callback" in w.stats()["last_error"]
    w.close(drain_s=0.1)


def test_close_counts_what_it_could_not_send_and_reports_each_frame_exactly_once():
    sink, got = Sink(), []
    sink.gate.clear()
    w = EgressWriter("t", sink.send)
    w.start()
    frames = [bytes([i]) * 20 for i in range(10)]
    outcomes_of(w, frames, got)
    assert sink.entered.wait(2.0)
    w.close(drain_s=0.1, join_s=0.2)  # one write is stuck inside send()
    assert sorted(f for f, _ in got) == frames and {o for _, o in got} == {egress.DISCARDED}
    assert w.stats()["discarded_at_close"] == 10
    sink.gate.set()  # the stuck write returns afterwards: it must not be reported or counted again
    assert wait_for(lambda: not w.alive)
    assert len(got) == 10 and w.stats()["discarded_at_close"] == 10


def test_a_closed_writer_refuses_new_frames():
    sink, got = Sink(), []
    w = EgressWriter("t", sink.send)
    w.start()
    w.close(drain_s=0.1)
    assert outcomes_of(w, [b"a" * 20], got) == [False]
    assert got == [(b"a" * 20, egress.DISCARDED)] and sink.sent == []


def test_purge_removes_only_purgeable_frames_and_a_failed_guard_stops_the_rest():
    sink, got = Sink(), []
    sink.gate.clear()
    w = EgressWriter("t", sink.send)
    w.start()
    outcomes_of(w, [b"0" * 20], got)  # in flight
    assert sink.entered.wait(2.0)
    allowed = [True]
    outcomes_of(w, [b"1" * 20], got, 76, purgeable=True, guard=lambda: allowed[0])
    outcomes_of(w, [b"2" * 20], got, 76)
    w.purge()
    outcomes_of(w, [b"3" * 20], got, 76, purgeable=True, guard=lambda: False)  # queued after the purge
    sink.gate.set()
    assert wait_for(lambda: len(got) == 4)
    w.close(drain_s=0.5)
    assert sink.sent == [b"0" * 20, b"2" * 20]
    assert dict(got)[b"1" * 20] == dict(got)[b"3" * 20] == egress.PURGED and w.stats()["purged"] == 2


def test_pacer_holds_the_link_to_its_byte_rate():
    sink = Sink()
    w = EgressWriter("t", sink.send, max_bytes_per_s=4000.0)
    w.start()
    for i in range(60):  # 6000 bytes at 4000 B/s, less the opening burst: about 1.4 s
        w.put(bytes([i]) * 100, 76, (1, 1, 76), PROTECTED, None)
    assert wait_for(lambda: len(sink.sent) == 60, timeout_s=6.0)
    w.close(drain_s=0.1)
    span = sink.times[-1] - sink.times[0]
    assert 1.2 <= span <= 3.0, span


@pytest.mark.parametrize("rate", [0, -1.0, float("nan"), float("inf")])
def test_pacer_rate_must_be_a_positive_number(rate):
    with pytest.raises(ValueError):
        EgressWriter("t", Sink().send, max_bytes_per_s=rate)


def test_drop_counters_by_message_id_stay_bounded():
    sink, got = Sink(), []
    sink.gate.clear()
    w = EgressWriter("t", sink.send, limits=EgressLimits(max_bytes=40, protected_max_bytes=40))
    w.start()
    outcomes_of(w, [b"x" * 40], got)
    assert sink.entered.wait(2.0)
    for msgid in range(1000, 1400):
        w.put(b"y" * 40, msgid, (1, 1, msgid), BULK, None)
    st = w.stats()
    assert len(st["dropped_by_msgid"]) <= egress.MAX_TRACKED_MSGIDS + 1
    assert sum(st["dropped_by_msgid"].values()) == st["dropped_full"] == 399
    sink.gate.set()
    w.close(drain_s=0.5)


# -- the per-stream limit ----------------------------------------------------------- #


def test_while_behind_a_stream_that_already_has_a_frame_waiting_has_the_new_one_refused():
    clk = Clock()
    q = queue(clk, behind_s=0.15)
    waiting, other = item(1), item(2, 33)
    q.put(waiting)
    q.put(other)
    clk.t += 0.2
    repeat, new_stream = item(3), item(4, 24)
    assert q.put(repeat) == [(repeat, egress.THINNED)]
    assert q.put(new_stream) == [] and q.put(item(5, 76)) == [] and q.put(item(6, 76)) == []
    assert drain(q)[0][:3] == [waiting, other, new_stream]


def test_after_a_stall_each_stream_is_represented_by_a_recent_sample():
    clk = Clock()
    q = queue(clk)
    for step in range(100):  # 10 s with nothing written
        for msgid in (30, 33):
            q.put(item(step, msgid))
        clk.t += 0.1 if step < 99 else 0.0  # the link comes back with the last sample
    out, _ = drain(q)
    assert {it.msgid for it in out} == {30, 33}
    assert len(out) <= 4 and all(it.frame[0] >= 89 for it in out), [it.frame[0] for it in out]


# (msgid, frames/s, bytes): about 21.6 kB/s of periodic streams, the order of a PX4 default USB stream
STREAMS = [(105, 50, 74), (30, 100, 40), (31, 50, 60), (32, 30, 40), (33, 10, 40), (24, 5, 52), (74, 10, 32),
           (83, 50, 49), (85, 30, 63), (36, 20, 33), (65, 5, 54), (1, 5, 43), (147, 2, 48), (141, 10, 44),
           (230, 5, 54), (290, 5, 56), (242, 1, 72), (245, 1, 14), (125, 1, 18), (111, 10, 28), (42, 1, 17),
           (132, 10, 51), (140, 20, 53), (116, 5, 34)]


def simulate(link_bytes_per_s: float, batch_s: float, seconds: float = 40.0):
    """Virtual time. Periodic streams handed over in batches, in a FIXED order within each batch (the worst case
    for a rule that picks by arrival time), into a link that takes len/rate per frame."""
    clk = Clock()
    clk.t = 0.0
    q = queue(clk)
    arrivals = sorted((int((k / hz + (i % 7) * 0.0007) / batch_s + 1) * batch_s, i, msgid, size)
                      for i, (msgid, hz, size) in enumerate(STREAMS) for k in range(int(hz * seconds)))
    born: dict[int, float] = {}
    delivered = {msgid: 0 for msgid, _, _ in STREAMS}
    waits: list[float] = []
    lost = 0
    free_at = 0.0
    keep = []  # the items stay referenced, so id() stays unique
    for t, _, msgid, size in arrivals:
        while len(q) and free_at <= t:
            clk.t = max(free_at, clk.t)
            it, dropped = q.pop()
            lost += len(dropped)
            if it is None:
                break
            waits.append(clk.t - born[id(it)])
            free_at = clk.t + len(it.frame) / link_bytes_per_s
            delivered[it.msgid] += born[id(it)] > 5.0
        clk.t = t
        if not len(q):
            free_at = max(free_at, t)
        it = item(0, msgid, size)
        keep.append(it)
        born[id(it)] = t
        lost += len(q.put(it))
    hz_out = {msgid: delivered[msgid] / (seconds - 5.0) for msgid in delivered}
    return hz_out, max(waits), lost


@pytest.mark.parametrize("batch_s", [0.004, 0.02, 0.1])
@pytest.mark.parametrize("link", [3200.0, 5760.0, 11520.0])
def test_on_an_overloaded_link_every_message_type_keeps_getting_through(link, batch_s):
    hz_out, worst_wait, _ = simulate(link, batch_s)
    starved = {msgid: round(hz_out[msgid], 2) for msgid, hz, _ in STREAMS if hz_out[msgid] < 0.7 * min(hz, 1.0)}
    assert not starved, starved
    assert worst_wait <= 1.0 + 1e-9, "no bulk frame may reach the link after the age limit"


@pytest.mark.parametrize("batch_s", [0.004, 0.02, 0.1])
def test_a_link_that_keeps_up_loses_nothing(batch_s):
    _, _, lost = simulate(40_000.0, batch_s)
    assert lost == 0
