"""Inline bridge with a slow ground-station link: what the FC side, the detectors and the uplink see.

SYNTHETIC: the FC side is a real ``SerialMavlinkTransport`` (reader thread and bounded receive queue) over an
in-memory serial port, the GCS side is a fake link whose ``send`` can be stalled the way a blocking serial write
is. A full stall is the limit case of a radio that accepts bytes more slowly than the flight controller sends
them; it makes these tests deterministic. Nothing here measures a radio, a Pi or a vehicle.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator

import pytest
from pymavlink.dialects.v20 import common as mav2

from aegisflight.hal.inline_ips import InlineIpsBridge
from aegisflight.sources.mavlink_serial import SerialMavlinkTransport

FRAMES = 600
FC_QUEUE = 128  # small, so a stalled forwarding loop overflows it quickly
CHUNK = 16  # frames per FC burst; well under FC_QUEUE
DEADLINE_S = 5.0


class FakePort:
    """The slice of ``serial.Serial`` the transport uses. ``feed`` is the wire towards the bridge."""

    def __init__(self) -> None:
        self._rx = bytearray()
        self._cv = threading.Condition()
        self.written = bytearray()

    @property
    def in_waiting(self) -> int:
        with self._cv:
            return len(self._rx)

    def feed(self, data: bytes) -> None:
        with self._cv:
            self._rx += data
            self._cv.notify()

    def read(self, size: int = 1) -> bytes:
        with self._cv:
            if not self._rx:
                self._cv.wait(0.005)
            out = bytes(self._rx[:size])
            del self._rx[:size]
            return out

    def write(self, data: bytes) -> int:
        self.written += data
        return len(data)

    def close(self) -> None:
        return None


class StallableGcs:
    """A GCS link whose ``send`` blocks while stalled. ``poll`` keeps working, as a serial reader thread does."""

    def __init__(self) -> None:
        self.gate = threading.Event()
        self.gate.set()
        self.send_entered = threading.Event()
        self._inbox: list[tuple[int, bytes]] = []
        self._lock = threading.Lock()
        self.sent: list[bytes] = []

    def stall(self) -> None:
        self.gate.clear()

    def feed(self, frame: bytes) -> None:
        with self._lock:
            self._inbox.append((time.monotonic_ns(), frame))

    def poll(self) -> list[tuple[int, bytes]]:
        with self._lock:
            out, self._inbox = self._inbox, []
        return out

    def send(self, data: bytes) -> bool:
        self.send_entered.set()
        self.gate.wait()
        self.sent.append(bytes(data))
        return True

    def close(self) -> None:
        self.gate.set()


def downlink(n: int) -> list[bytes]:
    m = mav2.MAVLink(None, srcSystem=1, srcComponent=1)
    out = []
    for i in range(n):
        msg = m.heartbeat_encode(2, 3, 0x80, 4, 4) if i % 50 == 0 else m.attitude_encode(i, 0.1, 0.1, 0.1, 0, 0, 0)
        out.append(bytes(msg.pack(m)))
        m.seq = (m.seq + 1) % 256
    return out


def gcs_command() -> bytes:
    m = mav2.MAVLink(None, srcSystem=255, srcComponent=190)
    return bytes(m.command_long_encode(1, 1, mav2.MAV_CMD_DO_SET_MODE, 0, 1, 4, 0, 0, 0, 0, 0).pack(m))


def wait_for(cond: Callable[[], bool], timeout_s: float = DEADLINE_S) -> bool:
    end = time.monotonic() + timeout_s
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.005)
    return cond()


class Rig:
    def __init__(self, mode: str = "passive") -> None:
        self.port = FakePort()
        self.fc = SerialMavlinkTransport("fake-fc", serial_factory=lambda: self.port, queue_size=FC_QUEUE,
                                         read_timeout_s=0.005)
        self.gcs = StallableGcs()
        self.bridge = InlineIpsBridge(self.fc, self.gcs, mode=mode)
        self.tapped: list[bytes] = []
        push = self.bridge.tap.push

        def spy(stamp: int, data: bytes) -> None:
            self.tapped.append(bytes(data))
            push(stamp, data)

        self.bridge.tap.push = spy  # type: ignore[method-assign]

    def start(self) -> None:
        self.fc.start()
        self.bridge.start()

    def fc_sends(self, frames: list[bytes]) -> None:
        """Bursts of ``CHUNK`` frames, paced so a loop that is not held up never fills the queue."""
        for i in range(0, len(frames), CHUNK):
            before = self.fc.datagrams_received
            burst = frames[i:i + CHUNK]
            self.port.feed(b"".join(burst))
            assert wait_for(lambda: self.fc.datagrams_received >= before + len(burst))  # noqa: B023
            time.sleep(0.03)

    def stop(self) -> None:
        self.gcs.gate.set()  # release a stalled send so the bridge threads can end
        self.bridge.close()


@pytest.fixture
def rig() -> Iterator[Rig]:
    r = Rig()
    r.start()
    try:
        yield r
    finally:
        r.stop()


def test_control_a_healthy_gcs_link_loses_nothing(rig):
    frames = downlink(FRAMES)
    rig.fc_sends(frames)
    assert wait_for(lambda: len(rig.gcs.sent) == FRAMES)
    assert rig.gcs.sent == frames and rig.tapped == frames and rig.fc.dropped_overflow == 0



def test_a_stalled_gcs_link_does_not_starve_the_detectors(rig):
    rig.gcs.stall()
    frames = downlink(FRAMES)
    rig.fc_sends(frames)
    assert rig.gcs.send_entered.is_set()
    wait_for(lambda: len(rig.tapped) == FRAMES, timeout_s=2.0)
    assert (len(rig.tapped), rig.fc.dropped_overflow) == (FRAMES, 0)


def test_a_stalled_gcs_link_does_not_hold_up_a_ground_station_command(rig):
    rig.gcs.stall()
    rig.fc_sends(downlink(CHUNK))
    assert wait_for(rig.gcs.send_entered.is_set)
    cmd = gcs_command()
    rig.gcs.feed(cmd)
    assert wait_for(lambda: cmd in bytes(rig.port.written), timeout_s=2.0)


def test_a_stalled_gcs_link_does_not_hold_up_the_analyser_thread():
    """The analyser thread writes to the GCS link itself (cross-end summary, alerts, status)."""
    r = Rig(mode="advisory")
    r.start()
    m = mav2.MAVLink(None, srcSystem=1, srcComponent=1)
    r.bridge._last_gpi = bytes(m.global_position_int_encode(1000, 1, 1, 1, 1, 0, 0, 0, 0).pack(m))
    r.gcs.stall()
    th = threading.Thread(target=r.bridge.emit_crossend, daemon=True)
    try:
        th.start()
        th.join(timeout=2.0)
        assert not th.is_alive()
    finally:
        r.gcs.gate.set()
        th.join(timeout=DEADLINE_S)
        r.stop()
