"""The started inline bridge with its send queues: what reaches each link, what is counted, and what is withdrawn.

SYNTHETIC: in-memory links, made-up traffic. "Slow" and "stalled" links are fakes whose ``send`` sleeps or blocks;
nothing here measures a radio, a Pi or a vehicle.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Iterator
from types import SimpleNamespace

import pytest
from pymavlink.dialects.v20 import common as mav2

from aegisflight.cli.main import build_parser
from aegisflight.cli.main import main as cli_main
from aegisflight.hal import egress
from aegisflight.hal.egress import EgressLimits, egress_notice
from aegisflight.hal.inline_ips import InlineIpsBridge
from aegisflight.hal.run_archive import BridgeRunArchive
from aegisflight.onboard import _validate_onboard, load_onboard_config
from aegisflight.proxy.transport import split_frames
from aegisflight.sources.mavlink_serial import SerialMavlinkTransport

QUEUE_LOSS = ("dropped_thinned", "dropped_expired", "dropped_full", "dropped_protected", "dropped_heartbeat_cap")


class Link:
    """``send`` can be paced to a byte rate, stalled, made to fail, or made to kill its caller."""

    def __init__(self) -> None:
        self._inbox: list[tuple[int, bytes]] = []
        self._lock = threading.Lock()
        self.sent: list[bytes] = []
        self.gate = threading.Event()
        self.gate.set()
        self.entered = threading.Event()
        self.bytes_per_s: float | None = None
        self.result = True
        self.die = False

    def feed(self, *frames: bytes) -> None:
        with self._lock:
            self._inbox += [(time.monotonic_ns(), f) for f in frames]

    def poll(self) -> list[tuple[int, bytes]]:
        with self._lock:
            out, self._inbox = self._inbox, []
        return out

    def send(self, data: bytes) -> bool:
        self.entered.set()
        if self.die:
            raise SystemExit("the writer thread dies")  # not an Exception: nothing may swallow it
        self.gate.wait()
        if self.bytes_per_s:
            time.sleep(len(data) / self.bytes_per_s)
        if self.result:
            self.sent.append(bytes(data))
        return self.result

    def close(self) -> None:
        self.gate.set()


class Traffic:
    """One sender's frames with a running sequence number, so every frame is unique."""

    def __init__(self, sysid: int, compid: int) -> None:
        self.m = mav2.MAVLink(None, srcSystem=sysid, srcComponent=compid)
        self.i = 0

    def pack(self, build: Callable) -> bytes:
        self.i += 1
        frame = bytes(build(self.m, self.i).pack(self.m))
        self.m.seq = (self.m.seq + 1) % 256
        return frame

    def heartbeat(self) -> bytes:
        return self.pack(lambda m, i: m.heartbeat_encode(2, 12, 0, i, 3))

    def attitude(self) -> bytes:
        return self.pack(lambda m, i: m.attitude_encode(i, 0.1, 0.1, 0.1, 0, 0, 0))

    def gpi(self) -> bytes:
        return self.pack(lambda m, i: m.global_position_int_encode(i, 190000000, 729000000, 1000, 10, 0, 0, 0, 0))

    def command(self) -> bytes:
        return self.pack(lambda m, i: m.command_long_encode(1, 1, mav2.MAV_CMD_REQUEST_MESSAGE, 0, i, 0, 0, 0, 0, 0, 0))


def vehicle() -> Traffic:
    return Traffic(1, 1)


def pilot() -> Traffic:
    return Traffic(255, 190)


def msgid(frame: bytes) -> int:
    return split_frames(frame)[0][0].msgid


def wait_for(cond: Callable[[], bool], timeout_s: float = 5.0) -> bool:
    end = time.monotonic() + timeout_s
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.005)
    return cond()


def settled(bridge: InlineIpsBridge) -> bool:
    return all(w.idle() for w in bridge._writers.values())


def is_subsequence(part: list[bytes], whole: list[bytes]) -> bool:
    it = iter(whole)
    return all(any(x == y for y in it) for x in part)


def quiet_analyser(bridge: InlineIpsBridge) -> None:
    """Keep the analyser thread alive but idle, so a test drives ``analyse_tick`` itself."""
    bridge._analyse_loop = lambda: bridge._stop.wait()  # type: ignore[method-assign]


def make(mode: str = "passive", **kw) -> tuple[InlineIpsBridge, Link, Link]:
    fc, gcs = Link(), Link()
    return InlineIpsBridge(fc, gcs, mode=mode, **kw), fc, gcs


@pytest.fixture
def bridges() -> Iterator[list[InlineIpsBridge]]:
    made: list[InlineIpsBridge] = []
    yield made
    for bridge in made:
        for link in (bridge.fc, bridge.gcs):
            link.gate.set()
        bridge.close()


# -- a link that keeps up ----------------------------------------------------------- #


def test_while_both_links_keep_up_every_frame_is_forwarded_byte_identical_and_in_order(bridges):
    bridge, fc, gcs = make()
    bridges.append(bridge)
    bridge.start()
    v, p = vehicle(), pilot()
    down, up = [], []
    for _ in range(40):  # bursts with many frames of one stream, which a congested queue would thin
        burst = [v.attitude() for _ in range(20)] + [v.heartbeat() for _ in range(6)] + [v.gpi()]
        cmds = [p.command() for _ in range(5)]
        down += burst
        up += cmds
        fc.feed(*burst)
        gcs.feed(*cmds)
        time.sleep(0.01)
    assert wait_for(lambda: len(gcs.sent) == len(down) and len(fc.sent) == len(up))
    assert gcs.sent == down and fc.sent == up
    st = bridge.status()
    for direction, n in (("down", len(down)), ("up", len(up))):
        link = st["egress"][direction]
        assert link["sent"] == n and not any(link[k] for k in QUEUE_LOSS), link
        assert link["age_ms"]["samples"] == n and link["writer_alive"]
    assert st["frames"]["forwarded_down"] == len(down) and st["frames"]["forwarded_up"] == len(up)
    assert st["frames"]["send_failures"] == 0 and st["latency_us"]["samples"] == len(down) + len(up)
    assert egress_notice(st["egress"], {}) is None
    json.dumps(st)
    bridge.close()  # `aegis ips-bridge` and `aegis onboard` report once more after closing
    assert egress_notice(bridge.status()["egress"], {}) is None


def test_status_of_a_bridge_that_was_not_started_has_no_send_queues():
    bridge, fc, gcs = make()
    frame = vehicle().attitude()
    fc.feed(frame)
    bridge.pump_once()
    assert gcs.sent == [frame] and bridge.status()["egress"] == {"down": None, "up": None}
    bridge.close()


# -- an overloaded GCS link ----------------------------------------------------------- #


def test_an_overloaded_gcs_link_loses_only_counted_telemetry_and_the_uplink_is_not_delayed(tmp_path, bridges):
    archive = BridgeRunArchive(tmp_path / "run")
    bridge, fc, gcs = make(archive=archive)
    bridges.append(bridge)
    gcs.bytes_per_s = 3000.0
    bridge.start()
    v, p = vehicle(), pilot()
    down, up, waits = [], [], []
    t0 = time.monotonic()
    step = 0
    while time.monotonic() - t0 < 4.0:  # about 18 kB/s offered to a 3 kB/s link
        burst = [v.attitude() for _ in range(3)] + ([v.gpi()] if step % 5 == 0 else []) + \
                ([v.heartbeat()] if step % 25 == 0 else [])
        down += burst
        fc.feed(*burst)
        if step % 25 == 0:
            cmd = p.command()
            up.append(cmd)
            sent_at = time.monotonic()
            gcs.feed(cmd)
            assert wait_for(lambda c=cmd: c in fc.sent, timeout_s=1.0), "an uplink command was held up or lost"
            waits.append(time.monotonic() - sent_at)
        step += 1
        time.sleep(0.01)
    assert wait_for(lambda: settled(bridge), timeout_s=5.0)
    st = bridge.status()
    bridge.close()
    link = st["egress"]["down"]
    lost = sum(link[k] for k in QUEUE_LOSS)

    assert fc.sent == up and max(waits) < 0.5, max(waits)
    assert is_subsequence(gcs.sent, down), "what is sent is byte-identical and in the original order"
    assert [f for f in gcs.sent if msgid(f) == 0] == [f for f in down if msgid(f) == 0], "every heartbeat arrives"
    assert any(msgid(f) == 33 for f in gcs.sent) and any(msgid(f) == 30 for f in gcs.sent)
    # conservation: every frame the bridge received was written or counted as dropped, once
    assert lost > 0 and st["frames"]["down"] == len(down) == st["frames"]["forwarded_down"] + lost
    assert link["sent"] == len(gcs.sent) and link["queued"] == 0 and st["frames"]["dropped_down"] == 0
    assert sum(link["dropped_by_msgid"].values()) == lost
    assert link["age_ms"]["max"] <= 1500, link["age_ms"]
    assert st["analyser"]["errors"] == 0 and bridge.tap.dropped_overflow == 0

    rows = [json.loads(line) for line in (tmp_path / "run" / "frames_down.jsonl").read_text().splitlines()]
    assert sorted(r["raw"] for r in rows) == sorted(f.hex() for f in down), "one archive row per received frame"
    assert sum("queue_dropped" in r for r in rows) == lost
    assert {r["verdict"] for r in rows} == {"forwarded"}
    assert [r["raw"] for r in rows if "queue_dropped" not in r] == [f.hex() for f in gcs.sent]

    notice = egress_notice(st["egress"], seen := {})
    assert notice and "to the GCS link" in notice and "FC link:" not in notice
    assert egress_notice(st["egress"], seen) is None, "said once, until the count grows"


def test_close_counts_and_archives_everything_it_could_not_send(tmp_path):
    archive = BridgeRunArchive(tmp_path / "run")
    bridge, fc, gcs = make(archive=archive, close_drain_s=0.1)
    gcs.gate.clear()
    bridge.start()
    v = vehicle()
    down = [v.attitude() for _ in range(300)] + [v.command() for _ in range(10)]
    fc.feed(*down)
    assert wait_for(lambda: bridge.frames_down == len(down))
    t0 = time.monotonic()
    bridge.close()  # the GCS write never returns
    assert time.monotonic() - t0 < 6.0
    st = bridge.status()
    link = st["egress"]["down"]
    assert link["discarded_at_close"] > 0 and link["queued"] == 0 and st["frames"]["forwarded_down"] == 0
    assert link["discarded_at_close"] + sum(link[k] for k in QUEUE_LOSS) == len(down)
    rows = [json.loads(line) for line in (tmp_path / "run" / "frames_down.jsonl").read_text().splitlines()]
    assert len(rows) == len(down) and all(r.get("queue_dropped") for r in rows)
    gcs.gate.set()


def test_a_dead_writer_thread_makes_the_bridge_unhealthy(bridges):
    bridge, fc, gcs = make(close_drain_s=0.1)
    bridges.append(bridge)
    bridge.start()
    assert bridge.threads_healthy()
    gcs.die = True
    fc.feed(vehicle().attitude())
    assert wait_for(lambda: not bridge.threads_healthy(), timeout_s=3.0)
    st = bridge.status()["egress"]
    assert not st["down"]["writer_alive"] and st["up"]["writer_alive"]
    notice = egress_notice(st, {})
    assert "writer thread is not running" in notice and "not keeping up" not in notice, "nothing was dropped"


def test_a_link_that_refuses_writes_is_counted_as_send_failures(tmp_path, bridges):
    archive = BridgeRunArchive(tmp_path / "run")
    bridge, fc, gcs = make("advisory", archive=archive)
    bridges.append(bridge)
    quiet_analyser(bridge)
    gcs.result = False
    bridge.start()
    v = vehicle()
    fc.feed(v.attitude(), v.attitude())
    assert wait_for(lambda: bridge.send_failures == 2)
    assert bridge.mgmt.alert("DOS", "HIGH")
    assert wait_for(lambda: bridge.mgmt.send_failures == 1)
    assert bridge.status()["frames"]["forwarded_down"] == 0
    bridge.close()
    actions = [json.loads(line) for line in (tmp_path / "run" / "actions.jsonl").read_text().splitlines()]
    assert [(a["kind"], a["sent"]) for a in actions if a["kind"] == "mgmt"] == [("mgmt", False)]
    rows = [json.loads(line) for line in (tmp_path / "run" / "frames_down.jsonl").read_text().splitlines()]
    assert [r["send_failed"] for r in rows] == [1, 1]


# -- the bridge's own frames ------------------------------------------------------------ #


def test_the_cross_end_summary_describes_only_a_position_that_was_written_to_the_gcs_link(bridges):
    bridge, fc, gcs = make("advisory")
    bridges.append(bridge)
    quiet_analyser(bridge)
    gcs.gate.clear()
    bridge.start()
    gpi = vehicle().gpi()
    fc.feed(gpi)
    assert gcs.entered.wait(2.0)
    assert bridge._last_gpi is None and not bridge.emit_crossend()
    gcs.gate.set()
    assert wait_for(lambda: bridge._last_gpi == gpi)
    assert bridge.emit_crossend()
    assert wait_for(lambda: bridge.crossend_sent == 1)
    assert gcs.sent[0] == gpi and msgid(gcs.sent[1]) == mav2.MAVLINK_MSG_ID_MEMORY_VECT


def counter_frame_rig(tmp_path) -> tuple[InlineIpsBridge, Link, Link, list[bytes], BridgeRunArchive]:
    """ACTIVE_IPS on fake (non-serial) links, with a controller that orders one command and one STATUSTEXT."""
    archive = BridgeRunArchive(tmp_path / "run")
    bridge, fc, gcs = make("active-ips", archive=archive, unsigned_acknowledged=True, gcs_alerts=False,
                           crossend_interval_s=0.0, mgmt_status_interval_s=0.0)
    cmd = Traffic(255, 190).command()
    text = Traffic(1, 192).pack(lambda m, i: m.statustext_encode(4, b"AEGIS: test"))
    assessment = SimpleNamespace(is_alert=False, t=0.0)
    bridge.pipeline = SimpleNamespace(process_tick=lambda tick: assessment, last_frame=object(),
                                      anomaly=SimpleNamespace(bundle=None))
    bridge.controller.step = lambda frame, a: SimpleNamespace(summary="test", counter_frames=[cmd, text], params=None)
    archive.decision = lambda *a, **k: None  # the stand-in assessment is not a ThreatAssessment
    quiet_analyser(bridge)
    return bridge, fc, gcs, [cmd, text], archive


def test_counter_frames_are_written_and_counted_while_active(tmp_path, bridges):
    bridge, fc, gcs, (cmd, text), _ = counter_frame_rig(tmp_path)
    bridges.append(bridge)
    bridge.start()
    bridge.analyse_tick(None)
    assert wait_for(lambda: bridge.counter_frames_sent == 2)
    assert fc.sent == [cmd] and gcs.sent == [text]


def test_leaving_active_ips_withdraws_queued_counter_frames_before_they_reach_the_vehicle(tmp_path, bridges):
    bridge, fc, gcs, (cmd, _text), _ = counter_frame_rig(tmp_path)
    bridges.append(bridge)
    fc.gate.clear()  # the FC link is stuck on an earlier write, so the counter-frame has to wait
    bridge.start()
    earlier = vehicle().heartbeat()
    bridge._writers["up"].put(earlier, 0, (9, 9, 0), egress.PROTECTED, None)
    assert fc.entered.wait(2.0)
    bridge.analyse_tick(None)
    assert bridge.status()["egress"]["up"]["queued"] == 1
    bridge.set_mode("passive")
    assert bridge.status()["egress"]["up"]["queued"] == 0, "withdrawn before the mode change returned"
    fc.gate.set()
    assert wait_for(lambda: settled(bridge))
    time.sleep(0.1)
    assert fc.sent == [earlier] and cmd not in fc.sent and bridge.counter_frames_sent == 0
    assert bridge.status()["egress"]["up"]["purged"] == 1 and bridge.send_failures == 0
    bridge.close()
    actions = [json.loads(line) for line in (tmp_path / "run" / "actions.jsonl").read_text().splitlines()]
    mine = [a for a in actions if a["kind"] == "counter_frame" and a["to"] == "fc"]
    assert [(a["sent"], a["queue_dropped"]) for a in mine] == [(False, "purged")]


def test_a_counter_frame_queued_just_after_leaving_active_ips_is_not_written(tmp_path, bridges):
    """The analyser thread can read the mode, lose the CPU to a mode change, and only then queue its frames."""
    bridge, fc, gcs, (cmd, _text), _ = counter_frame_rig(tmp_path)
    bridges.append(bridge)
    bridge.start()
    send_own = bridge._send_own

    def leave_first(*a, **k):
        if bridge.controller.mode.value == "active-ips":
            bridge.set_mode("passive")
        return send_own(*a, **k)

    bridge._send_own = leave_first  # type: ignore[method-assign]
    bridge.analyse_tick(None)
    assert wait_for(lambda: settled(bridge))
    assert cmd not in fc.sent and bridge.counter_frames_sent == 0


def test_active_ips_is_still_refused_on_a_serial_fc_device():
    fc = SerialMavlinkTransport("COM_NOT_OPENED", serial_factory=lambda: None)
    with pytest.raises(ValueError, match="receive-only"):
        InlineIpsBridge(fc, Link(), mode="active-ips")
    bridge = InlineIpsBridge(fc, Link(), mode="passive")
    with pytest.raises(ValueError, match="receive-only"):
        bridge.set_mode("active-ips")


# -- the send-rate limit ------------------------------------------------------------------ #


def test_the_send_rate_limit_paces_the_gcs_link_only(bridges):
    bridge, fc, gcs = make(gcs_max_bytes_per_s=4000.0)
    bridges.append(bridge)
    bridge.start()
    v, p = vehicle(), pilot()
    cmds = [p.command() for _ in range(100)]
    t0 = time.monotonic()
    gcs.feed(*cmds)
    assert wait_for(lambda: len(fc.sent) == len(cmds), timeout_s=1.0), "the FC link is not paced"
    while time.monotonic() - t0 < 2.0:
        fc.feed(*[v.attitude() for _ in range(10)])
        time.sleep(0.02)
    written = sum(map(len, gcs.sent))
    elapsed = time.monotonic() - t0
    assert 0.6 * 4000 * elapsed <= written <= 4000 * elapsed + 600, (written, elapsed)
    st = bridge.status()["egress"]
    assert st["down"]["max_bytes_per_s"] == 4000.0 and st["up"]["max_bytes_per_s"] is None
    assert st["down"]["dropped_thinned"] > 0


@pytest.mark.parametrize("rate", [0.0, -5.0, float("nan")])
def test_a_bad_send_rate_limit_is_refused(rate):
    with pytest.raises(ValueError, match="rate limit"):
        make(gcs_max_bytes_per_s=rate)


def test_egress_limits_are_validated():
    for kw in ({"max_bytes": 10, "protected_max_bytes": 20}, {"bulk_max_age_s": 0.0}, {"behind_s": 2.0},
               {"heartbeats_per_sender": 0}):
        with pytest.raises(ValueError):
            EgressLimits(**kw)


def test_ips_bridge_command_line_takes_the_rate_limit(capsys):
    args = build_parser().parse_args(["ips-bridge", "--fc-port", "a", "--gcs-port", "b"])
    assert args.gcs_max_bytes_per_s is None
    args = build_parser().parse_args(["ips-bridge", "--fc-port", "a", "--gcs-port", "b",
                                          "--gcs-max-bytes-per-s", "2800"])
    assert args.gcs_max_bytes_per_s == 2800.0
    assert cli_main(["ips-bridge", "--fc-port", "COM_A", "--gcs-port", "COM_B", "--gcs-max-bytes-per-s", "-1"]) == 2
    assert "rate limit" in capsys.readouterr().err


def test_onboard_config_takes_the_rate_limit(tmp_path):
    assert load_onboard_config(None).gcs_max_bytes_per_s is None
    path = tmp_path / "c.yaml"
    path.write_text("topology: inline\ngcs_max_bytes_per_s: 2800\n", encoding="utf-8")
    assert load_onboard_config(path).gcs_max_bytes_per_s == 2800.0


@pytest.mark.parametrize("rate", ["0", "-1", ".nan", ".inf"])
def test_onboard_preflight_refuses_a_bad_rate_limit(tmp_path, rate):
    """Preflight must refuse it, not the bridge after the run directory and the ports have been opened."""
    path = tmp_path / "c.yaml"
    path.write_text(f"topology: inline\ngcs_max_bytes_per_s: {rate}\n", encoding="utf-8")
    cfg = load_onboard_config(path)
    with pytest.raises(ValueError, match="gcs_max_bytes_per_s"):
        _validate_onboard(cfg)
