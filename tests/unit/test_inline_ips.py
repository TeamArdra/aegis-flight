"""Inline IPS (Topology B): policy rules and the bridge, on SYNTHETIC frames and fake transports.

Nothing here opens a port, talks to an autopilot or measures a vehicle. The frames are real MAVLink 2
bytes from pymavlink; the transports are in-memory lists.
"""

from __future__ import annotations

import struct

import pytest
from pymavlink.dialects.v20 import common as mav2

from aegisflight.hal.inline_ips import InlineIpsBridge
from aegisflight.mitigation.inline_policy import (
    FORCE_MAGIC,
    MAV_CMD_COMPONENT_ARM_DISARM,
    MAV_CMD_DO_SET_MODE,
    InlinePolicy,
)
from aegisflight.mitigation.sanitizer import FrameSanitizer
from aegisflight.mitigation.types import DefenseMode
from aegisflight.proxy.hooks import FrameContext
from aegisflight.proxy.transport import split_frames
from aegisflight.sources.mavlink_live import frame_ticks


class Clock:
    def __init__(self) -> None:
        self.t = 100.0

    def __call__(self) -> float:
        return self.t


def _enc(sysid: int, compid: int = 1) -> mav2.MAVLink:
    m = mav2.MAVLink(None, srcSystem=sysid, srcComponent=compid)
    m.robust_parsing = True
    return m


def command_long(sysid: int, command: int, p1: float = 0.0, p2: float = 0.0, comp: int = 190) -> bytes:
    m = _enc(sysid, comp)
    return bytes(m.command_long_encode(1, 1, command, 0, p1, p2, 0, 0, 0, 0, 0).pack(m))


def set_mode(sysid: int) -> bytes:
    m = _enc(sysid, 190)
    return bytes(m.set_mode_encode(1, 1, 4).pack(m))


def rc_override(sysid: int) -> bytes:
    m = _enc(sysid, 190)
    return bytes(m.rc_channels_override_encode(1, 1, 1500, 1500, 1500, 1500, 0, 0, 0, 0).pack(m))


def heartbeat(sysid: int = 1, armed: bool = True) -> bytes:
    m = _enc(sysid, 1)
    base = 0x80 if armed else 0
    return bytes(m.heartbeat_encode(2, 3, base, 4, 4).pack(m))


def gpi(sysid: int = 1, lat: float = 19.0, lon: float = 72.9, rel_alt_m: float = 30.0, vx: float = 5.0) -> bytes:
    m = _enc(sysid, 1)
    return bytes(m.global_position_int_encode(1000, int(lat * 1e7), int(lon * 1e7), int((rel_alt_m + 10) * 1000),
                                              int(rel_alt_m * 1000), int(vx * 100), 0, 0, 0).pack(m))


def ctx(raw: bytes, direction: str, recv_ns: int = 1_000_000_000) -> FrameContext:
    fr = split_frames(raw)[0][0]
    return FrameContext(direction=direction, raw=fr.raw, recv_ns=recv_ns, sysid=fr.sysid,  # type: ignore[arg-type]
                        compid=fr.compid, seq=fr.seq, msgid=fr.msgid, signed=fr.signed)


@pytest.fixture
def policy():
    clock = Clock()
    p = InlinePolicy(FrameSanitizer(), clock=clock)
    p.clock = clock  # type: ignore[attr-defined]
    p.set_enforce(True)
    return p


def up(p: InlinePolicy, raw: bytes) -> list[bytes]:
    return p.up(ctx(raw, "up"))


def down(p: InlinePolicy, raw: bytes) -> list[bytes]:
    return p.down(ctx(raw, "down"))


# --------------------------------------------------------------------------- #
# static uplink rules
# --------------------------------------------------------------------------- #

def test_enforcement_off_forwards_everything_byte_identically():
    p = InlinePolicy(FrameSanitizer(), clock=Clock())
    for raw in (command_long(66, MAV_CMD_DO_SET_MODE, 1, 4), set_mode(66), rc_override(66)):
        assert up(p, raw) == [raw]


def test_untrusted_control_traffic_is_dropped_but_the_pilot_is_not(policy):
    for build in (lambda s: set_mode(s), lambda s: rc_override(s), lambda s: command_long(s, MAV_CMD_DO_SET_MODE, 1, 4)):
        assert up(policy, build(66)) == []          # rogue sysid
        raw = build(255)
        assert up(policy, raw) == [raw]              # the real GCS passes
    assert policy.dropped_untrusted_control == 3


def test_non_sensitive_traffic_from_other_sysids_passes(policy):
    raw = heartbeat(77)
    assert up(policy, raw) == [raw]


def test_plain_disarm_in_flight_is_dropped_for_everyone_but_a_forced_kill_from_the_pilot_passes(policy):
    down(policy, heartbeat(armed=True))
    down(policy, gpi(rel_alt_m=30.0))
    assert policy.in_flight
    plain = command_long(255, MAV_CMD_COMPONENT_ARM_DISARM, 0.0, 0.0)
    assert up(policy, plain) == []
    kill = command_long(255, MAV_CMD_COMPONENT_ARM_DISARM, 0.0, FORCE_MAGIC)
    assert up(policy, kill) == [kill]                # emergency kill switch is never blocked
    assert up(policy, command_long(66, MAV_CMD_COMPONENT_ARM_DISARM, 0.0, FORCE_MAGIC)) == []  # attacker's forced kill


def test_disarm_on_the_ground_passes(policy):
    down(policy, heartbeat(armed=False))
    down(policy, gpi(rel_alt_m=0.0, vx=0.0))
    assert not policy.in_flight
    raw = command_long(255, MAV_CMD_COMPONENT_ARM_DISARM, 0.0, 0.0)
    assert up(policy, raw) == [raw]


def test_identical_sensitive_command_burst_is_dropped_once_per_window(policy):
    raw = command_long(255, MAV_CMD_DO_SET_MODE, 1, 4)
    assert up(policy, raw) == [raw]
    assert up(policy, raw) == []                     # same payload inside cadence_s
    assert up(policy, command_long(255, MAV_CMD_DO_SET_MODE, 1, 5)) != []  # a different command is a different intent
    policy.clock.t += 0.2                            # type: ignore[attr-defined]
    # a byte-identical resend (same seq) is now a replay and stays dropped (memory is count-bounded, not timed); the
    # same intent with a fresh seq is a new frame and passes once the burst window has lapsed
    assert up(policy, raw) == []
    m = _enc(255, 190)
    m.seq = 7
    policy.clock.t += 0.2                            # type: ignore[attr-defined]
    fresh = bytes(m.command_long_encode(1, 1, MAV_CMD_DO_SET_MODE, 0, 1, 4, 0, 0, 0, 0, 0).pack(m))
    assert up(policy, fresh) == [fresh]
    assert policy.dropped_burst == 1


# --------------------------------------------------------------------------- #
# dynamic downlink rules and the stale-analyser fallback
# --------------------------------------------------------------------------- #

def test_quarantine_applies_only_while_fresh_and_never_to_protected_sysids(policy):
    san = policy.sanitizer
    san.configure(active=True, quarantined_sysids={42, 1, 255})
    rogue, vehicle = heartbeat(42), heartbeat(1)
    # not touched yet: transparent
    assert down(policy, rogue) == [rogue]
    policy.touch()
    assert down(policy, rogue) == []
    assert down(policy, vehicle) == [vehicle]        # the vehicle is protected even if listed
    assert up(policy, heartbeat(255)) == [heartbeat(255)]
    policy.clock.t += policy.dynamic_ttl_s + 0.1     # type: ignore[attr-defined]
    assert down(policy, rogue) == [rogue]            # analyser went quiet -> transparent, not stale


def test_gps_rewrite_keeps_a_valid_frame_and_leaves_signed_frames_alone(policy):
    policy.sanitizer.configure(active=True, sanitize_gps=True, lat_offset_deg=0.001, lon_offset_deg=-0.002)
    policy.touch()
    raw = gpi(lat=19.001, lon=72.898)
    (out,) = down(policy, raw)
    assert out != raw and len(out) == 40  # a zero-trimmed frame is re-emitted at its full 28-byte payload
    msg = mav2.MAVLink(None).parse_char(out)
    assert msg is not None and abs(msg.lat / 1e7 - 19.000) < 1e-6 and abs(msg.lon / 1e7 - 72.900) < 1e-6  # CRC valid
    assert policy.rewritten == 1
    signed = bytearray(raw)
    signed[2] |= 1
    signed += bytes(13)
    c = ctx(bytes(signed), "down")
    assert policy.down(c) == [c.raw]                 # a rewrite would break the MAC, so it is left alone


def test_a_rule_that_raises_forwards_the_original(policy, monkeypatch):
    monkeypatch.setattr(policy, "_command_rule", lambda *a, **k: 1 / 0)
    raw = command_long(255, MAV_CMD_DO_SET_MODE, 1, 4)
    assert up(policy, raw) == [raw] and policy.hook_errors == 1


# --------------------------------------------------------------------------- #
# the bridge
# --------------------------------------------------------------------------- #

class FakeLink:
    def __init__(self) -> None:
        self.inbox: list[tuple[int, bytes]] = []
        self.sent: list[bytes] = []

    def feed(self, *frames: bytes, stamp: int = 1_000_000_000) -> None:
        self.inbox.extend((stamp, f) for f in frames)

    def poll(self):
        out, self.inbox = self.inbox, []
        return out

    def send(self, data: bytes) -> bool:
        self.sent.append(bytes(data))
        return True

    def close(self) -> None:
        return None


def make_bridge(mode: str):
    fc, gcs = FakeLink(), FakeLink()
    return InlineIpsBridge(fc, gcs, mode=mode), fc, gcs


@pytest.mark.parametrize("mode", ["passive", "advisory"])
def test_non_active_postures_forward_every_frame_byte_identically(mode):
    b, fc, gcs = make_bridge(mode)
    down_frames = [heartbeat(), gpi(), heartbeat(42)]
    up_frames = [command_long(66, MAV_CMD_DO_SET_MODE, 1, 4), set_mode(66), rc_override(66)]
    fc.feed(*down_frames)
    gcs.feed(*up_frames)
    b.pump_once()
    assert gcs.sent == down_frames and fc.sent == up_frames
    assert b.dropped_up == 0 and b.dropped_down == 0


def test_active_ips_drops_hostile_uplink_before_the_flight_controller_and_the_tap_still_sees_it():
    b, fc, gcs = make_bridge("active-ips")
    pilot = command_long(255, MAV_CMD_DO_SET_MODE, 1, 4)
    hostile = [command_long(66, MAV_CMD_DO_SET_MODE, 1, 9), set_mode(66), rc_override(66)]
    gcs.feed(*hostile, pilot)
    b.pump_once()
    assert fc.sent == [pilot]
    assert b.dropped_up == 3
    seen = [f.raw for _, d in b.tap.poll() for f in split_frames(d)[0]]
    assert seen == [*hostile, pilot]                 # detectors get the originals


def test_benign_traffic_is_never_dropped_in_active_ips():
    b, fc, gcs = make_bridge("active-ips")
    down_frames = [heartbeat(), gpi(), gpi(rel_alt_m=31.0)] * 20
    up_frames = [heartbeat(255), command_long(255, MAV_CMD_DO_SET_MODE, 1, 4)]
    fc.feed(*down_frames)
    gcs.feed(*up_frames)
    b.pump_once()
    assert gcs.sent == down_frames
    assert fc.sent == up_frames
    assert b.dropped_up == b.dropped_down == 0 and b.send_failures == 0


def test_analyser_keeps_policy_fresh_and_a_mode_change_clears_enforcement():
    b, fc, gcs = make_bridge("active-ips")
    frames = [(i * 0.1, f) for i in range(40) for f in (heartbeat(), gpi())]
    for tick in frame_ticks(frames, sample_rate_hz=10.0):
        b.analyse_tick(tick)
    assert b.decisions > 0 and b.policy.dynamic_fresh
    assert fc.sent == []                             # clean flight: no counter-frames
    b.set_mode(DefenseMode.PASSIVE)
    assert b.policy.enforce is False
    raw = set_mode(66)
    gcs.feed(raw)
    b.pump_once()
    assert fc.sent == [raw]                          # back in IDS mode nothing is filtered


def test_statustext_counter_frame_goes_to_the_gcs_and_commands_go_to_the_fc():
    from types import SimpleNamespace

    from aegisflight.mitigation.actuator import MavlinkActuator

    enc = MavlinkActuator(sysid=1, compid=192)
    enc.set_vehicle_dialect(3, 2)  # explicit ArduCopter dialect: no heartbeat => fail-closed (no DO_SET_MODE)
    warn, alt_hold = enc.encode_statustext("AEGIS: GPS unreliable - do not trust position"), enc.encode_set_mode("ALT_HOLD")
    b, fc, gcs = make_bridge("active-ips")
    b.pipeline = SimpleNamespace(process_tick=lambda tick: SimpleNamespace(is_alert=False), last_frame=object())
    b.controller = SimpleNamespace(
        mode=DefenseMode.ACTIVE_IPS,
        step=lambda frame, asmt: SimpleNamespace(counter_frames=[warn, alt_hold], summary=""),
    )
    b.analyse_tick(object())
    assert gcs.sent == [warn] and fc.sent == [alt_hold]
    assert b.counter_frames_sent == 2


def test_status_reports_per_frame_latency():
    b, fc, gcs = make_bridge("active-ips")
    fc.feed(*[gpi() for _ in range(50)])
    b.pump_once()
    st = b.status()
    assert st["latency_us"]["samples"] == 50 and st["latency_us"]["p95"] is not None
    assert st["frames"]["forwarded_down"] == 50 and st["policy"]["enforce"] is True


def test_unframeable_bytes_are_not_forwarded_as_frames():
    b, fc, gcs = make_bridge("active-ips")
    fc.feed(b"\x00\x01\x02garbage")
    assert b.pump_once() == 0 and gcs.sent == []


def test_hook_exception_in_the_bridge_still_forwards(monkeypatch):
    b, fc, gcs = make_bridge("active-ips")
    monkeypatch.setattr(b.policy, "down", lambda c: 1 / 0)
    raw = gpi()
    fc.feed(raw)
    b.pump_once()
    assert gcs.sent == [raw] and b.policy.hook_errors == 1


def test_payload_layout_assumptions():
    # COMMAND_LONG: command id at payload offset 28 (the rules depend on it)
    raw = command_long(255, MAV_CMD_COMPONENT_ARM_DISARM, 0.0, FORCE_MAGIC)
    payload = raw[10:10 + raw[1]] + bytes(40)
    assert struct.unpack_from("<H", payload, 28)[0] == MAV_CMD_COMPONENT_ARM_DISARM
    assert struct.unpack_from("<2f", payload, 0)[1] == FORCE_MAGIC


# --------------------------------------------------------------------------- #
# real transports over loopback sockets (pyserial socket:// virtual ports)
# --------------------------------------------------------------------------- #

def test_bridge_over_real_serial_transports_filters_hostile_uplink_and_passes_the_rest():
    import socket
    import threading
    import time

    from aegisflight.sources.mavlink_serial import SerialMavlinkTransport

    def listener():
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        return s

    fc_srv, gcs_srv = listener(), listener()
    conns: dict[str, socket.socket] = {}

    def accept(name, srv):
        conns[name], _ = srv.accept()

    for name, srv in (("fc", fc_srv), ("gcs", gcs_srv)):
        threading.Thread(target=accept, args=(name, srv), daemon=True).start()
    fc = SerialMavlinkTransport(f"socket://127.0.0.1:{fc_srv.getsockname()[1]}", allow_url=True,
                                accept_unverified_ids=True)
    gcs = SerialMavlinkTransport(f"socket://127.0.0.1:{gcs_srv.getsockname()[1]}", allow_url=True,
                                 accept_unverified_ids=True)
    # the 1 Hz cross-end summary (tests/unit/test_crossend.py covers it) is not under test here: it is sent to the GCS side and
    # can land inside the read window below, between the forwarded telemetry frames; the same holds for the management
    # channel's status MEMORY_VECT and its "AEGIS: blocked ..." STATUSTEXT (this test drops one hostile frame by design)
    bridge = InlineIpsBridge(fc, gcs, mode="active-ips", crossend_interval_s=0, gcs_alerts=False,
                             mgmt_status_interval_s=0)
    fc.start()
    gcs.start()
    bridge.start()
    try:
        deadline = time.monotonic() + 5
        while len(conns) < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert len(conns) == 2
        down_frames = [heartbeat(), gpi(), heartbeat()]
        pilot = command_long(255, MAV_CMD_DO_SET_MODE, 1, 4)
        hostile = command_long(66, MAV_CMD_DO_SET_MODE, 1, 9)
        conns["fc"].sendall(b"".join(down_frames))
        conns["gcs"].sendall(hostile + pilot)

        def read_all(sock, want, timeout=5.0):
            sock.settimeout(0.2)
            buf = b""
            end = time.monotonic() + timeout
            while len(buf) < want and time.monotonic() < end:
                try:
                    buf += sock.recv(4096)
                except TimeoutError:
                    pass
            return buf

        got_gcs = read_all(conns["gcs"], sum(map(len, down_frames)))
        got_fc = read_all(conns["fc"], len(pilot))
        # negative check without the clock: wait until the bridge has handled BOTH uplink frames (an event), then drain the
        # socket until it has been quiet for a moment, so a wrongly forwarded hostile frame would be in got_fc
        wait_end = time.monotonic() + 5
        while bridge.frames_up < 2 and time.monotonic() < wait_end:
            time.sleep(0.01)
        assert bridge.frames_up == 2
        conns["fc"].settimeout(0.2)
        drain_end = time.monotonic() + 2
        while time.monotonic() < drain_end:
            try:
                chunk = conns["fc"].recv(4096)
            except TimeoutError:
                break
            if not chunk:
                break
            got_fc += chunk
        assert got_gcs == b"".join(down_frames)
        assert got_fc == pilot                       # the hostile command never reached the flight controller
        assert bridge.dropped_up == 1 and bridge.status()["latency_us"]["samples"] >= 5
    finally:
        bridge.close()
        for c in conns.values():
            c.close()
        fc_srv.close()
        gcs_srv.close()


def test_bridge_sysid_matches_vehicle_on_alarm_crossend_and_mgmt():
    fc, gcs = FakeLink(), FakeLink()
    b = InlineIpsBridge(
        fc,
        gcs,
        mode="advisory",
        vehicle_sysids=(3,),
        mgmt_enable=True,
        mgmt_status_interval_s=0.0,
        crossend_interval_s=1.0,
        alert_min_interval_s=0.0,
    )
    assert b._bridge_sysid == 3
    # Alarm encoder STATUSTEXT matches vehicle sysid 3
    alarm_frames = split_frames(b._alarm_enc.encode_statustext("AEGIS: test alarm"))[0]
    assert len(alarm_frames) == 1 and alarm_frames[0].sysid == 3

    # Cross-end MEMORY_VECT and management STATUSTEXT/MEMORY_VECT match vehicle sysid 3
    b._last_gpi = gpi(sysid=3)
    b._crossend_next_ns = 0
    assert b.emit_crossend() is True
    assert b.mgmt._send_status() is True
    b.mgmt.alert("GPS_SPOOFING", "HIGH", 99)

    frames = [fr for chunk in gcs.sent for fr in split_frames(chunk)[0]]
    assert len(frames) >= 3
    assert all(fr.sysid == 3 for fr in frames)


def test_status_display_state_and_mitigation_active_across_postures():
    from aegisflight.mitigation.types import MitigationState

    expected = {
        "passive": ("NOMINAL", "INTRUSION_DETECTED", "SUSTAINED_INTRUSION", "PILOT_TAKEOVER_REQUIRED", False),
        "advisory": ("NOMINAL", "ADVISORY_ALERTING", "HOLD_RECOMMENDED", "PILOT_TAKEOVER_REQUIRED", False),
        "active-ips": ("NOMINAL", "AUTO_MITIGATING", "SAFE_HOLD", "GCS_TAKEOVER", True),
    }
    for mode, (nom, auto, hold, takeover, active_expected) in expected.items():
        b, _, _ = make_bridge(mode)
        b.controller.state = MitigationState.NOMINAL
        st = b.status()
        assert st["display_state"] == nom
        assert st["mitigation_active"] is False

        for mstate, label in (
            (MitigationState.AUTO_MITIGATING, auto),
            (MitigationState.SAFE_HOLD, hold),
            (MitigationState.GCS_TAKEOVER, takeover),
        ):
            b.controller.state = mstate
            st = b.status()
            assert st["state"] == mstate.value
            assert st["display_state"] == label
            assert st["mitigation_active"] is active_expected


def test_px4_extra_crc_verifies_end_to_end_in_bridge_and_cli_default():
    import time

    from aegisflight.cli.main import build_parser
    from aegisflight.sources.mavlink_live import PX4_SITL_EXTRA_CRC
    from aegisflight.sources.mavlink_serial import MavlinkStreamFramer, _crc_x25

    parser = build_parser()
    args = parser.parse_args(["ips-bridge", "--fc-port", "socket://127.0.0.1:1", "--gcs-port", "socket://127.0.0.1:2"])
    assert args.extra_crc == "px4"

    # Build a synthetic MAVLink 2 frame for PX4 ESC_STATUS (msgid 291, outside common dialect).
    msgid = 291
    extra = PX4_SITL_EXTRA_CRC[msgid]
    payload = b"\x00" * 16
    hdr = bytes([0xFD, len(payload), 0, 0, 1, 1, 1, msgid & 0xFF, (msgid >> 8) & 0xFF, (msgid >> 16) & 0xFF])
    crc = _crc_x25(bytes((extra,)), _crc_x25(hdr[1:] + payload))
    raw_px4 = hdr + payload + bytes((crc & 0xFF, (crc >> 8) & 0xFF))

    framer = MavlinkStreamFramer(extra_crc=PX4_SITL_EXTRA_CRC)
    assert framer.feed(raw_px4) == [raw_px4]
    assert framer.crc_rejects == 0
    assert framer.unverifiable_rejects == 0

    b = InlineIpsBridge(FakeLink(), FakeLink(), mode="passive", extra_crc=PX4_SITL_EXTRA_CRC)
    b.start()
    try:
        b.fc.feed(heartbeat(), raw_px4)
        deadline = time.monotonic() + 3.0
        while (b.forwarded_down < 2 or b._source is None or b._source.stats["frames_received"] < 2) and time.monotonic() < deadline:
            time.sleep(0.02)
        assert b.forwarded_down == 2
        assert b._source is not None
        st = b._source.stats
        assert st["frames_received"] == 2
        assert st["bad_frames"] == 0
        assert st["unverified_frames"] == 0
    finally:
        b.close()


def test_hardware_active_ips_refuses_fc_write_even_through_egress_guard():
    import time
    from functools import partial

    class HardwarePortFake(FakeLink):
        port = "COM7"

    with pytest.raises(ValueError, match="receive-only"):
        InlineIpsBridge(HardwarePortFake(), FakeLink(), mode="active-ips", allow_active_on_hardware=False)

    fc, gcs = HardwarePortFake(), FakeLink()
    # Even if controller mode were mutated after passive start without allow_active_on_hardware,
    # _ips_may_write_fc() + the EgressWriter guard refuse writes to the physical FC port.
    b = InlineIpsBridge(fc, gcs, mode="passive", allow_active_on_hardware=False)
    b.controller.mode = DefenseMode.ACTIVE_IPS
    epoch = b._counter_frame_epoch
    assert b._counter_frame_allowed(epoch, to_fc=True) is False
    assert b._counter_frame_allowed(epoch, to_fc=False) is True

    b.start()
    try:
        done_outcomes: list[str] = []
        raw_cmd = command_long(1, MAV_CMD_DO_SET_MODE, 1, 4)
        b._send_own(
            "up",
            raw_cmd,
            done_outcomes.append,
            guard=partial(b._counter_frame_allowed, epoch, to_fc=True),
            purgeable=True,
        )
        deadline = time.monotonic() + 2.0
        while not done_outcomes and time.monotonic() < deadline:
            time.sleep(0.01)
        assert done_outcomes == ["purged"]
        assert fc.sent == []
    finally:
        b.close()


def test_sidetap_status_exposes_display_state_and_inline_guard_reports_purged():
    from functools import partial

    from aegisflight.hal.side_tap import SideTapRunner
    from aegisflight.mitigation.types import MitigationState

    st_runner = SideTapRunner(FakeLink())
    st_runner.controller.state = MitigationState.AUTO_MITIGATING
    st = st_runner.status()
    assert st["state"] == "AUTO_MITIGATING"
    assert st["display_state"] == "INTRUSION_DETECTED"
    assert st["mitigation_active"] is False

    class HardwarePortFake(FakeLink):
        port = "COM7"

    b = InlineIpsBridge(HardwarePortFake(), FakeLink(), mode="passive", allow_active_on_hardware=False)
    b.controller.mode = DefenseMode.ACTIVE_IPS
    outcomes: list[str] = []
    ok = b._send_own(
        "up",
        command_long(1, MAV_CMD_DO_SET_MODE, 1, 4),
        outcomes.append,
        guard=partial(b._counter_frame_allowed, b._counter_frame_epoch, to_fc=True),
        purgeable=True,
    )
    assert ok is False
    assert outcomes == ["purged"]
    assert b.send_failures == 0


def test_onboard_hardware_active_ips_requires_opt_in_and_signing_key(tmp_path):
    from aegisflight.onboard import OnboardConfig, _validate_onboard

    key_file = tmp_path / "signing.key"
    key_file.write_text("00" * 32 + "\n", encoding="utf-8")

    # Default closed on serial port even with a signing key
    cfg_default = OnboardConfig(
        topology="inline",
        fc_port="/dev/ttyACM0",
        gcs_port="/dev/ttyUSB0",
        defense_mode="active-ips",
        signing_key_file=str(key_file),
    )
    with pytest.raises(ValueError, match="receive-only"):
        _validate_onboard(cfg_default)

    # Opt-in without signing key is refused
    cfg_nokey = OnboardConfig(
        topology="inline",
        fc_port="/dev/ttyACM0",
        gcs_port="/dev/ttyUSB0",
        defense_mode="active-ips",
        allow_hardware_active_ips=True,
        allow_unsigned=True,
    )
    with pytest.raises(ValueError, match="signing_key_file"):
        _validate_onboard(cfg_nokey)

    # Explicit opt-in WITH signing key passes validation
    cfg_ok = OnboardConfig(
        topology="inline",
        fc_port="/dev/ttyACM0",
        gcs_port="/dev/ttyUSB0",
        defense_mode="active-ips",
        allow_hardware_active_ips=True,
        signing_key_file=str(key_file),
    )
    key, _, _, _ = _validate_onboard(cfg_ok)
    assert key == bytes(32)


def test_onboard_hardware_active_ips_refuses_signing_permissive_and_passive_bypass(tmp_path):
    """C3 regression: signing_permissive alone and passive-start bypass must both be refused."""
    from aegisflight.onboard import OnboardConfig, _validate_onboard

    key_file = tmp_path / "signing.key"
    key_file.write_text("11" * 32 + "\n", encoding="utf-8")

    # signing_permissive alone (without allow_unsigned) must be refused on hardware active-ips
    cfg_perm = OnboardConfig(
        topology="inline",
        fc_port="/dev/ttyACM0",
        gcs_port="/dev/ttyUSB0",
        defense_mode="active-ips",
        allow_hardware_active_ips=True,
        signing_key_file=str(key_file),
        signing_permissive=True,
    )
    with pytest.raises(ValueError, match="signing_permissive"):
        _validate_onboard(cfg_perm)

    # Even when starting in passive, allow_hardware_active_ips + signing_permissive must be refused
    cfg_passive_perm = OnboardConfig(
        topology="inline",
        fc_port="/dev/ttyACM0",
        gcs_port="/dev/ttyUSB0",
        defense_mode="passive",
        allow_hardware_active_ips=True,
        signing_key_file=str(key_file),
        signing_permissive=True,
    )
    with pytest.raises(ValueError, match="signing_permissive"):
        _validate_onboard(cfg_passive_perm)

    # Runtime set_mode(ACTIVE_IPS) on a serial FC must refuse when policy allows unsigned trusted frames
    fc, gcs = FakeLink(), FakeLink()
    fc.port = "/dev/ttyACM0"
    gcs.port = "/dev/ttyUSB0"
    b = InlineIpsBridge(
        fc,
        gcs,
        mode=DefenseMode.PASSIVE,
        secret_key=bytes(32),
        allow_unsigned_from_trusted=True,
        allow_active_on_hardware=True,
    )
    try:
        with pytest.raises(ValueError, match="allow_unsigned_from_trusted"):
            b.set_mode(DefenseMode.ACTIVE_IPS)
    finally:
        b.close()
