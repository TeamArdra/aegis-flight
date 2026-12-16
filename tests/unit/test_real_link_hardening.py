"""Real-link false-alarm and safe-actuation regressions (SYNTHETIC hand-built frames, nothing opens a port)."""

from __future__ import annotations

from aegisflight.config import load_config
from aegisflight.core.enums import AttackType, Severity
from aegisflight.core.types import TelemetrySnapshot, ThreatAssessment
from aegisflight.detectors.physics import PhysicsDetector
from aegisflight.detectors.protocol import ProtocolDetector
from aegisflight.features.extractor import FeatureFrame
from aegisflight.mitigation.controller import MitigationController
from aegisflight.mitigation.types import DefenseMode, MitigationState

_PROTO = load_config().detector["protocol"]
_PHYS = load_config().detector["physics"]


def _snap(t: float, mode: str | None = "LOITER") -> TelemetrySnapshot:
    return TelemetrySnapshot(t=t, lat=18.92, lon=72.83, alt_msl=25.0, rel_alt=25.0, vx=0.0, vy=5.0, vz=0.0,
                             groundspeed=5.0, roll=0.0, pitch=0.0, yaw=0.0, heading=90.0, flight_mode=mode,
                             armed=True, battery_remaining=90.0)


def _frame(t: float, rate: float = 10.0, mode: str | None = "LOITER", **kw) -> FeatureFrame:
    return FeatureFrame(autopilot_id=3, mav_type=2, t=t, snapshot=_snap(t, mode), gps_seen=True, gps_raw_seen=True, heartbeat_seen=True,
                        heartbeat_age_s=0.1, gps_age_s=0.1, msg_rate_hz=rate, **kw)


def _asmt(t: float, attack: AttackType) -> ThreatAssessment:
    return ThreatAssessment(t=t, wall_time=t, threat=True, threat_score=0.9, severity=Severity.CRITICAL,
                            attack_type=attack, confidence=0.9, evidence=[], detector_scores={},
                            contributing_detectors=[], integrity_status=None, latency_ms=1.0, is_alert=True)


def _run(det: ProtocolDetector, rates: list[float], t0: float = 0.0, dt: float = 0.2):
    return [det.process(_frame(t0 + i * dt, r)) for i, r in enumerate(rates)]


# ---- 1. rate baseline ----
def test_baseline_learned_then_no_alarm_but_burst_alarms():
    det = ProtocolDetector({**_PROTO, "auto_rate_baseline": True, "rate_learn_s": 20.0})
    learn = _run(det, [140.0] * 105)  # 21 s
    assert all(r.score == 0.0 for r in learn)
    assert any("learning link message-rate baseline" in e for e in learn[1].evidence)
    steady = _run(det, [145.0] * 20, t0=21.0)
    assert all(r.score == 0.0 for r in steady)
    burst = det.process(_frame(30.0, 600.0))
    assert burst.triggered and burst.attack_votes.get(AttackType.DOS, 0.0) >= 0.6


def test_baseline_relearned_after_a_gcs_connects_late_and_a_hard_flood_still_alarms():
    """SITL finding: a monitor started before the GCS asked for its streams learned ~5 msg/s, then 140 msg/s alarmed all flight."""
    det = ProtocolDetector({**_PROTO, "auto_rate_baseline": True, "rate_learn_s": 20.0, "rate_relearn_s": 30.0})
    _run(det, [5.0] * 105)                                   # 21 s of heartbeat-only traffic, learned ~28 floor
    plateau = _run(det, [140.0] * 200, t0=21.0)              # streams requested: 40 s plateau
    assert any(r.triggered for r in plateau[:50])            # alarms while it is still unexplained...
    assert all(r.score == 0.0 for r in plateau[-20:])        # ...and stops after the plateau is adopted
    assert any("re-learned" in e for r in plateau[-20:] for e in r.evidence) or det.nominal_rate >= 130.0
    flood = det.process(_frame(70.0, _PROTO["max_msg_rate_hz"] + 50.0))
    assert flood.triggered and flood.attack_votes.get(AttackType.DOS, 0.0) == 1.0   # the hard limit is never relaxed


def test_unstable_burst_is_not_adopted_as_the_new_normal():
    det = ProtocolDetector({**_PROTO, "auto_rate_baseline": True, "rate_learn_s": 20.0, "rate_relearn_s": 30.0})
    _run(det, [5.0] * 105)
    wobble = _run(det, [100.0, 300.0] * 100, t0=21.0)        # 100..300 msg/s: max > 2 x min
    assert det.nominal_rate < 100.0 and any(r.triggered for r in wobble[-20:])


def test_step_inside_the_learning_window_is_learned_from_the_final_plateau():
    """Pi finding: a GCS that asked for its streams 12 s into the window made the learner reject the step as a flood."""
    det = ProtocolDetector({**_PROTO, "auto_rate_baseline": True, "rate_learn_s": 20.0})
    _run(det, [1.0] * 60 + [135.0] * 45)                    # 12 s heartbeat-only, then 9 s at 135 msg/s
    after = _run(det, [136.0] * 40, t0=21.0)
    assert all(r.score == 0.0 for r in after)               # no false DoS alarms once the window closes
    assert det.nominal_rate >= 130.0 and det.max_rate >= 4.0 * 130.0   # same rule as an ordinary learned baseline
    flood = det.process(_frame(40.0, det.max_rate + 50.0))
    assert flood.triggered and flood.attack_votes.get(AttackType.DOS, 0.0) == 1.0


def test_step_in_the_last_seconds_of_the_window_gets_one_more_window_to_settle():
    """Pi finding (second run): the GCS connected ~3 s before the window closed, so the final seconds were a ramp."""
    det = ProtocolDetector({**_PROTO, "auto_rate_baseline": True, "rate_learn_s": 20.0})
    _run(det, [1.0] * 85 + [40.0, 90.0, 120.0, 128.0, 130.0] + [130.0] * 15)          # window closes mid-ramp
    after = _run(det, [131.0] * 140, t0=22.0)                                             # extended window, then flight
    assert all(r.score == 0.0 for r in after)
    assert det.nominal_rate >= 125.0 and "learned" in (det._learn_note or "")


def test_unstable_tail_in_the_learning_window_is_still_rejected():
    det = ProtocolDetector({**_PROTO, "auto_rate_baseline": True, "rate_learn_s": 20.0})
    _run(det, [1.0] * 60 + [100.0 + 10.0 * i for i in range(120)])                        # keeps climbing past the hard limit
    assert det.nominal_rate == _PROTO["nominal_msg_rate_hz"] and "rejected" in (det._learn_note or "")


def test_flood_during_learning_is_rejected():
    det = ProtocolDetector({**_PROTO, "auto_rate_baseline": True})
    rates = [30.0] * 50 + [900.0] * 55
    _run(det, rates)
    after = det.process(_frame(21.0, 900.0))
    assert after.triggered
    assert any("learning rejected" in e for e in after.evidence)
    assert det.max_rate == _PROTO["max_msg_rate_hz"]


def test_disabled_by_default_keeps_stage1_behaviour():
    det = ProtocolDetector(dict(_PROTO))
    assert det.auto_rate_baseline is False
    r = det.process(_frame(0.0, 140.0))
    assert r.triggered and any("message-rate spike" in e for e in r.evidence)
    assert not any("learning" in e for e in r.evidence)


def test_slow_mission_upload_dip_during_learning_extends_and_avoids_rate_spike():
    """ArduPilot slows telemetry 4x during a slow mission upload; learning extends once to settle on normal rate."""
    det = ProtocolDetector({**_PROTO, "auto_rate_baseline": True, "rate_learn_s": 20.0})
    # 5 s startup (15 Hz) + 4 s normal (130 Hz) + 12 s slow mission upload (35 Hz) + 25 s normal (130 Hz)
    rates = [15.0] * 25 + [130.0] * 20 + [35.0] * 60 + [130.0] * 125
    res = _run(det, rates)
    assert all(r.score == 0.0 for r in res)
    assert det.nominal_rate >= 120.0


def test_plateau_relearn_survives_single_shallow_dips_without_resetting():
    det = ProtocolDetector({**_PROTO, "auto_rate_baseline": True, "rate_learn_s": 20.0, "rate_relearn_s": 30.0})
    _run(det, [10.0] * 105)  # learns ~28 floor -> spike ~84
    # 130 Hz plateau with a single shallow dip to 80 Hz every 15 ticks (3 s)
    rates = [80.0 if i % 15 == 10 else 130.0 for i in range(180)]
    res = _run(det, rates, t0=21.0)
    assert det.nominal_rate >= 120.0
    assert all(r.score == 0.0 for r in res[-15:])


def test_flood_during_mission_upload_or_slow_ramp_is_never_learned():
    # Flood during a dip in the learning window must be rejected
    det = ProtocolDetector({**_PROTO, "auto_rate_baseline": True, "rate_learn_s": 20.0})
    rates = [35.0] * 50 + [500.0] * 60
    _run(det, rates)
    after = det.process(_frame(25.0, 500.0))
    assert after.triggered and det.max_rate == _PROTO["max_msg_rate_hz"]

    # Slow ramp climbing past hard limit must still alarm and never relax hard limit
    det2 = ProtocolDetector({**_PROTO, "auto_rate_baseline": True, "rate_learn_s": 20.0, "rate_relearn_s": 30.0})
    _run(det2, [30.0] * 105)
    ramp_rates = [30.0 + 2.5 * i for i in range(200)]  # climbs 30 -> 527.5 Hz
    res2 = _run(det2, ramp_rates, t0=21.0)
    assert any(r.triggered and r.attack_votes.get(AttackType.DOS, 0.0) == 1.0 for r in res2[-20:])
    assert det2.max_rate == _PROTO["max_msg_rate_hz"]


# ---- 2. yaw/course ----
def test_yaw_course_switch():
    kw = {"yaw_course_diff_deg": 120.0}
    on = PhysicsDetector(dict(_PHYS))
    off = PhysicsDetector({**_PHYS, "yaw_course_enabled": False})
    for i in range(3):
        a = on.process(_frame(i * 0.2, **kw))
        b = off.process(_frame(i * 0.2, **kw))
    assert any("heading/course" in e for e in a.evidence) and a.score > 0
    assert not any("heading/course" in e for e in b.evidence) and b.score == 0.0


# ---- 3. restore frame ----
def _step_flip(mode_now: str | None):
    c = MitigationController(mode=DefenseMode.ACTIVE_IPS)
    for i in range(5):
        c.step(_frame(i * 0.2, mode="LOITER"), _benign(i * 0.2))
    sent = []
    for i in range(5, 15):
        t = i * 0.2
        sent += c.step(_frame(t, mode=mode_now), _asmt(t, AttackType.COMMAND_INJECTION)).counter_frames
    return sent


def _benign(t: float) -> ThreatAssessment:
    return ThreatAssessment(t=t, wall_time=t, threat=False, threat_score=0.0, severity=Severity.NORMAL,
                            attack_type=AttackType.BENIGN, confidence=0.0, evidence=[], detector_scores={},
                            contributing_detectors=[], integrity_status=None, latency_ms=1.0, is_alert=False)


def test_no_restore_when_mode_unchanged_but_restore_when_changed():
    assert _step_flip("LOITER") == []
    assert _step_flip("STABILIZE") != []


# ---- 4. no ALT_HOLD / rate limit from rate or telemetry alarms ----
def test_no_alt_hold_from_dos_or_telemetry_episode_and_rate_limit_needs_three_ticks():
    for attack in (AttackType.DOS, AttackType.TELEMETRY_MANIPULATION, AttackType.MAVLINK_ANOMALY):
        c = MitigationController(mode=DefenseMode.ACTIVE_IPS)
        for i in range(5):
            c.step(_frame(i * 0.2), _benign(i * 0.2))
        sent = []
        for i in range(5, 200):
            t = i * 0.2
            sent += c.step(_frame(t, rate=700.0), _asmt(t, attack)).counter_frames
        assert c.state == MitigationState.SAFE_HOLD
        assert not any(k == "SET_MODE_ALT_HOLD" for k in c._last_cmd_t), attack
        assert not sent or attack == AttackType.DOS  # nothing but (possibly) non-mode frames
    c = MitigationController(mode=DefenseMode.ACTIVE_IPS)
    flags = []
    for i in range(4):
        t = i * 0.2
        c.step(_frame(t, rate=700.0), _asmt(t, AttackType.DOS))
        flags.append(c.sanitizer.rate_limit_active)
    assert flags[:2] == [False, False] and flags[-1] is True


def test_auto_baseline_is_really_enabled_for_live_sources_and_not_for_sim(tmp_path):
    """SITL finding: the key defaulted to an explicit False, so setdefault never enabled it on a live link."""
    from aegisflight.backend.engine import LiveEngine
    from aegisflight.backend.sources import SourceSpec
    from aegisflight.hal.inline_ips import InlineIpsBridge

    sim = LiveEngine(spec=SourceSpec(), db_path=str(tmp_path / "s.sqlite"))
    live = LiveEngine(spec=SourceSpec(kind="serial", port="COM7"), db_path=str(tmp_path / "l.sqlite"))
    try:
        assert sim.pipeline.protocol.auto_rate_baseline is False
        assert live.pipeline.protocol.auto_rate_baseline is True
    finally:
        sim.store.close()
        live.store.close()

    class _Link:
        def poll(self):
            return []

        def send(self, d):
            return True

        def close(self):
            pass

    b = InlineIpsBridge(_Link(), _Link(), mode="passive")
    assert b.pipeline.protocol.auto_rate_baseline is True
    forced = load_config()
    forced.detector["protocol"]["auto_rate_baseline"] = False
    assert InlineIpsBridge(_Link(), _Link(), cfg=forced, mode="passive").pipeline.protocol.auto_rate_baseline is False


def test_protocol_catches_heartbeat_flood_starvation_and_bad_crc_burst():
    from aegisflight.core.enums import AttackType
    from aegisflight.detectors.protocol import ProtocolDetector

    # 1. Boot-time heartbeat flood (> 60 Hz) caught even during auto_rate_baseline learning
    pd = ProtocolDetector({"auto_rate_baseline": True, "rate_learn_s": 20.0, "expected_sysids": [1]})
    r_hb = pd.process(FeatureFrame(t=2.0, snapshot=TelemetrySnapshot(t=2.0), msg_rate_hz=200.0, heartbeat_seen=True, heartbeat_age_s=0.01, heartbeat_rate_hz=120.0))
    assert r_hb.score >= 0.8 and AttackType.DOS in r_hb.attack_votes

    # 2. Stream starvation (suspension DoS) after learning a 100 Hz baseline
    pd2 = ProtocolDetector({"auto_rate_baseline": True, "rate_learn_s": 5.0, "expected_sysids": [1]})
    for k in range(30):
        t = k * 0.2
        pd2.process(FeatureFrame(t=t, snapshot=TelemetrySnapshot(t=t), msg_rate_hz=100.0, heartbeat_seen=True, heartbeat_age_s=0.1, heartbeat_rate_hz=1.0))
    assert pd2._learn_done is True
    last = None
    for k in range(25):
        t = 6.0 + k * 0.2
        last = pd2.process(FeatureFrame(t=t, snapshot=TelemetrySnapshot(t=t), msg_rate_hz=5.0, heartbeat_seen=True, heartbeat_age_s=0.2, heartbeat_rate_hz=1.0))
    assert last is not None and last.score >= 0.75 and any("starved" in e for e in last.evidence)

    # 3. Bad-CRC / BAD_DATA burst (>= 5/s)
    r_bad = pd2.process(FeatureFrame(t=20.0, snapshot=TelemetrySnapshot(t=20.0), msg_rate_hz=100.0, heartbeat_seen=True, heartbeat_age_s=0.1, bad_frame_rate_hz=12.0))
    assert r_bad.score >= 0.75 and AttackType.MAVLINK_ANOMALY in r_bad.attack_votes


def test_fusion_ml_persistence_gate_suppresses_brief_spike_and_escalates_sustained():
    from aegisflight.core.enums import AttackType, DetectorName, IntegrityStatus
    from aegisflight.core.types import DetectorResult
    from aegisflight.fusion.engine import FusionEngine

    fe = FusionEngine({
        "weights": {"physics_consistency": 0.38, "protocol_rule": 0.24, "firmware_integrity": 0.20, "ml_anomaly": 0.18},
        "threat_threshold": 0.45,
        "ml_require_corroboration": True,
        "ml_persist_ticks": 5,
        "ml_persist_score": 0.85,
    })
    lone = [
        DetectorResult(DetectorName.PROTOCOL, 0.0, {}, []),
        DetectorResult(DetectorName.PHYSICS, 0.0, {}, []),
        DetectorResult(DetectorName.INTEGRITY, 0.0, {}, []),
        DetectorResult(DetectorName.ANOMALY, 0.98, {AttackType.GPS_SPOOFING: 0.98}, ["sustained ML"]),
    ]
    # First 4 ticks: suppressed below threat_threshold
    for i in range(4):
        a = fe.fuse(10.0 + i * 0.2, 10.0 + i * 0.2, lone, IntegrityStatus.UNKNOWN)
        assert not a.is_alert and a.threat_score < 0.45
    # 5th consecutive tick: escalates!
    a5 = fe.fuse(10.8, 10.8, lone, IntegrityStatus.UNKNOWN)
    assert a5.is_alert and a5.threat_score >= 0.45


# ---- 5. C2, H2, M3, M4 live-IPS & real-link hardening regressions ----
def test_c2_injected_land_or_rtl_does_not_trigger_pilot_rc_override():
    """C2: an injected mode change to LAND/RTL during COMMAND_INJECTION must not disable IPS."""
    from aegisflight.features.extractor import CommandEvent

    c = MitigationController(mode=DefenseMode.ACTIVE_IPS)
    for i in range(5):
        c.step(_frame(i * 0.2, mode="AUTO"), _benign(i * 0.2))

    # Tick 1 of attack: injected SET_MODE -> RTL moves controller into AUTO_MITIGATING
    rogue_cmd = CommandEvent(recv_time=1.0, sysid=99, compid=1, command=176, params=(1.0, 6.0))
    c.step(_frame(1.0, mode="RTL", commands_recent=[rogue_cmd]), _asmt(1.0, AttackType.COMMAND_INJECTION))
    assert c.state == MitigationState.AUTO_MITIGATING

    # Tick 2 of attack: a second injected mode change to LAND while already AUTO_MITIGATING
    rogue_land = CommandEvent(recv_time=2.2, sysid=99, compid=1, command=21, params=())
    act = c.step(_frame(2.2, mode="LAND", commands_recent=[rogue_land]), _asmt(2.2, AttackType.COMMAND_INJECTION))
    assert c.state != MitigationState.GCS_TAKEOVER
    assert not any(a["tag"] == "PILOT_RC_OVERRIDE" for a in c.action_history)
    assert act.counter_frames  # IPS still dispatches RESTORE counter-command


def test_h2_pilot_rc_override_recognizes_loiter_and_sub_threshold_ticks():
    """H2: pilot flipping RC SwC to LOITER (including on a sub-threshold tick) cancels IPS."""
    c = MitigationController(mode=DefenseMode.ACTIVE_IPS)
    for i in range(5):
        c.step(_frame(i * 0.2, mode="AUTO"), _benign(i * 0.2))

    # Enter AUTO_MITIGATING under GPS spoofing
    c.step(_frame(1.0, mode="AUTO"), _asmt(1.0, AttackType.GPS_SPOOFING))
    c.step(_frame(1.2, mode="AUTO"), _asmt(1.2, AttackType.GPS_SPOOFING))
    assert c.state == MitigationState.AUTO_MITIGATING

    # Pilot flips SwC to LOITER on a sub-threshold WATCH tick (is_threat=False)
    watch = ThreatAssessment(
        t=1.4, wall_time=1.4, threat=False, threat_score=0.25, severity=Severity.WATCH,
        attack_type=AttackType.GPS_SPOOFING, confidence=0.25, evidence=[], detector_scores={},
        contributing_detectors=[], integrity_status=None, latency_ms=1.0, is_alert=False,
    )
    c.step(_frame(1.4, mode="LOITER"), watch)
    assert c.state == MitigationState.GCS_TAKEOVER
    assert any(a["tag"] == "PILOT_RC_OVERRIDE" for a in c.action_history)


def test_m3_stream_starvation_suppressed_during_param_or_mission_transfer_and_catches_zero_rate():
    """M3: param/mission transfers suppress starvation; 0 msg/s with live heartbeat still catches suspension."""
    pd = ProtocolDetector({"auto_rate_baseline": True, "rate_learn_s": 5.0, "expected_sysids": [1]})
    for k in range(30):
        t = k * 0.2
        pd.process(FeatureFrame(t=t, snapshot=TelemetrySnapshot(t=t), msg_rate_hz=100.0, heartbeat_seen=True, heartbeat_age_s=0.1))
    assert pd._learn_done is True

    # Low rate during PARAM_VALUE transfer must NOT trigger starvation
    for k in range(25):
        t = 6.0 + k * 0.2
        pd.observe_signing_context(source_msgs={(1, 1): {"PARAM_VALUE", "HEARTBEAT"}})
        r = pd.process(FeatureFrame(t=t, snapshot=TelemetrySnapshot(t=t), msg_rate_hz=5.0, heartbeat_seen=True, heartbeat_age_s=0.1))
        assert not any("starved" in e for e in r.evidence)

    # After suppression hold expires (> 5 s), 0 msg/s with alive heartbeat MUST trigger starvation
    last = None
    for k in range(25):
        t = 17.0 + k * 0.2
        pd.observe_signing_context(source_msgs={})
        last = pd.process(FeatureFrame(t=t, snapshot=TelemetrySnapshot(t=t), msg_rate_hz=0.0, heartbeat_seen=True, heartbeat_age_s=0.2))
    assert last is not None and last.score >= 0.75 and any("starved" in e for e in last.evidence)

    # reset() clears _starve_since and _plateau_dips
    pd.reset()
    assert pd._starve_since is None and pd._plateau_dips == 0


def test_m4_gnss_rf_integrity_ignores_eph_99m_when_fix_type_below_3():
    """M4: ordinary GPS fix dropout (fix_type < 3, eph=99.99 m) must not false-alarm GPS_SPOOFING."""
    det = PhysicsDetector(dict(_PHYS))
    snap_lost = TelemetrySnapshot(t=10.0, gps_fix_type=1, satellites=3, flight_mode="LOITER", armed=True)
    r_lost = det.process(FeatureFrame(
        t=10.0, snapshot=snap_lost, gps_fix_ever_valid=True,
        gps_eph_m=99.99, gps_epv_m=99.99, gps_vel_acc_ms=5.0,
    ))
    assert not any("eph" in e or "epv" in e or "vel_acc" in e for e in r_lost.evidence)
    assert r_lost.attack_votes.get(AttackType.GPS_SPOOFING, 0.0) == 0.0

    # With a valid 3D fix (fix_type == 3), sustained high eph/vel_acc STILL triggers GPS_SPOOFING
    r_3d = None
    for k in range(3):
        t = 10.2 + k * 0.2
        snap_3d = TelemetrySnapshot(t=t, gps_fix_type=3, satellites=10, flight_mode="LOITER", armed=True)
        r_3d = det.process(FeatureFrame(
            t=t, snapshot=snap_3d, gps_fix_ever_valid=True,
            gps_eph_m=10.0, gps_epv_m=15.0, gps_vel_acc_ms=3.0,
        ))
    assert r_3d is not None and r_3d.score >= 0.6 and AttackType.GPS_SPOOFING in r_3d.attack_votes
