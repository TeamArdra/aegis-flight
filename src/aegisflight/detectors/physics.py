"""Detector B — cyber-physical consistency.

Cross-checks physically-coupled telemetry channels that an attacker cannot
falsify all at once: the reported position track vs the velocity-implied track
(GPS spoofing), GPS altitude vs barometric altitude, GPS-velocity speed vs
VFR_HUD groundspeed, altitude/acceleration plausibility, battery-voltage
dynamics, and heading (attitude) vs course-over-ground. A light hysteresis
suppresses single-tick sensor-noise spikes on the soft checks; a hard position
residual fires immediately.
"""

from __future__ import annotations

import math
from collections.abc import Callable

from ..core.enums import AttackType, DetectorName
from ..core.types import DetectorResult
from ..features.extractor import _LINK_GAP_S, FeatureFrame
from ..mavlink.codec import COPTER_MAV_TYPES, FIXED_WING_MAV_TYPE, ROVER_MAV_TYPES, VTOL_MAV_TYPES
from .base import Detector, ramp


class CusumDriftIntegrator:
    """2D Page-Hinkley / CUSUM Vector Residual Integrator for subtle micro-drift (< 0.3 m/s).

    Implements isotropic 2D radial soft-thresholding:
        u_k = S_{k-1} + (v_gps,k - v_imu,k) * dt
        S_k = max(0, 1 - (nu * dt) / ||u_k||) * u_k
    Zero-mean Gaussian turbulence cancels out over time (sum(eps_k) ~ 0), whereas a
    directional micro-drift (0.15 - 0.30 m/s) accumulates monotonically past threshold_m.
    """

    def __init__(self, slack_ms: float = 0.05, threshold_m: float = 1.2) -> None:
        self.slack_ms = float(slack_ms)
        self.threshold_m = float(threshold_m)
        self.s_north_m: float = 0.0
        self.s_east_m: float = 0.0

    @property
    def magnitude_m(self) -> float:
        return math.hypot(self.s_north_m, self.s_east_m)

    @property
    def triggered(self) -> bool:
        return self.magnitude_m >= self.threshold_m

    def reset(self) -> None:
        self.s_north_m = 0.0
        self.s_east_m = 0.0

    def update_displacement(self, inc_n_m: float, inc_e_m: float, dt: float) -> float:
        """Update 2D CUSUM state from a step displacement residual (inc_n, inc_e) over dt."""
        if dt <= 0.0 or not (math.isfinite(inc_n_m) and math.isfinite(inc_e_m) and math.isfinite(dt)):
            return self.magnitude_m
        un = self.s_north_m + inc_n_m
        ue = self.s_east_m + inc_e_m
        umag = math.hypot(un, ue)
        allowance = self.slack_ms * dt
        if math.isfinite(umag) and umag > allowance and umag > 1e-12:
            scale = (umag - allowance) / umag
            self.s_north_m = un * scale
            self.s_east_m = ue * scale
        else:
            self.s_north_m = 0.0
            self.s_east_m = 0.0
        return self.magnitude_m

    def update_velocity_residual(
        self,
        v_gps_n_ms: float,
        v_gps_e_ms: float,
        v_imu_n_ms: float,
        v_imu_e_ms: float,
        dt: float,
    ) -> float:
        """Update 2D CUSUM state directly from GPS vs IMU/reference velocity vectors."""
        return self.update_displacement(
            (v_gps_n_ms - v_imu_n_ms) * dt,
            (v_gps_e_ms - v_imu_e_ms) * dt,
            dt,
        )


class PhysicsDetector(Detector):
    name = DetectorName.PHYSICS

    def __init__(self, cfg: dict) -> None:
        p = cfg
        self.pos_resid = float(p.get("gps_pos_residual_m", 12.0))
        self.pos_resid_hard = float(p.get("gps_pos_residual_hard_m", 30.0))
        self.speed_cons = float(p.get("gps_speed_consistency_ms", 5.0))
        self.alt_cons = float(p.get("alt_consistency_m", 8.0))
        self.alt_jump = float(p.get("alt_jump_ms", 25.0))
        self.max_accel = float(p.get("max_accel_ms2", 20.0))
        self.max_jerk = float(p.get("max_jerk_ms3", 60.0))
        self.batt_rise = float(p.get("battery_rise_v", 0.4))
        self.batt_drop = float(p.get("battery_drop_rate_v_s", 2.0))
        # heading-vs-course tolerance (deg); config key added for per-vehicle profiles,
        # the default stays the Stage-1 constant 25.0
        self.yaw_course_deg = float(p.get("yaw_course_deg", 25.0))
        # False for multirotors (yaw is independent of the track): disables the heading-vs-course
        # (frozen-attitude) telemetry rule. Default True = Stage-1 behaviour.
        self.yaw_course_enabled = bool(p.get("yaw_course_enabled", True))
        self.hysteresis_ticks = int(p.get("hysteresis_ticks", 2))
        self.cusum_enabled = bool(p.get("cusum_enabled", False))
        self.cusum_threshold_m = float(p.get("cusum_threshold_m", 1.2))
        self.cusum_slack_ms = float(p.get("cusum_slack_ms", 0.05))
        self.cusum = CusumDriftIntegrator(
            slack_ms=self.cusum_slack_ms,
            threshold_m=self.cusum_threshold_m,
        )
        # Estimator-aware residual (2026-10-25; v2 2026-10-26; rules in ``process`` and
        # docs/DETECTION.md). True: at a GATED fix (EKF_STATUS_REPORT has said "no horizontal
        # solution" continuously for >= 2 s and is fresh) the position-vs-velocity residual is not
        # spoofing evidence; velocity-implied movement the position does not show, and single-fix
        # jumps, are checked instead. False: the Stage-1 rule on ``pos_residual_m``, ignoring
        # estimator state.
        # Inert only while no EKF_STATUS_REPORT has been received (Stage-1 SIM, PX4 / ArduPilot SITL
        # as captured); the report is unauthenticated, so an injected one can activate it (it needs
        # >= 2 s of sustained no-solution reports).
        self.estimator_gate = bool(p.get("estimator_gate", True))
        # EKF-health / receiver-signature rules (2026-10-28). UNCALIBRATED engineering defaults, not
        # measured evidence (docs/DETECTION.md). Inert while the extended messages are absent.
        self.ekf_var_warn = float(p.get("ekf_var_warn", 0.5))
        self.ekf_var_reject = float(p.get("ekf_var_reject", 1.0))
        self.sat_jump_min = int(p.get("sat_jump_min", 6))
        self.snr_spread_min_db = float(p.get("snr_spread_min_db", 1.5))
        self.snr_min_sats = int(p.get("snr_min_sats", 8))
        self.vel_disagree_ms = float(p.get("gps_ekf_vel_disagree_ms", 3.0))
        # GNSS receiver RF integrity thresholds (GPS_RAW_INT eph/epv/vel_acc & relative constellation drop)
        self.gps_eph_max_m = float(p.get("gps_eph_max_m", 4.2))
        self.gps_epv_max_m = float(p.get("gps_epv_max_m", 6.5))
        self.gps_vel_acc_max_ms = float(p.get("gps_vel_acc_max_ms", 1.6))
        self.gps_sats_rel_drop_min = int(p.get("gps_sats_rel_drop_min", 4))
        # Mission-path check (2026-10-28): UNCALIBRATED engineering defaults (docs/DETECTION.md).
        self.mission_xtrack_alert_m = float(p.get("mission_xtrack_alert_m", 60.0))
        self.mission_hysteresis_ticks = int(p.get("mission_hysteresis_ticks", 5))
        self._mission_streak = 0
        self._soft_streak = 0
        # Cross-message consistency of the vehicle's own reports (2026-10-31). Off by default (the SIM stream and the
        # Stage-1 benchmark are untouched); on in configs/ardupilot_copter. UNCALIBRATED engineering defaults: only the
        # attitude-repeat count has real-flight-controller evidence (802 of 802 consecutive attitudes distinct on a
        # still bench ArduCopter); the battery and heading tolerances are wider than the sensor-fusion offsets
        # ArduPilot is known to apply (resting-voltage option, rounding) and still need real-flight data.
        self.xmsg_checks = bool(p.get("xmsg_checks", False))
        self.batt_msg_tol_v = float(p.get("batt_msg_tolerance_v", 1.5))
        self.att_repeat_n = int(p.get("attitude_repeat_n", 8))
        self.hdg_yaw_tol_deg = float(p.get("heading_yaw_tolerance_deg", 10.0))
        self.use_learned_baro_offset = bool(p.get("use_learned_baro_offset", False))
        self.yaw_course_auto = bool(p.get("yaw_course_auto", False))
        self.control_semantics_enabled = bool(p.get("control_semantics_enabled", False))
        self.control_accel_thresh_ms2 = float(p.get("control_accel_residual_ms2", 4.5))
        self.optflow_speed_diff_ms = float(p.get("optflow_gps_speed_diff_ms", 4.0))
        self.pos_residual_min_streak = max(1, int(p.get("pos_residual_min_streak", 1)))
        self._init_sample_guards()

    def _init_sample_guards(self) -> None:
        self._batt_valid_samples = 0
        self._last_batt_t: float | None = None
        self._alt_valid_samples = 0
        self._alt_nonzero_seen = False
        self._last_alt_t: float | None = None
        self._pos_valid_samples = 0
        self._last_pos_t: float | None = None
        self._pos_resid_streak: int = 0
        self._pos_resid_evaluated: bool = False
        self._prev_armed: bool | None = None
        self._disarmed_at: float | None = None

    @staticmethod
    def _advance_sample(count: int, last_t: float | None, t: float) -> tuple[int, float]:
        if last_t is None or (t - last_t) > _LINK_GAP_S or t < last_t:
            return 1, t
        return count + 1, t

    def _update_sample_guards(self, frame: FeatureFrame) -> tuple[bool, bool, bool]:
        """First-sample guards (issue #15): require >= 2 fresh valid samples before scoring."""
        snap = frame.snapshot
        synthetic_only = frame.heartbeat_seen is None and frame.gps_seen is None

        has_pos_fix = (
            snap.lat is not None
            and snap.lon is not None
            and (abs(snap.lat) > 1e-7 or abs(snap.lon) > 1e-7)
            and (snap.gps_fix_type is None or snap.gps_fix_type >= 3)
            and frame.gps_age_s <= _LINK_GAP_S
        )
        if has_pos_fix:
            self._pos_valid_samples, self._last_pos_t = self._advance_sample(
                self._pos_valid_samples, self._last_pos_t, frame.t
            )
            pos_ready = self._pos_valid_samples >= 2
        elif snap.lat is None and synthetic_only:
            pos_ready = True
        else:
            pos_ready = False

        if snap.baro_alt is not None:
            if abs(snap.baro_alt) > 1e-6 or self._alt_nonzero_seen:
                self._alt_nonzero_seen = True
                self._alt_valid_samples, self._last_alt_t = self._advance_sample(
                    self._alt_valid_samples, self._last_alt_t, frame.t
                )
            alt_ready = self._alt_valid_samples >= 2
        else:
            alt_ready = synthetic_only

        if snap.battery_voltage is not None:
            if snap.battery_voltage > 0.0:
                self._batt_valid_samples, self._last_batt_t = self._advance_sample(
                    self._batt_valid_samples, self._last_batt_t, frame.t
                )
            batt_ready = self._batt_valid_samples >= 2 and snap.battery_voltage > 0.0
        else:
            batt_ready = synthetic_only

        return pos_ready, alt_ready, batt_ready

    def process(self, frame: FeatureFrame) -> DetectorResult:
        evidence: list[str] = []
        votes: dict[AttackType, float] = {}
        signals: dict[str, float] = {}
        score = 0.0
        hard = False

        pos_ready, alt_ready, batt_ready = self._update_sample_guards(frame)

        def bump(attack: AttackType, s: float, hard_hit: bool = False) -> None:
            nonlocal score, hard
            votes[attack] = max(votes.get(attack, 0.0), s)
            score = max(score, s)
            hard = hard or hard_hit

        # ---- GPS position residual (spoofing) ----
        signals["pos_residual_m"] = frame.pos_residual_m
        nav_note: str | None = None
        self._pos_resid_evaluated = False
        if not self.estimator_gate or frame.pos_residual_nav_m is None:
            # gate off, or no EKF_STATUS_REPORT ever received: the Stage-1 rule exactly
            if pos_ready:
                self._residual_rule(frame.pos_residual_m, bump, evidence)
        else:
            # Estimator-aware rule (v2). ``pos_residual_nav_m`` equals ``pos_residual_m`` exactly
            # while the window holds no gated or transition fix, and ``pos_step_max_m`` is then 0,
            # so a link whose estimator never holds "no solution" for 2 s gets the Stage-1 rule.
            signals["pos_residual_nav_m"] = frame.pos_residual_nav_m
            step = frame.pos_step_max_m
            signals["pos_step_max_m"] = step
            if pos_ready and step >= self.pos_resid_hard:
                # one unclamped residual increment |dp - v*dt| >= hard at a gated or transition fix (a
                # step the velocity does not account for; elsewhere it is clamped / left out)
                bump(AttackType.GPS_SPOOFING, 1.0, hard_hit=True)
                evidence.append(
                    f"position discontinuity {step:.1f} m in one fix ≥ hard {self.pos_resid_hard:.0f} m "
                    "(at or leaving an estimator state without a horizontal solution)"
                )
            if frame.nav_gated:
                # The estimator reports no horizontal solution, so the position-vs-velocity residual
                # is not used. What is still checked: velocity-implied movement that the reported
                # position does not show (a frozen position, or one moving against the velocity).
                # It is bounded by |sum v*dt|, so wander with a pinned (~0) velocity cannot trigger it.
                sf = frame.pos_vel_shortfall_gated_m
                signals["pos_vel_shortfall_gated_m"] = sf
                if pos_ready and sf >= self.pos_resid_hard:
                    bump(AttackType.GPS_SPOOFING, 1.0, hard_hit=True)
                    evidence.append(
                        "estimator reports no horizontal solution but its velocity implies "
                        f"{sf:.1f} m of movement the position does not show "
                        f"≥ hard {self.pos_resid_hard:.0f} m"
                    )
                elif pos_ready and sf > self.pos_resid:
                    s = ramp(sf, self.pos_resid, self.pos_resid_hard)
                    bump(AttackType.GPS_SPOOFING, max(0.55, s))
                    evidence.append(
                        "estimator reports no horizontal solution but its velocity implies "
                        f"{sf:.1f} m of movement the position does not show > {self.pos_resid:.0f} m"
                    )
                flags = f"{frame.ekf_flags:#06x}" if frame.ekf_flags is not None else "unknown"
                nav_note = (
                    "navigation: estimator reports no horizontal position solution "
                    f"(EKF_STATUS_REPORT flags {flags}); position-vs-velocity residual "
                    f"{frame.pos_residual_m:.1f} m not used as spoofing evidence "
                    "(degraded navigation, not attack evidence)"
                )
            elif pos_ready:
                self._residual_rule(frame.pos_residual_nav_m, bump, evidence)
        if not self._pos_resid_evaluated:
            # no fix / estimator without a solution: the run of consecutive over-threshold frames is broken
            self._pos_resid_streak = 0

        # ---- 2D Page-Hinkley / CUSUM micro-drift (< 0.3 m/s) ----
        cusum_val = max(frame.cusum_drift_m, self.cusum.magnitude_m)
        signals["cusum_drift_m"] = cusum_val
        if (self.cusum_enabled or self.cusum.triggered) and cusum_val >= self.cusum_threshold_m:
            s = ramp(cusum_val, self.cusum_threshold_m, self.cusum_threshold_m * 3.0)
            bump(AttackType.GPS_SPOOFING, max(0.65, s), hard_hit=True)
            evidence.append(
                f"CUSUM micro-drift residual {cusum_val:.2f} m ≥ {self.cusum_threshold_m:.1f} m "
                "(sustained sub-noise velocity divergence)"
            )

        # ---- GPS altitude vs baro (telemetry manipulation / spoofing) ----
        ad = (
            frame.gps_baro_alt_bias_corrected_diff_m
            if (self.use_learned_baro_offset and frame.gps_baro_alt_bias_corrected_diff_m is not None)
            else frame.gps_baro_alt_diff_m
        )
        signals["gps_baro_alt_diff_m"] = ad
        if ad > self.alt_cons:
            s = ramp(ad, self.alt_cons, self.alt_cons * 3)
            bump(AttackType.TELEMETRY_MANIPULATION, max(0.55, s))
            evidence.append(f"GPS/baro altitude mismatch {ad:.1f} m > {self.alt_cons:.0f} m")

        # ---- GPS speed vs VFR groundspeed (telemetry manipulation) ----
        sd = frame.gps_vfr_speed_diff_ms
        signals["gps_vfr_speed_diff_ms"] = sd
        # Gated on position presence (P1 follow-up, "Coverage, not attack"): if GLOBAL_POSITION_INT
        # was NEVER received there is no GPS velocity, so ``sd`` is just the VFR groundspeed and a
        # moving vehicle would turn the missing stream into TELEMETRY_MANIPULATION evidence.
        # ``gps_seen`` None (hand-built frames) / True (extractor, Stage-1 SIM) behave as before.
        # Only this rule is gated: the feature is unchanged (ML_FEATURES is frozen) and the ML
        # detector still sees it. A stale GPS velocity after a loss is still compared (pre-existing).
        if frame.gps_seen is not False and sd > self.speed_cons:
            s = ramp(sd, self.speed_cons, self.speed_cons * 3)
            bump(AttackType.TELEMETRY_MANIPULATION, max(0.5, s))
            evidence.append(f"GPS/VFR speed mismatch {sd:.1f} m/s > {self.speed_cons:.0f} m/s")

        # ---- cross-message consistency (telemetry manipulation): one message edited, its redundant twin not ----
        if self.xmsg_checks:
            bm = frame.batt_msg_diff_v
            if bm is not None:
                signals["batt_msg_diff_v"] = bm
                if bm > self.batt_msg_tol_v:
                    bump(AttackType.TELEMETRY_MANIPULATION, max(0.55, ramp(bm, self.batt_msg_tol_v, self.batt_msg_tol_v * 3)))
                    evidence.append(
                        f"SYS_STATUS and BATTERY_STATUS voltages disagree by {bm:.1f} V > {self.batt_msg_tol_v:.1f} V"
                    )
            if frame.att_repeat >= self.att_repeat_n:
                signals["att_repeat"] = float(frame.att_repeat)
                bump(AttackType.TELEMETRY_MANIPULATION, 0.6)
                evidence.append(
                    f"ATTITUDE repeated bit-identically {frame.att_repeat} times in a row "
                    "(a live IMU never repeats exactly: frozen or replayed attitude)"
                )
            hy = frame.heading_yaw_diff_deg
            if hy is not None:
                signals["heading_yaw_diff_deg"] = hy
                if hy > self.hdg_yaw_tol_deg:
                    bump(AttackType.TELEMETRY_MANIPULATION, max(0.55, ramp(hy, self.hdg_yaw_tol_deg, self.hdg_yaw_tol_deg * 3)))
                    evidence.append(
                        f"VFR_HUD heading and ATTITUDE yaw disagree by {hy:.0f} deg > {self.hdg_yaw_tol_deg:.0f} deg"
                    )

        # ---- altitude rate plausibility ----
        if alt_ready and abs(frame.alt_rate_ms) > self.alt_jump:
            s = ramp(abs(frame.alt_rate_ms), self.alt_jump, self.alt_jump * 2)
            bump(AttackType.TELEMETRY_MANIPULATION, max(0.5, s))
            evidence.append(f"implausible altitude rate {frame.alt_rate_ms:.1f} m/s")

        # ---- acceleration / jerk plausibility ----
        if frame.accel_ms2 > self.max_accel:
            s = ramp(frame.accel_ms2, self.max_accel, self.max_accel * 2)
            bump(AttackType.GPS_SPOOFING, max(0.5, s))
            evidence.append(f"implausible acceleration {frame.accel_ms2:.1f} m/s²")

        # ---- battery dynamics (telemetry manipulation) ----
        # Track armed -> disarmed transition: cutting motor current on landing causes legitimate
        # LiPo voltage rebound (+1.5..+4.5 V) for ~5 s; suppress battery_v_rise only during that window.
        armed_now = frame.snapshot.armed
        if self._prev_armed is True and armed_now is False:
            self._disarmed_at = frame.t
        elif armed_now is True:
            self._disarmed_at = None
        if armed_now is not None:
            self._prev_armed = armed_now
        in_disarm_rebound = (
            self._disarmed_at is not None and 0.0 <= (frame.t - self._disarmed_at) <= 5.0
        )
        if batt_ready and not in_disarm_rebound and frame.battery_v_rise > self.batt_rise:
            s = ramp(frame.battery_v_rise, self.batt_rise, self.batt_rise * 4)
            bump(AttackType.TELEMETRY_MANIPULATION, max(0.5, s))
            evidence.append(f"battery voltage rose {frame.battery_v_rise:.2f} V (implausible)")
        elif -frame.battery_v_rate > self.batt_drop:
            s = ramp(-frame.battery_v_rate, self.batt_drop, self.batt_drop * 3)
            bump(AttackType.TELEMETRY_MANIPULATION, max(0.5, s))
            evidence.append(f"battery collapse {-frame.battery_v_rate:.2f} V/s")
        signals["battery_v_rate"] = frame.battery_v_rate

        # ---- heading (attitude) vs course-over-ground (frozen attitude) ----
        yc = frame.yaw_course_diff_deg
        signals["yaw_course_diff_deg"] = yc
        yc_enabled = self.yaw_course_enabled
        if self.yaw_course_auto and frame.mav_type is not None:
            if frame.mav_type in COPTER_MAV_TYPES or frame.mav_type in ROVER_MAV_TYPES or frame.mav_type in VTOL_MAV_TYPES:
                yc_enabled = False
            elif frame.mav_type == FIXED_WING_MAV_TYPE:
                yc_enabled = True
        if yc_enabled and yc > self.yaw_course_deg:
            s = ramp(yc, self.yaw_course_deg, 90.0)
            bump(AttackType.TELEMETRY_MANIPULATION, max(0.5, s))
            evidence.append(f"heading/course mismatch {yc:.0f}° (attitude inconsistent with track)")

        # ---- ConstDet: attitude vs horizontal acceleration control semantics ----
        if (
            self.control_semantics_enabled
            and frame.snapshot.armed
            and not frame.nav_gated
            and frame.control_accel_residual_ms2 is not None
        ):
            cr = frame.control_accel_residual_ms2
            if cr > self.control_accel_thresh_ms2:
                signals["control_accel_residual_ms2"] = cr
                s = ramp(cr, self.control_accel_thresh_ms2, self.control_accel_thresh_ms2 * 2.5)
                bump(AttackType.GPS_SPOOFING, max(0.65, s))
                evidence.append(
                    f"ConstDet attitude-vs-acceleration mismatch {cr:.2f} m/s² > {self.control_accel_thresh_ms2:.1f} m/s²"
                )

        # ---- Optical-flow / VIO velocity vs GPS velocity cross-check ----
        if frame.optflow_gps_speed_diff_ms is not None:
            od = frame.optflow_gps_speed_diff_ms
            signals["optflow_gps_speed_diff_ms"] = od
            if od > self.optflow_speed_diff_ms:
                s = ramp(od, self.optflow_speed_diff_ms, self.optflow_speed_diff_ms * 2.5)
                bump(AttackType.GPS_SPOOFING, max(0.70, s))
                evidence.append(
                    f"optical-flow/VIO vs GPS speed divergence {od:.1f} m/s > {self.optflow_speed_diff_ms:.1f} m/s"
                )

        self._receiver_rules(frame, bump, evidence, signals)
        self._mission_rule(frame, bump, evidence, signals)

        # ---- hysteresis on soft (non-hard) triggers ----
        if score > 0.0:
            self._soft_streak += 1
        else:
            self._soft_streak = 0
        if not hard and self._soft_streak < self.hysteresis_ticks:
            score *= 0.35  # damp until the anomaly persists
        if nav_note is not None and score == 0.0:
            # diagnostic only when physics found nothing in this frame, so it never sits among scored
            # physics evidence (fusion then lists it after the other detectors' evidence)
            evidence.append(nav_note)

        return DetectorResult(
            detector=self.name,
            score=score,
            triggered=score >= 0.5,
            evidence=evidence,
            attack_votes=votes,
            signals=signals,
        )

    def _receiver_rules(
        self,
        frame: FeatureFrame,
        bump: Callable[..., None],
        evidence: list[str],
        signals: dict[str, float],
    ) -> None:
        """EKF-health and GPS receiver-signature rules; every field is None/0 when its message is
        absent, so each rule is inert then. All are soft (damped until ``hysteresis_ticks``)."""
        gs = AttackType.GPS_SPOOFING
        ev, ep = frame.ekf_vel_var, frame.ekf_pos_var
        if ev is not None and ep is not None:
            worst = max(ev, ep)
            signals["ekf_innovation_var"] = worst
            if worst >= self.ekf_var_reject:
                bump(gs, 0.7)
                evidence.append(
                    f"EKF innovation ratio {worst:.2f} ≥ {self.ekf_var_reject:.1f} "
                    "(velocity/position variance: estimator rejecting its inputs)"
                )
            elif worst >= self.ekf_var_warn:
                bump(gs, 0.3)
                evidence.append(
                    f"EKF innovation ratio {worst:.2f} ≥ {self.ekf_var_warn:.1f} (warning level)"
                )
        if frame.gps_sat_jump >= self.sat_jump_min and frame.snapshot.gps_fix_type >= 3:
            signals["gps_sat_jump"] = float(frame.gps_sat_jump)
            bump(gs, 0.6)
            evidence.append(
                f"satellites_visible changed by {frame.gps_sat_jump} between reports "
                f"(≥ {self.sat_jump_min}) with the fix still valid"
            )
        sp = frame.gps_snr_spread_db
        if sp is not None and frame.gps_snr_sats >= self.snr_min_sats:
            signals["gps_snr_spread_db"] = sp
            if sp < self.snr_spread_min_db:
                bump(gs, 0.6)
                evidence.append(
                    f"GPS_STATUS SNR spread {sp:.2f} dB < {self.snr_spread_min_db:.1f} dB over "
                    f"{frame.gps_snr_sats} satellites (uniform-power signals)"
                )
        vd = frame.gps_vel_disagree_ms
        if vd is not None:
            signals["gps_vel_disagree_ms"] = vd
            if vd > self.vel_disagree_ms:
                bump(gs, max(0.55, ramp(vd, self.vel_disagree_ms, self.vel_disagree_ms * 3)))
                evidence.append(
                    f"GPS_RAW_INT velocity differs from EKF velocity by {vd:.1f} m/s "
                    f"> {self.vel_disagree_ms:.0f} m/s"
                )
        # ---- GNSS receiver RF integrity (eph/epv/vel_acc & adaptive constellation drop) ----
        # Gate on a valid 3D fix (fix_type >= 3 when reported) so an ordinary fix dropout
        # (fix_type < 3, where ArduPilot reports eph=99.99 m and satellites=0) is handled by
        # the protocol GNSS fix-loss (DOS) rule rather than false-alarming GPS_SPOOFING (M4).
        fix_type = frame.snapshot.gps_fix_type
        has_3d_fix = fix_type is None or fix_type >= 3
        if getattr(frame, "gps_fix_ever_valid", False) and has_3d_fix:
            eph = getattr(frame, "gps_eph_m", None)
            if eph is not None and self.gps_eph_max_m > 0.0 and eph >= self.gps_eph_max_m:
                signals["gps_eph_m"] = eph
                bump(gs, max(0.6, ramp(eph, self.gps_eph_max_m, self.gps_eph_max_m * 2.0)))
                evidence.append(
                    f"GPS_RAW_INT eph {eph:.2f} m ≥ {self.gps_eph_max_m:.1f} m "
                    "(severe horizontal DOP degradation)"
                )
            epv = getattr(frame, "gps_epv_m", None)
            if epv is not None and self.gps_epv_max_m > 0.0 and epv >= self.gps_epv_max_m:
                signals["gps_epv_m"] = epv
                bump(gs, max(0.6, ramp(epv, self.gps_epv_max_m, self.gps_epv_max_m * 2.0)))
                evidence.append(
                    f"GPS_RAW_INT epv {epv:.2f} m ≥ {self.gps_epv_max_m:.1f} m "
                    "(severe vertical DOP degradation)"
                )
            vacc = getattr(frame, "gps_vel_acc_ms", None)
            if vacc is not None and self.gps_vel_acc_max_ms > 0.0 and vacc >= self.gps_vel_acc_max_ms:
                signals["gps_vel_acc_ms"] = vacc
                bump(gs, max(0.65, ramp(vacc, self.gps_vel_acc_max_ms, self.gps_vel_acc_max_ms * 2.5)))
                evidence.append(
                    f"GPS_RAW_INT vel_acc {vacc:.2f} m/s ≥ {self.gps_vel_acc_max_ms:.1f} m/s "
                    "(RF carrier/Doppler anomaly)"
                )
            sdrop = int(getattr(frame, "gps_sats_rel_drop", 0))
            cur_sats = frame.snapshot.satellites
            rf_degraded = (
                (cur_sats is not None and cur_sats <= 7)
                or (eph is not None and eph >= 3.0)
                or (epv is not None and epv >= 5.0)
                or (vacc is not None and vacc >= 1.2)
                or sdrop >= 8
            )
            if self.gps_sats_rel_drop_min > 0 and sdrop >= self.gps_sats_rel_drop_min and rf_degraded:
                signals["gps_sats_rel_drop"] = float(sdrop)
                bump(gs, max(0.6, ramp(float(sdrop), float(self.gps_sats_rel_drop_min), float(self.gps_sats_rel_drop_min * 2))))
                evidence.append(
                    f"GPS constellation drop: -{sdrop} sats from flight baseline "
                    f"(≥ {self.gps_sats_rel_drop_min})"
                )

    def _mission_rule(
        self,
        frame: FeatureFrame,
        bump: Callable[..., None],
        evidence: list[str],
        signals: dict[str, float],
    ) -> None:
        """Reported track far from the commanded mission leg while in AUTO. Inert (streak cleared)
        when ``mission_xtrack_m`` is None. Wind or a legitimate reroute can also cause it."""
        xt = frame.mission_xtrack_m
        if xt is None or not frame.mission_known:
            self._mission_streak = 0
            return
        signals["mission_xtrack_m"] = xt
        if xt <= self.mission_xtrack_alert_m:
            self._mission_streak = 0
            return
        self._mission_streak += 1
        if self._mission_streak < self.mission_hysteresis_ticks:
            return
        s = 0.6 + 0.25 * min(1.0, max(0.0, (xt / self.mission_xtrack_alert_m - 1.0) / 2.0))
        # own sustained hysteresis already applied, so no extra soft damping
        bump(AttackType.GPS_SPOOFING, s, hard_hit=True)
        seq = f" (waypoint {frame.mission_wp_seq})" if frame.mission_wp_seq is not None else ""
        evidence.append(
            f"reported track is {xt:.0f} m from the commanded mission leg while in AUTO{seq}"
        )

    def _residual_rule(self, pr: float, bump: Callable[..., None], evidence: list[str]) -> None:
        """The Stage-1 position-residual thresholds (soft / hard), unchanged."""
        self._pos_resid_evaluated = True
        if pr <= self.pos_resid:
            self._pos_resid_streak = 0
            return
        self._pos_resid_streak += 1
        if self._pos_resid_streak < self.pos_residual_min_streak:
            return
        if pr >= self.pos_resid_hard:
            bump(AttackType.GPS_SPOOFING, 1.0, hard_hit=True)
            evidence.append(f"position residual {pr:.1f} m ≥ hard {self.pos_resid_hard:.0f} m")
        elif pr > self.pos_resid:
            s = ramp(pr, self.pos_resid, self.pos_resid_hard)
            bump(AttackType.GPS_SPOOFING, max(0.55, s))
            evidence.append(
                f"position residual {pr:.1f} m > {self.pos_resid:.0f} m "
                "(reported track diverges from velocity)"
            )

    def reset(self) -> None:
        self._soft_streak = 0
        self._mission_streak = 0
        self.cusum.reset()
        self._init_sample_guards()
