"""Central 4-State FSM controller for autonomous intrusion mitigation and recovery."""

from __future__ import annotations

from collections import deque
from dataclasses import replace
from pathlib import Path
from typing import Any

from ..core.enums import AttackType, DetectorName, Severity
from ..core.types import ThreatAssessment
from ..features.extractor import CommandEvent, FeatureFrame
from ..mavlink.codec import decode_flight_mode
from .actuator import MavlinkActuator
from .golden_state import GoldenFlightState
from .inline_policy import FORCE_MAGIC
from .parameter_estimator import ParameterEstimator
from .sanitizer import FrameSanitizer
from .submode_classifier import FLOOD_MSG_RATE_HZ, AttackSubModeClassifier
from .types import AttackParameters, AttackSubMode, DefenseMode, MitigationAction, MitigationState

_POSITION_DEPENDENT_MODES = frozenset({
    "AUTO", "GUIDED", "LOITER", "RTL", "SMART_RTL", "POSHOLD", "BRAKE", "AUTO_RTL", "LAND", "CIRCLE",
    "DRIFT", "THROW", "FOLLOW", "ZIGZAG",
    "FBWB", "CRUISE", "QLOITER", "QRTL", "QLAND",
    "POSCTL", "AUTO_MISSION", "AUTO_LOITER", "AUTO_LAND", "OFFBOARD",
})
_MANUAL_PILOT_MODES = frozenset({
    "STABILIZE", "ALT_HOLD", "ACRO", "MANUAL", "FBWA", "QHOVER",
    "ALTCTL", "STABILIZED", "HOLD", "LAND", "RTL", "QLAND", "QRTL",
    "AUTO_LAND", "AUTO_RTL", "LOITER", "POSHOLD",
})
_PILOT_MODE_COMMANDS = frozenset({176, 20, 21})  # DO_SET_MODE, NAV_RETURN_TO_LAUNCH, NAV_LAND
_INJECTABLE_MODE_COMMANDS = frozenset({11, 176, 20, 21})  # SET_MODE, DO_SET_MODE, NAV_RTL, NAV_LAND


class MitigationController:
    """Coordinates autonomous attack parameterization, frame sanitization, and recovery."""

    def __init__(
        self,
        mode: DefenseMode = DefenseMode.PASSIVE,
        recovery_clean_ticks: int = 25,
        command_cooldown_s: float = 1.0,
        secret_key: bytes | None = None,
        gps_confirm_ticks: int = 2,
        gps_escalate_s: float = 3.0,
        gps_switch_check_s: float = 4.0,
        max_counter_cmds_per_min: int = 6,
        max_counter_cmds_per_episode: int = 4,
        ts_state_path: str | Path | None = None,
    ) -> None:
        self.mode = mode
        self.gps_confirm_ticks = gps_confirm_ticks
        self.gps_escalate_s = gps_escalate_s
        self.gps_switch_check_s = gps_switch_check_s
        self.max_counter_cmds_per_min = max(1, int(max_counter_cmds_per_min))
        self.max_counter_cmds_per_episode = max(1, int(max_counter_cmds_per_episode))
        self.ekf_secondary_available: bool = False
        self.recovery_clean_ticks = recovery_clean_ticks
        self.command_cooldown_s = command_cooldown_s

        self.state: MitigationState = MitigationState.NOMINAL
        self.golden = GoldenFlightState()
        self.classifier = AttackSubModeClassifier()
        self.estimator = ParameterEstimator()
        self.actuator = MavlinkActuator(secret_key=secret_key, ts_state_path=ts_state_path)
        self.sanitizer = FrameSanitizer()

        self._clean_streak = 0
        self._attack_streak = 0
        self._dos_streak = 0
        self._ekf_switched = False
        self._sanitize_gps_latched = False
        self._safe_hold_alt_hold_sent = False
        self._episode_counter_cmds = 0
        self._estop_episode = False
        self._cmd_budget_window_t: deque[float] = deque()
        self._last_cmd_t: dict[str, float] = {}
        self._last_refusal_log_t: dict[tuple[str, str], float] = {}
        self._last_cmd_name: str | None = None
        self._last_t: float = 0.0
        self._last_observed_flight_mode: str | None = None
        self._ips_requested_mode: tuple[str, float] | None = None
        self._quarantined_sysids: set[int] = set()
        self.action_history: list[dict[str, Any]] = []
        self._reset_gps_episode()

    def _reset_gps_episode(self) -> None:
        self._gps_episode = False
        self._gps_ticks = 0
        self._gps_confirm_t: float | None = None
        self._gps_switch_t: float | None = None
        self._gps_alt_hold_sent = False
        self._gps_altctl_rejected = False
        self._gps_land_sent = False
        self._gps_cancelled = False

    def _corroborated(self, asmt: ThreatAssessment) -> ThreatAssessment:
        """D13: in ACTIVE_IPS an assessment whose only live evidence is the ML detector is not actionable.

        Mirrors ``FusionEngine.ml_require_corroboration`` (a non-ML detector must score > 0), but is enforced here
        because the controller is the single place that knows the defense mode and every counter-frame and
        sanitizer rewrite goes through it. The assessment (and its alert) is unchanged for every other consumer;
        the controller just sees it as a sub-threshold WATCH, as the capped fusion score would have been.
        PASSIVE and ADVISORY are untouched.
        """
        if self.mode != DefenseMode.ACTIVE_IPS or not asmt.threat:
            return asmt
        ml = DetectorName.ANOMALY.value
        if asmt.detector_scores.get(ml, 0.0) <= 0.0:
            return asmt
        if any(v > 0.0 for k, v in asmt.detector_scores.items() if k != ml):
            return asmt
        return replace(asmt, threat=False, severity=min(asmt.severity, Severity.WATCH, key=lambda s: s.rank))

    def _window_has_genuine_force_disarm(self, frame: FeatureFrame) -> bool:
        """True if the window holds a force-disarm (COMMAND_LONG 400, param1=0, param2=21196) from an allowed GCS sysid."""
        return any(
            c.command == 400
            and len(c.params) >= 2
            and c.params[0] == 0.0
            and c.params[1] == FORCE_MAGIC
            and c.sysid in self.classifier.allowed_sysids
            for c in frame.commands_recent
        )

    def set_capabilities(self, ekf_secondary: bool | None = None) -> None:
        """Declare what the aircraft has; None (unknown) counts as not available."""
        self.ekf_secondary_available = bool(ekf_secondary)

    def record_command_ack(
        self,
        command: int,
        result: int,
        t: float | None = None,
        *,
        target_sysid: int | None = None,
    ) -> None:
        """Record a validated vehicle COMMAND_ACK; arm LAND fallback on ALTCTL rejection."""
        if (
            command != 176
            or result not in (1, 2, 3, 4)  # TEMPORARILY_REJECTED/DENIED/UNSUPPORTED/FAILED (PX4 returns 1 without RC)
            or self._ips_requested_mode is None
            or self._ips_requested_mode[0].upper() != "ALTCTL"
        ):
            return
        if target_sysid is not None and target_sysid != 0 and target_sysid != self.actuator.sysid:
            return
        ack_t = t if t is not None else self._last_t
        age_s = ack_t - self._ips_requested_mode[1]
        if age_s < 0.0 or age_s > 5.0:
            return
        self._gps_altctl_rejected = True
        self._add_action(
            ack_t,
            "ALTCTL_REJECTED",
            f"PX4 rejected ALTCTL (MAV_RESULT={result}) -> falling back to controlled vertical descent",
        )

    def _controlled_descent_mode_name(self) -> str | None:
        """Return a controlled vertical-descent mode (never RTL or TERMINATION)."""
        for candidate in ("AUTO_LAND", "AUTO.LAND", "LAND"):
            if self.actuator.knows_mode(candidate):
                return candidate
        return None

    def _add_action(self, t: float, tag: str, detail: str) -> None:
        if self.action_history and self.action_history[-1]["tag"] == tag and abs(t - self.action_history[-1]["t"]) < 1.0:
            return
        self.action_history.append({"t": round(t, 2), "tag": tag, "detail": detail})
        if len(self.action_history) > 30:
            self.action_history.pop(0)

    def set_mode(self, mode: DefenseMode | str) -> None:
        """Update operational posture (passive, advisory, active-ips)."""
        new_mode = DefenseMode(mode)
        if new_mode != self.mode:
            self.mode = new_mode
            if self.mode != DefenseMode.ACTIVE_IPS:
                self.sanitizer.configure(active=False)
                self._quarantined_sysids.clear()
                self._ekf_switched = False
                self._sanitize_gps_latched = False
                self._safe_hold_alt_hold_sent = False
                self._episode_counter_cmds = 0
                self._estop_episode = False
                self._last_cmd_name = None
                self._reset_gps_episode()
            self._add_action(self.golden.anchor_t or 0.0, "MODE_CHANGE", f"Switched defense posture to {self.mode.value.upper()}")

    def reset(self) -> None:
        """Reset state machine to nominal baseline."""
        self.state = MitigationState.NOMINAL
        self._clean_streak = 0
        self._attack_streak = 0
        self._dos_streak = 0
        self._ekf_switched = False
        self._sanitize_gps_latched = False
        self._safe_hold_alt_hold_sent = False
        self._episode_counter_cmds = 0
        self._estop_episode = False
        self._cmd_budget_window_t.clear()
        self._last_cmd_t.clear()
        self._last_refusal_log_t.clear()
        self._last_cmd_name = None
        self._last_t = 0.0
        self._last_observed_flight_mode = None
        self._ips_requested_mode = None
        self._quarantined_sysids.clear()
        self._reset_gps_episode()
        self.action_history.clear()
        self.golden.reset()
        self.classifier.reset()
        self.estimator.reset()
        self.sanitizer.configure(active=False)

    @staticmethod
    def _is_fc_counter_cmd(cmd_key: str) -> bool:
        return not cmd_key.startswith("STATUSTEXT_")

    def _log_cmd_refusal(self, t: float, cmd_key: str, reason: str) -> None:
        refusal_key = (cmd_key, reason)
        last = self._last_refusal_log_t.get(refusal_key, -1e9)
        if (t - last) < max(self.command_cooldown_s, 1.0):
            return
        self._last_refusal_log_t[refusal_key] = t
        self._add_action(
            t,
            "CMD_BUDGET_REFUSED",
            f"Refused {cmd_key} ({reason}: episode={self._episode_counter_cmds}/{self.max_counter_cmds_per_episode}, "
            f"min={len(self._cmd_budget_window_t)}/{self.max_counter_cmds_per_min})",
        )

    def _note_armed_unknown(self, t: float, cmd_key: str) -> None:
        """Audit-only: a counter-action that is otherwise due was withheld because the arm state is unknown (no
        HEARTBEAT seen yet). Rate-limited like the budget refusals; it never changes what is sent."""
        key = (cmd_key, "armed_unknown")
        if (t - self._last_refusal_log_t.get(key, -1e9)) < max(self.command_cooldown_s, 1.0):
            return
        self._last_refusal_log_t[key] = t
        self._add_action(t, "CMD_SUPPRESSED_ARM_UNKNOWN",
                         f"Withheld {cmd_key}: vehicle arm state unknown (counter-actions need a confirmed armed state)")

    def _can_send_command(self, cmd_key: str, t: float, *, bypass_budget: bool = False) -> bool:
        last = self._last_cmd_t.get(cmd_key, -1e9)
        if (t - last) < self.command_cooldown_s:
            return False
        if not self._is_fc_counter_cmd(cmd_key) or bypass_budget:
            return True
        if self._episode_counter_cmds >= self.max_counter_cmds_per_episode:
            self._log_cmd_refusal(t, cmd_key, "episode_cap")
            return False
        while self._cmd_budget_window_t and (t - self._cmd_budget_window_t[0]) > 60.0:
            self._cmd_budget_window_t.popleft()
        if len(self._cmd_budget_window_t) >= self.max_counter_cmds_per_min:
            self._log_cmd_refusal(t, cmd_key, "minute_cap")
            return False
        return True

    def _record_command(self, cmd_key: str, t: float) -> None:
        self._last_cmd_t[cmd_key] = t
        self._last_cmd_name = cmd_key
        if self._is_fc_counter_cmd(cmd_key):
            self._episode_counter_cmds += 1
            self._cmd_budget_window_t.append(t)

    @staticmethod
    def _command_matches_mode(
        cmd: CommandEvent, target_mode: str, ap_id: int | None, mv_type: int | None,
    ) -> bool:
        """True if a MAVLink mode-changing command targets ``target_mode`` (C2)."""
        if cmd.command == 20:  # MAV_CMD_NAV_RETURN_TO_LAUNCH
            return target_mode in ("RTL", "QRTL", "AUTO_RTL")
        if cmd.command == 21:  # MAV_CMD_NAV_LAND
            return target_mode in ("LAND", "QLAND", "AUTO_LAND")
        if cmd.command in (11, 176):  # SET_MODE, MAV_CMD_DO_SET_MODE
            if len(cmd.params) < 2:
                return True
            decoded = decode_flight_mode(ap_id or 3, mv_type or 2, int(cmd.params[1]))
            return decoded is None or decoded.upper() == target_mode
        return False

    def step(self, frame: FeatureFrame, asmt: ThreatAssessment) -> MitigationAction:
        """Process one decision tick through the mitigation state machine."""
        asmt = self._corroborated(asmt)
        t = asmt.t
        self._last_t = t
        ap_id = getattr(frame, "autopilot_id", None)
        mv_type = getattr(frame, "mav_type", None)
        if ap_id is not None:
            self.actuator.set_vehicle_dialect(ap_id, mv_type)
        is_threat = asmt.threat and asmt.severity.rank >= Severity.SUSPICIOUS.rank

        # Detect direct RC mode-switch override from HEARTBEAT.custom_mode transitions while mitigating
        # (including sub-threshold WATCH ticks and LOITER/POSHOLD, H2), while refusing to misclassify
        # an injected mode command targeting ``cur_fm`` as a pilot override (C2).
        cur_fm = str(frame.snapshot.flight_mode or "").upper() or None
        if cur_fm and cur_fm != "UNKNOWN":
            prev_fm = self._last_observed_flight_mode
            self._last_observed_flight_mode = cur_fm
            untrusted_targets_cur_fm = any(
                c.command in _INJECTABLE_MODE_COMMANDS
                and c.sysid not in self.classifier.allowed_sysids
                and self._command_matches_mode(c, cur_fm, ap_id, mv_type)
                for c in frame.commands_recent
            )
            active_or_subthreshold = (
                is_threat
                or asmt.threat_score > 0.0
                or asmt.severity.rank >= Severity.WATCH.rank
            )
            if (active_or_subthreshold
                    and prev_fm is not None and cur_fm != prev_fm
                    and frame.snapshot.armed is True
                    and (self._gps_episode or self.state in (MitigationState.AUTO_MITIGATING, MitigationState.SAFE_HOLD))
                    and cur_fm in _MANUAL_PILOT_MODES
                    and not untrusted_targets_cur_fm):
                req_match = (
                    self._ips_requested_mode is not None
                    and self._ips_requested_mode[0] == cur_fm
                    and (t - self._ips_requested_mode[1]) <= 3.0
                )
                if not req_match and not self._gps_cancelled:
                    self._gps_cancelled = True
                    self._safe_hold_alt_hold_sent = True
                    self.state = MitigationState.GCS_TAKEOVER
                    self._add_action(
                        t,
                        "PILOT_RC_OVERRIDE",
                        f"Detected pilot RC mode switch to {cur_fm}; IPS mode commands cancelled",
                    )

        # 1. Update golden state anchor or propagate dead reckoning
        self.golden.update(
            frame.snapshot,
            asmt,
            active_ips=(self.mode == DefenseMode.ACTIVE_IPS),
            pos_residual_m=frame.pos_residual_m,
        )

        # --- A. Clean or sub-threshold tick: Recovery & nominal tracking ---
        if not is_threat:
            self._attack_streak = 0
            self._dos_streak = 0
            if self._gps_confirm_t is None:
                self._gps_ticks = 0
            if (
                not asmt.threat
                and asmt.severity == Severity.NORMAL
                and len(frame.sources) == 1
                and not frame.commands_recent
            ):
                for s, _c in frame.sources:
                    self.classifier.allowed_sysids.add(s)
                    self.estimator.allowed_sysids.add(s)
            if self.state in (MitigationState.AUTO_MITIGATING, MitigationState.SAFE_HOLD):
                self._clean_streak += 1
                gps_gate_ok = not (self._gps_episode and frame.pos_residual_m >= 6.0)
                if self._clean_streak >= self.recovery_clean_ticks and gps_gate_ok:
                    # Successfully recovered!
                    counter_frames: list[bytes] = []
                    if self.mode == DefenseMode.PASSIVE:
                        summary = f"[AEGIS IDS] CLEARED: Telemetry clean for {self._clean_streak * 0.2:.1f}s -> Nominal baseline"
                    elif self.mode == DefenseMode.ADVISORY:
                        summary = f"[AEGIS ADV] CLEARED: Telemetry clean for {self._clean_streak * 0.2:.1f}s -> Alert resolved"
                    else:
                        summary = f"[AEGIS DEF] RESOLVED: Telemetry clean for {self._clean_streak * 0.2:.1f}s -> Resumed normal operation"

                    if self.mode == DefenseMode.ACTIVE_IPS:
                        # Primary EKF recovery must not be starved even if escalation exhausted the episode cap.
                        if self._ekf_switched and self._can_send_command("EKF_SWITCH_PRIMARY", t, bypass_budget=True):
                            counter_frames.append(self.actuator.encode_ekf_source_switch(source_set=1))
                            self._record_command("EKF_SWITCH_PRIMARY", t)
                            self._ekf_switched = False

                        # restore only a mode that was actually observed as trusted and can be encoded;
                        # never a default (an AUTO fallback would start a mission). Never after a GPS
                        # episode: the position may have been spoofed, the pilot resumes the mission.
                        restore_mode = self.golden.trusted_mode
                        if self._gps_episode:
                            self._add_action(t, "GPS_RECOVERED", "GPS consistent again - pilot to resume")
                        elif (frame.snapshot.armed is True and not self._estop_episode
                              and self.actuator.knows_mode(restore_mode)
                              and self._can_send_command(f"RESTORE_{restore_mode}", t)):
                            counter_frames.append(self.actuator.encode_set_mode(restore_mode))
                            self._ips_requested_mode = (str(restore_mode).upper(), t)
                            self._record_command(f"RESTORE_{restore_mode}", t)

                        # Deactivate sanitizer
                        self.sanitizer.configure(active=False)
                        self._quarantined_sysids.clear()

                    self._sanitize_gps_latched = False
                    self._safe_hold_alt_hold_sent = False
                    self._episode_counter_cmds = 0
                    self._estop_episode = False
                    self._reset_gps_episode()
                    self.state = MitigationState.NOMINAL
                    self._add_action(t, "RECOVERED", f"Telemetry verified clean for {self._clean_streak * 0.2:.1f}s -> Resumed nominal baseline")
                    return MitigationAction(
                        t=t,
                        mode=self.mode,
                        state=self.state,
                        sub_mode=AttackSubMode.NONE,
                        params=AttackParameters(
                            trusted_lat=self.golden.effective_lat or self.golden.trusted_lat,
                            trusted_lon=self.golden.effective_lon or self.golden.trusted_lon,
                            trusted_alt_m=self.golden.trusted_alt_m,
                            trusted_mode=self.golden.trusted_mode,
                        ),
                        clean_streak=self._clean_streak,
                        recovery_target_ticks=self.recovery_clean_ticks,
                        counter_frames=counter_frames,
                        last_command_sent=self._last_cmd_name,
                        actions=list(self.action_history),
                        summary=summary,
                    )
            elif self.state == MitigationState.GCS_TAKEOVER:
                self._clean_streak += 1
                if self.sanitizer.active:
                    self.sanitizer.configure(active=False)
                self._sanitize_gps_latched = False

            params = AttackParameters(
                trusted_lat=self.golden.effective_lat or self.golden.trusted_lat,
                trusted_lon=self.golden.effective_lon or self.golden.trusted_lon,
                trusted_alt_m=self.golden.trusted_alt_m,
                trusted_mode=self.golden.trusted_mode,
            )
            in_recovery = self.state in (MitigationState.AUTO_MITIGATING, MitigationState.SAFE_HOLD)
            return MitigationAction(
                t=t,
                mode=self.mode,
                state=self.state,
                sub_mode=AttackSubMode.NONE,
                params=params,
                clean_streak=self._clean_streak,
                recovery_target_ticks=self.recovery_clean_ticks,
                counter_frames=[],
                quarantined_sysids=frozenset(self._quarantined_sysids),
                sanitize_gps=bool(in_recovery and self._sanitize_gps_latched and self.mode == DefenseMode.ACTIVE_IPS),
                ekf_switched=bool(in_recovery and self._ekf_switched and self.mode == DefenseMode.ACTIVE_IPS),
                last_command_sent=self._last_cmd_name,
                actions=list(self.action_history),
                summary=(
                    (f"[AEGIS IDS] VERIFYING CLEARANCE ({self._clean_streak}/{self.recovery_clean_ticks} clean ticks)" if in_recovery else "Nominal flight (IDS passive)")
                    if self.mode == DefenseMode.PASSIVE
                    else (f"[AEGIS ADV] VERIFYING CLEARANCE ({self._clean_streak}/{self.recovery_clean_ticks} clean ticks)" if in_recovery else "Nominal flight (advisory)")
                    if self.mode == DefenseMode.ADVISORY
                    else (f"[AEGIS DEF] VERIFYING RECOVERY ({self._clean_streak}/{self.recovery_clean_ticks} clean ticks)" if in_recovery else "Nominal flight")
                ),
            )

        # --- B. Threat Tick: Active attack detected ---
        self._clean_streak = 0
        self._attack_streak += 1
        sub_mode = self.classifier.classify(frame, asmt)
        # rate alarms never drive actuation alone: DOS evidence must persist for 3 threat ticks
        rate_alarm = asmt.attack_type == AttackType.DOS or sub_mode == AttackSubMode.MAV_RATE_SPIKE
        self._dos_streak = self._dos_streak + 1 if rate_alarm else 0
        params = self.estimator.estimate(frame, self.golden, sub_mode, asmt)

        # 4-State Escalation Logic
        if sub_mode == AttackSubMode.FW_TAMPERED and frame.snapshot.armed:
            self.state = MitigationState.GCS_TAKEOVER
            if self.mode == DefenseMode.PASSIVE:
                summary = "[AEGIS IDS] CRITICAL INTEGRITY ALERT: Firmware tamper detected in flight"
            elif self.mode == DefenseMode.ADVISORY:
                summary = "[AEGIS ADV] PILOT TAKEOVER REQUIRED: Firmware tamper detected in flight"
            else:
                summary = "[AEGIS DEF] ESCALATED: CRITICAL FIRMWARE TAMPER IN FLIGHT -> PILOT TAKEOVER REQUIRED"
            self._add_action(t, "ESCALATION", "Firmware tamper detected in-flight -> Pilot takeover required")
        elif self._gps_cancelled:
            self.state = MitigationState.GCS_TAKEOVER
            summary = f"[AEGIS DEF] PILOT OVERRIDE ACTIVE: {sub_mode.value.upper()} monitored (IPS mode commands cancelled)"
        elif self._attack_streak > 150:  # > 30 seconds continuous spoofing/jamming
            self.state = MitigationState.SAFE_HOLD
            if self.mode == DefenseMode.PASSIVE:
                summary = "[AEGIS IDS] SUSTAINED INTRUSION (>30s): Continuous attack vector detected"
            elif self.mode == DefenseMode.ADVISORY:
                summary = "[AEGIS ADV] HOLD RECOMMENDED (>30s): Continuous attack vector detected"
            else:
                summary = "[AEGIS DEF] ESCALATED: LONG-DURATION ATTACK (>30s) -> SAFE HOLD LOITER ENGAGED"
            self._add_action(
                t,
                "SAFE_HOLD",
                "Sustained attack >30s -> Engaged safe loiter on baro/attitude"
                if self.mode == DefenseMode.ACTIVE_IPS
                else "Sustained attack >30s detected on link",
            )
        else:
            self.state = MitigationState.AUTO_MITIGATING
            if self.mode == DefenseMode.PASSIVE:
                summary = f"[AEGIS IDS] DETECTED: {sub_mode.value.upper()} (score={asmt.threat_score:.2f}) — Passive monitoring (0B TX)"
            elif self.mode == DefenseMode.ADVISORY:
                summary = f"[AEGIS ADV] HUD ALERT: {sub_mode.value.upper()} (score={asmt.threat_score:.2f}) — STATUSTEXT dispatched"
            else:
                summary = f"[AEGIS DEF] MITIGATING: {sub_mode.value.upper()} (score={asmt.threat_score:.2f})"
            if self._attack_streak == 1:
                self._add_action(t, "DETECTED", f"Identified {sub_mode.value} (score={asmt.threat_score:.2f})")

        counter_frames = []
        sanitize_gps = self._sanitize_gps_latched and self.mode == DefenseMode.ACTIVE_IPS
        sanitize_alt = False
        rate_limit_active = False

        if self.mode == DefenseMode.ACTIVE_IPS:
            # D10 (#112): the GNSS-loss relabel above the flood rate is accepted as classification only. Before
            # #112 that case was DOS_FLOOD and never ran the GPS ladder; it still does not, so no new
            # DO_SET_MODE (ladder ALT_HOLD, SAFE_HOLD ALT_HOLD) and no GPS episode that would suppress the
            # recovery mode restore. Only a GNSS-loss threat at or below the flood rate drives the ladder.
            if sub_mode.value.startswith("gps_spoofing") or (
                sub_mode == AttackSubMode.DOS_GNSS_JAMMING and frame.msg_rate_hz <= FLOOD_MSG_RATE_HZ
            ):
                self._gps_ladder(frame, t, counter_frames)
            elif self._gps_confirm_t is None:
                self._gps_ticks = 0
            # 1. GPS Spoofing Playbook (guarded against packet-reordering latency spikes)
            if sub_mode.value.startswith("gps_spoofing"):
                sanitize_gps = True
                self._sanitize_gps_latched = True
                self._add_action(t, "SANITIZE_GPS", f"GPS sanitizer active: clamping N:{params.north_offset_m:.1f}m E:{params.east_offset_m:.1f}m false offset")

            # 2. Command Injection Playbook
            elif asmt.attack_type == AttackType.COMMAND_INJECTION:
                # D12: a genuine GCS emergency stop keeps its alert but never triggers a counter-command
                if params.rogue_sysids:
                    self._estop_episode = False
                elif self._window_has_genuine_force_disarm(frame):
                    self._estop_episode = True
                for r in params.rogue_sysids:
                    if r not in self._quarantined_sysids:
                        self._add_action(t, "QUARANTINE", f"Quarantined rogue sender SysID {r} (hostile packets dropped)")
                    self._quarantined_sysids.add(r)

                if self.classifier.last_cadence_violation:
                    self._add_action(t, "REPLAY_GUARD", self.classifier.last_cadence_violation)

                if sub_mode == AttackSubMode.CMD_ARM_DISARM_BURST:
                    # reported only: nothing on this path drops the command before the autopilot
                    self._add_action(t, "VETO_DISARM", "Flagged motor arm/disarm command burst in flight (not blocked)")

                if (frame.snapshot.armed is None and not self._gps_episode and not self._estop_episode
                        and not self._gps_cancelled and self.state != MitigationState.GCS_TAKEOVER
                        and self.actuator.knows_mode(params.target_restore_mode)):
                    self._note_armed_unknown(t, f"RESTORE_{params.target_restore_mode}")
                if (frame.snapshot.armed is True and not self._gps_episode and not self._estop_episode
                        and not self._gps_cancelled and self.state != MitigationState.GCS_TAKEOVER
                        and self.actuator.knows_mode(params.target_restore_mode)
                        and self._can_send_command(f"RESTORE_{params.target_restore_mode}", t)):
                    counter_frames.append(self.actuator.encode_set_mode(params.target_restore_mode))
                    self._ips_requested_mode = (str(params.target_restore_mode).upper(), t)
                    self._record_command(f"RESTORE_{params.target_restore_mode}", t)
                    self._add_action(t, "RESTORE_MODE", f"Dispatched counter-command: restored mode {params.target_restore_mode}")

            # 3. MAVLink Anomaly Playbook
            elif asmt.attack_type == AttackType.MAVLINK_ANOMALY and sub_mode != AttackSubMode.DOS_BLACKOUT:
                for r in params.rogue_sysids:
                    if r not in self._quarantined_sysids:
                        self._add_action(t, "QUARANTINE", f"Quarantined anomalous sender SysID {r} (packets dropped)")
                    self._quarantined_sysids.add(r)
                if sub_mode == AttackSubMode.MAV_RATE_SPIKE and self._dos_streak >= 3:
                    rate_limit_active = True
                    self._add_action(t, "RATE_LIMIT", "Anomalous message rate spike gatekeeper engaged")

            # 4. Telemetry Manipulation Playbook
            elif asmt.attack_type == AttackType.TELEMETRY_MANIPULATION:
                if sub_mode == AttackSubMode.TELEM_ALTITUDE_BIAS:
                    sanitize_alt = True
                    self._add_action(t, "SANITIZE_ALT", f"Altitude clamp active: neutralized {params.alt_bias_m:.1f}m false offset")
                elif sub_mode == AttackSubMode.TELEM_SPEED_MISMATCH:
                    self._add_action(t, "SPEED_CLAMP", f"Rejected {params.speed_bias_ms:.1f}m/s VFR speed bias -> locked to EKF velocity")
                elif sub_mode == AttackSubMode.TELEM_BATTERY_JUMP:
                    self._add_action(t, "BATT_FILTER", f"Clamped erratic battery spike ({params.battery_bias_v:.2f}V/s) -> holding golden anchor {self.golden.trusted_battery_v or 24.0:.1f}V")
                elif sub_mode == AttackSubMode.TELEM_FROZEN_ATTITUDE:
                    self._add_action(t, "AHRS_CROSSCHECK", "Frozen attitude telemetry isolated -> cross-checking course-over-ground")

            # 5. DoS Flood / Jamming / Latency Blackout Playbook
            elif asmt.attack_type == AttackType.DOS or sub_mode == AttackSubMode.DOS_BLACKOUT:
                # D10 (#112): above the flood rate the GNSS-loss relabel is classification only, so the link
                # gets main's flood actions (rate limiter), not the GNSS anti-jam downlink rewrite.
                high_rate_gnss = (sub_mode == AttackSubMode.DOS_GNSS_JAMMING
                                  and frame.msg_rate_hz > FLOOD_MSG_RATE_HZ)
                if sub_mode in (AttackSubMode.DOS_FLOOD, AttackSubMode.MAV_RATE_SPIKE) or high_rate_gnss:
                    rate_limit_active = self._dos_streak >= 3
                    self._add_action(t, "RATE_LIMIT", "Hostile frame rate flooding gatekeeper engaged (100Hz cap)")
                elif sub_mode == AttackSubMode.DOS_GNSS_JAMMING:
                    sanitize_gps = True
                    self._sanitize_gps_latched = True
                    self._add_action(t, "ANTI_JAM_DR", "GNSS receiver jammed (fix lost) -> switched navigation to IMU/Baro dead reckoning")
                elif sub_mode == AttackSubMode.DOS_BLACKOUT:
                    self._add_action(t, "LINK_WATCHDOG", "Telemetry blackout/latency detected -> holding golden state & arming failsafe loiter")

            # 6. Firmware Integrity Playbook
            elif asmt.attack_type == AttackType.FIRMWARE_INTEGRITY:
                # only when the vehicle is KNOWN to be disarmed (armed=None is unknown, never "disarmed"),
                # and never with the force-disarm code
                if frame.snapshot.armed is False and self._can_send_command("PREARM_DISARM", t):
                    counter_frames.append(self.actuator.encode_prearm_disarm(force=False))
                    self._record_command("PREARM_DISARM", t)
                    self._add_action(t, "PREARM_LOCK", "Autopilot pre-arm check locked: tampered firmware")

            # 7. Safe Hold Escalation Playbook
            # ALT_HOLD only inside a GPS episode (its ladder owns that case) or for command injection
            # while the vehicle's mode really differs from the trusted one; never for rate/telemetry alarms.
            fm = frame.snapshot.flight_mode
            mode_differs = (bool(fm) and str(fm).upper() != "UNKNOWN" and self.golden.trusted_mode is not None
                            and fm != self.golden.trusted_mode)
            safe_hold_ok = self._gps_episode or (asmt.attack_type == AttackType.COMMAND_INJECTION and mode_differs)
            # Same vehicle gate as the GPS ladder: ALT_HOLD is an ArduCopter mode number, so it is sent only
            # while the vehicle reports an ArduCopter mode the actuator can encode (never to PX4, whose
            # decoded mode names are not ArduCopter names) and only to a vehicle known to be armed.
            safe_hold_ok = (safe_hold_ok and self.actuator.knows_mode(fm)
                            and frame.snapshot.armed is True)
            if (self.state == MitigationState.SAFE_HOLD and safe_hold_ok
                    and not self._estop_episode
                    and frame.snapshot.armed is True
                    and not self._safe_hold_alt_hold_sent
                    and not self._gps_alt_hold_sent
                    and not (self._gps_episode and self._gps_cancelled)
                    and (safe_mode := self.actuator.safe_hold_mode_name()) is not None
                    and self.actuator.knows_mode(safe_mode)
                    and self._can_send_command(f"SET_MODE_{safe_mode}", t)):
                counter_frames.append(self.actuator.encode_set_mode(safe_mode))
                self._record_command(f"SET_MODE_{safe_mode}", t)
                self._ips_requested_mode = (safe_mode, t)
                self._safe_hold_alt_hold_sent = True
                self._add_action(t, "SAFE_HOLD_CMD", f"Counter-actuation dispatched: engaged {safe_mode} loiter")

            # Update inline sanitizer
            self.sanitizer.configure(
                active=True,
                quarantined_sysids=self._quarantined_sysids,
                sanitize_gps=sanitize_gps,
                sanitize_alt=sanitize_alt,
                lat_offset_deg=params.lat_offset_deg,
                lon_offset_deg=params.lon_offset_deg,
                alt_bias_m=params.alt_bias_m,
                rate_limit_active=rate_limit_active,
            )
        elif self.mode == DefenseMode.ADVISORY:
            if self._can_send_command("STATUSTEXT_ALERT", t):
                text = f"AEGIS: {sub_mode.value.upper()} ({asmt.threat_score:.2f})"
                counter_frames.append(self.actuator.encode_statustext(text))
                self._record_command("STATUSTEXT_ALERT", t)
                self._add_action(t, "STATUSTEXT", f"Dispatched HUD alert: {text}")

        return MitigationAction(
            t=t,
            mode=self.mode,
            state=self.state,
            sub_mode=sub_mode,
            params=params,
            clean_streak=self._clean_streak,
            recovery_target_ticks=self.recovery_clean_ticks,
            counter_frames=counter_frames,
            quarantined_sysids=frozenset(self._quarantined_sysids),
            sanitize_gps=sanitize_gps,
            sanitize_alt=sanitize_alt,
            ekf_switched=self._ekf_switched,
            last_command_sent=self._last_cmd_name,
            actions=list(self.action_history),
            summary=summary,
        )

    def _gps_ladder(self, frame: FeatureFrame, t: float, counter_frames: list[bytes]) -> None:
        """Software-only GPS response: confirm, warn, (switch EKF if a secondary is declared), else ALT_HOLD."""
        self._gps_episode = True
        self._gps_ticks += 1
        if self._gps_cancelled:
            return
        if self._gps_confirm_t is not None:
            for c in frame.commands_recent:
                if (c.command in _PILOT_MODE_COMMANDS and c.sysid in self.classifier.allowed_sysids
                        and c.recv_time >= self._gps_confirm_t):
                    self._gps_cancelled = True
                    self._add_action(t, "GPS_PILOT_OVERRIDE", f"Pilot mode command {c.command} from sysid {c.sysid} -> GPS ladder cancelled")
                    return
        if self._gps_confirm_t is None:
            if self._gps_ticks < self.gps_confirm_ticks:
                return
            self._gps_confirm_t = t
            self._add_action(t, "GPS_CONFIRMED", f"GPS fault confirmed after {self._gps_ticks} ticks")
            if self._can_send_command("STATUSTEXT_GPS", t):
                counter_frames.append(self.actuator.encode_statustext("AEGIS: GPS unreliable - do not trust position"))
                self._record_command("STATUSTEXT_GPS", t)
            if self.ekf_secondary_available and not self._ekf_switched and self._can_send_command("EKF_SWITCH_SECONDARY", t):
                counter_frames.append(self.actuator.encode_ekf_source_switch(source_set=2))
                self._record_command("EKF_SWITCH_SECONDARY", t)
                self._ekf_switched = True
                self._gps_switch_t = t
                self._add_action(t, "EKF_SWITCH", "Autopilot commanded to switch EKF to the declared non-GPS source set")
            return
        if self._gps_land_sent:
            return
        if self._gps_alt_hold_sent:
            if self._gps_altctl_rejected and frame.snapshot.armed is True:
                land_mode = self._controlled_descent_mode_name()
                if land_mode is not None and self._can_send_command(f"SET_MODE_{land_mode}", t):
                    frame_bytes = self.actuator.encode_set_mode(land_mode)
                    if frame_bytes:
                        counter_frames.append(frame_bytes)
                        self._record_command(f"SET_MODE_{land_mode}", t)
                        self._ips_requested_mode = (land_mode, t)
                        self._gps_land_sent = True
                        self._add_action(t, "GPS_LAND_FALLBACK", f"ALTCTL rejected -> {land_mode} (controlled vertical descent)")
            return
        if self._gps_switch_t is not None:
            # still in the threat branch here, so the threat persists; residual only documents it
            if (t - self._gps_switch_t) < self.gps_switch_check_s - 1e-6:
                return
            reason = f"EKF switch unconfirmed after {self.gps_switch_check_s:.0f}s (residual {frame.pos_residual_m:.1f}m)"
        else:
            if (t - self._gps_confirm_t) < self.gps_escalate_s - 1e-6:
                return
            reason = "no secondary position source"
        mode = frame.snapshot.flight_mode
        safe_mode = self.actuator.safe_hold_mode_name()
        dependent = bool(mode) and self.actuator.knows_mode(mode) and str(mode).upper() in _POSITION_DEPENDENT_MODES
        if frame.snapshot.armed is None and dependent and safe_mode is not None:
            self._note_armed_unknown(t, f"SET_MODE_{safe_mode}")
        if frame.snapshot.armed is not True or not dependent or safe_mode is None or not self.actuator.knows_mode(safe_mode):
            return
        if self._can_send_command(f"SET_MODE_{safe_mode}", t):
            counter_frames.append(self.actuator.encode_set_mode(safe_mode))
            self._record_command(f"SET_MODE_{safe_mode}", t)
            self._ips_requested_mode = (safe_mode, t)
            self._gps_alt_hold_sent = True
            self._add_action(t, "GPS_ALT_HOLD", f"{reason} -> {safe_mode} so the aircraft stops trusting GPS")

    def manual_override(self, action: str) -> MitigationAction:
        """Handle manual GCS operator override commands."""
        t = self._last_t or self.golden.anchor_t or 0.0
        counter_frames: list[bytes] = []
        if action == "safe_hold":
            self.state = MitigationState.SAFE_HOLD
            safe_mode = self.actuator.safe_hold_mode_name()
            if self.mode == DefenseMode.ACTIVE_IPS and safe_mode is not None and self.actuator.knows_mode(safe_mode):
                counter_frames.append(self.actuator.encode_set_mode(safe_mode))
                self._last_cmd_name = f"SET_MODE_{safe_mode}"
                self._ips_requested_mode = (safe_mode, t)
                summary = f"[AEGIS DEF] MANUAL OVERRIDE: Engaged SAFE_HOLD ({safe_mode})"
                self._add_action(t, "MANUAL_SAFE_HOLD", f"Pilot engaged manual SAFE_HOLD override ({safe_mode})")
            elif self.mode == DefenseMode.ACTIVE_IPS:
                summary = "[AEGIS DEF] MANUAL OVERRIDE: SAFE_HOLD state flagged (unmapped vehicle dialect; 0 mode frames sent)"
                self._add_action(t, "MANUAL_SAFE_HOLD", "Pilot engaged SAFE_HOLD state (mode unmapped for dialect)")
            elif self.mode == DefenseMode.ADVISORY:
                summary = "[AEGIS ADV] MANUAL OVERRIDE: SAFE_HOLD state flagged"
                self._add_action(t, "MANUAL_SAFE_HOLD", "Pilot flagged manual SAFE_HOLD advisory")
            else:
                summary = "[AEGIS IDS] MANUAL OVERRIDE: SAFE_HOLD flagged (0 bytes sent)"
                self._add_action(t, "MANUAL_SAFE_HOLD", "Operator flagged manual SAFE_HOLD state (passive)")
        elif action == "reset_quarantine":
            self._quarantined_sysids.clear()
            self.sanitizer.quarantined_sysids.clear()
            summary = "[AEGIS DEF] MANUAL OVERRIDE: Reset quarantined sysids"
            self._add_action(t, "RESET_QUARANTINE", "Pilot flushed quarantined system IDs")
        elif action == "ack_takeover":
            self.sanitizer.configure(active=False)
            self._sanitize_gps_latched = False
            self._gps_cancelled = True
            self._safe_hold_alt_hold_sent = True
            self.state = MitigationState.NOMINAL
            summary = "[AEGIS DEF] MANUAL OVERRIDE: Acknowledged pilot takeover (IPS mode commands cancelled)"
            self._add_action(t, "ACK_TAKEOVER", "Pilot acknowledged takeover -> Reset to nominal baseline")
        else:
            summary = f"[AEGIS DEF] Unknown override action '{action}'"

        return MitigationAction(
            t=t,
            mode=self.mode,
            state=self.state,
            sub_mode=AttackSubMode.NONE,
            params=AttackParameters(),
            counter_frames=counter_frames,
            quarantined_sysids=frozenset(self._quarantined_sysids),
            last_command_sent=self._last_cmd_name,
            actions=list(self.action_history),
            summary=summary,
        )
