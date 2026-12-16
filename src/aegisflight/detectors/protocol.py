"""Detector A — protocol / rule engine.

Stateless per-frame rules over MAVLink transport behaviour: aggregate message
rate, per-source sequence gaps, rogue system IDs, heartbeat / GPS liveness,
message signing, and command provenance. Each rule contributes a normalised
sub-score and a vote for the attack class it implies; the detector's score is
the strongest sub-score.
"""

from __future__ import annotations

from functools import lru_cache

from ..core.enums import AttackType, DetectorName
from ..core.types import DetectorResult
from ..features.extractor import FeatureFrame
from ..mavlink.codec import command_name_from_id as _command_name_from_id
from ..mitigation.semantic_firewall import DEFAULT_PROTECTED_PARAM_PREFIXES
from .base import Detector, ramp

# the MAV_CMD id -> name table is static, but the lookup scans ``dir(mavlink)`` (~0.3 ms): memoise it
command_name_from_id = lru_cache(maxsize=1024)(_command_name_from_id)

_NEVER_SEEN_S = 999.0  # FeatureExtractor sentinel age for "no such message received yet"
# Protocol messages / commands that legitimately throttle ArduPilot/PX4 telemetry streams (M3).
_STARVATION_SUPPRESS_MSGS = frozenset({
    "PARAM_VALUE", "PARAM_REQUEST_LIST", "PARAM_REQUEST_READ", "PARAM_SET",
    "MISSION_ITEM", "MISSION_ITEM_INT", "MISSION_REQUEST", "MISSION_REQUEST_INT",
    "MISSION_COUNT", "MISSION_ACK", "REQUEST_DATA_STREAM",
})
_STREAM_RATE_COMMANDS = frozenset({66, 511})  # REQUEST_DATA_STREAM, MAV_CMD_SET_MESSAGE_INTERVAL
_STARVATION_SUPPRESS_HOLD_S = 5.0


class ProtocolDetector(Detector):
    name = DetectorName.PROTOCOL

    def __init__(self, cfg: dict) -> None:
        p = cfg
        self.expected_sysids = set(p.get("expected_sysids", [1]))
        self.expected_gcs = set(p.get("expected_gcs_sysids", [255, 254]))
        self.autopilot_compid = int(p.get("autopilot_compid", 1))
        self.hb_timeout = float(p.get("heartbeat_timeout_s", 3.0))
        self.max_rate = float(p.get("max_msg_rate_hz", 400.0))
        self.nominal_rate = float(p.get("nominal_msg_rate_hz", 28.0))
        self.spike_factor = float(p.get("msg_rate_spike_factor", 3.0))
        self.max_seq_gap = float(p.get("max_seq_gap", 30))
        self.gps_dropout = float(p.get("gps_dropout_s", 2.0))
        self.sensitive = set(p.get("sensitive_commands", []))
        self.burst_max = int(p.get("command_burst_max", 4))
        self.require_signing = bool(p.get("require_signing", False))
        self.signing_settle_s = float(p.get("signing_settle_s", 0.0))
        self.unsigned_allowed = self._parse_unsigned_allowed(p.get("unsigned_allowed"))
        self._sig_t0: float | None = None
        self._sig_verified_streams: set[tuple[int, int, int]] = set()
        self._signing_ctx: tuple[
            dict[tuple[int, str], int],
            dict[tuple[int, int, int], int] | None,
            set[tuple[int, int, int]] | None,
            dict[tuple[int, int], set[str]],
        ] | None = None
        self.cadence_guard_enabled = bool(p.get("cadence_guard_enabled", False))
        self.cadence_min_interval_s = float(p.get("cadence_min_interval_s", 1.5))
        self.semantic_link_attribution = bool(p.get("semantic_link_attribution", False))
        self.semantic_link_min_rate_hz = float(p.get("semantic_link_min_rate_hz", 5.0))
        self._last_cmd_seen: dict[tuple[int, int], float] = {}
        # (sysid, recv_time) of disarm commands not yet checkable (armed state not confirmed True).
        self._disarm_pending: set[tuple[int, float]] = set()
        # GNSS fix loss (jamming / receiver denial): fix_type < min_fix_type or
        # satellites < min_satellites for >= gnss_loss_ticks consecutive decisions.
        self.min_fix_type = int(p.get("min_gnss_fix_type", 3))
        self.min_sats = int(p.get("min_gnss_satellites", 5))
        self.gnss_loss_ticks = int(p.get("gnss_loss_ticks", 5))
        self._gnss_bad = 0
        # Has a valid fix (the rule's own healthy condition) ever been observed?
        self._gnss_ever_valid = False
        gnss_policy = str(p.get("gnss_never_acquired_policy", "dos")).lower()
        if gnss_policy not in ("coverage", "dos"):
            raise ValueError(
                f"gnss_never_acquired_policy must be 'coverage' or 'dos', got {gnss_policy!r}"
            )
        self.gnss_never_acquired_policy = gnss_policy
        # Start-of-stream grace (default 0): for this many seconds after the first
        # decision a NEVER-received heartbeat / position stream is not a liveness fault. It
        # combines with the elapsed-time gate below as a maximum, not a sum: the later of the two
        # decides. Once a message has been seen, staleness is judged on its measured age as before.
        self.startup_grace_s = float(p.get("startup_grace_s", 0.0))
        # GPS position policy (user decision 2026-10-15, "Coverage, not attack"). Default False:
        # a link that has NEVER delivered GLOBAL_POSITION_INT is a reported coverage condition
        # (score 0, no vote, a "coverage: ..." evidence line), not scored as attack evidence (the IDS cannot
        # tell why the stream is absent; see docs/DETECTION.md, security consequence). True: the
        # profile declares position as required, and a never-received stream is the DOS-voting
        # "GPS dropout: never received" fault, shaped by the two knobs below. GPS lost after
        # having been seen is a DOS fault under either setting.
        self.require_global_position = bool(p.get("require_global_position", False))
        # Never-seen GPS knobs (apply only when require_global_position is True): re-attribute
        # the vote (``never_seen_gps_vote``, e.g. MAVLINK_ANOMALY) and cap the score
        # (``never_seen_gps_max_score``). The cap is floored at 0.5, which guarantees DETECTOR-level
        # reporting (this detector triggers, score >= 0.5, evidence on the decision). It does NOT
        # guarantee a fused threat / operator alert: 0.5 x the max-normalised protocol fusion weight
        # (0.30/0.34) = 0.441 is below fusion.threat_threshold (0.45), so at the floor the
        # assessment is threat=False WHEN PROTOCOL IS THE ONLY CONTRIBUTING DETECTOR. Under the
        # noisy-OR a small ML (>= ~0.034) or physics (>= ~0.016) score lifts it past 0.45.
        self.never_seen_gps_vote = AttackType[str(p.get("never_seen_gps_vote", "DOS"))]
        self.never_seen_gps_max = max(0.5, min(1.0, float(p.get("never_seen_gps_max_score", 1.0))))
        self._t0: float | None = None
        # Link-rate baseline (default OFF, so Stage-1 / SIM / replay behave exactly as before). When
        # on, the link's own normal message rate is learned over ``rate_learn_s`` after the first
        # heartbeat and the rate thresholds are raised (never lowered) from it, then frozen.
        self.auto_rate_baseline = bool(p.get("auto_rate_baseline", False))
        self.rate_learn_s = float(p.get("rate_learn_s", 20.0))
        self._cfg_nominal = self.nominal_rate
        self._cfg_max = self.max_rate
        self._learn_t0: float | None = None
        self._learn_samples: list[float] = []
        self._learn_times: list[float] = []
        self._learn_extra = 0.0
        self._learn_done = not self.auto_rate_baseline
        self._learn_note: str | None = None
        # A GCS that connects (and asks for its telemetry streams) AFTER the first heartbeat raises the link's
        # normal rate by an order of magnitude, so a one-shot baseline learned before that is too low. A stable
        # plateau above the spike threshold that lasts ``rate_relearn_s`` (and stays below the configured hard
        # flood limit, which is never relaxed) is adopted as the new baseline, at most twice per session.
        self.rate_relearn_s = float(p.get("rate_relearn_s", 30.0))
        self._plateau: list[tuple[float, float]] = []
        self._plateau_dips = 0
        self._relearns = 0
        # Per-message heartbeat flood, telemetry-stream starvation (suspension DoS), and corrupt/bad-CRC bursts
        self.max_heartbeat_rate_hz = float(p.get("max_heartbeat_rate_hz", 60.0))
        self.stream_starvation_ratio = float(p.get("stream_starvation_ratio", 0.15))
        self.stream_starvation_s = float(
            p.get("stream_starvation_s", 3.0 if self.auto_rate_baseline else 0.0)
        )
        self._starve_since: float | None = None
        self._starve_suppress_until: float = -1e9
        self.max_bad_frame_rate_hz = float(p.get("max_bad_frame_rate_hz", 5.0))
        self.semantic_firewall_enabled = bool(p.get("semantic_firewall_enabled", False))
        self.gnss_clock_skew_enabled = bool(p.get("gnss_clock_skew_enabled", False))
        self.gnss_clock_max_jump_s = float(p.get("gnss_clock_max_jump_s", 5.0))

    @staticmethod
    def _parse_unsigned_allowed(raw: object) -> list[tuple[int | None, str]]:
        if raw is None:
            return [(51, "RADIO_STATUS")]
        out: list[tuple[int | None, str]] = []
        if isinstance(raw, (list, tuple)):
            for item in raw:
                if isinstance(item, dict):
                    sid = None if item.get("sysid") is None else int(item["sysid"])
                    msg = str(item.get("msg", "*")).upper()
                    out.append((sid, msg))
                elif isinstance(item, (list, tuple)) and len(item) == 2:
                    sid = None if item[0] is None else int(item[0])
                    out.append((sid, str(item[1]).upper()))
        return out

    def _is_unsigned_allowed(self, sysid: int, msgname: str) -> bool:
        m_up = msgname.upper()
        for allow_sysid, allow_msg in self.unsigned_allowed:
            if (allow_sysid is None or allow_sysid == sysid) and (allow_msg in ("*", m_up)):
                return True
        return False

    def observe_signing_context(
        self,
        *,
        unsigned_events: dict[tuple[int, str], int] | None = None,
        sig_invalid_streams: dict[tuple[int, int, int], int] | None = None,
        sig_verified_streams: set[tuple[int, int, int]] | None = None,
        source_msgs: dict[tuple[int, int], set[str]] | None = None,
    ) -> None:
        """Supply per-window signing and per-source message context without changing FeatureFrame."""
        self._signing_ctx = (
            dict(unsigned_events or {}),
            (dict(sig_invalid_streams) if sig_invalid_streams is not None else None),
            (set(sig_verified_streams) if sig_verified_streams is not None else None),
            {k: set(v) for k, v in (source_msgs or {}).items()},
        )

    def _relearn_plateau(self, t: float, rate: float, spike: float) -> None:
        if self._relearns >= 2 or rate >= self._cfg_max:
            self._plateau.clear()
            self._plateau_dips = 0
            return
        if rate <= spike:
            # Tolerate up to 2 consecutive shallow dips near the spike boundary so single-tick jitter
            # does not restart the 30 s plateau timer; deep drops or sustained dips still reset it.
            if self._plateau and rate >= 0.75 * spike and self._plateau_dips < 2:
                self._plateau_dips += 1
                return
            self._plateau.clear()
            self._plateau_dips = 0
            return
        self._plateau_dips = 0
        self._plateau.append((t, rate))
        if t - self._plateau[0][0] < self.rate_relearn_s:
            return
        rates = sorted(r for _, r in self._plateau)
        if rates[-1] > 2.0 * rates[0]:  # not stable: a burst, not a new normal
            self._plateau = [(t, rate)]
            return
        med = rates[len(rates) // 2]
        self.nominal_rate = max(self.nominal_rate, med)
        self._relearns += 1
        self._plateau.clear()
        self._plateau_dips = 0
        self._learn_note = (f"link message-rate baseline re-learned after a stable plateau: nominal {self.nominal_rate:.0f} msg/s "
                            f"(hard flood limit {self.max_rate:.0f} unchanged)")

    def _stable_tail(self, t_end: float) -> list[float] | None:
        """Rates of the last few seconds of the learning window when they form a stable plateau, else None."""
        cut = t_end - min(5.0, 0.25 * self.rate_learn_s)
        tail = [r for t, r in zip(self._learn_times, self._learn_samples, strict=True) if t >= cut]
        if len(tail) < 3 or max(tail) > 2.0 * min(tail):
            return None
        return tail

    def _learn_rate(self, frame: FeatureFrame) -> bool:
        """Advance baseline learning; True while learning (rate alarms suppressed)."""
        if self._learn_done:
            return False
        if not (frame.heartbeat_seen if frame.heartbeat_seen is not None else frame.heartbeat_age_s < _NEVER_SEEN_S):
            return True  # learning starts at the first heartbeat
        if self._learn_t0 is None:
            self._learn_t0 = frame.t
        if frame.t - self._learn_t0 < self.rate_learn_s + self._learn_extra:
            if frame.msg_rate_hz > 0.0:
                self._learn_samples.append(float(frame.msg_rate_hz))
                self._learn_times.append(float(frame.t))
            return True
        self._learn_done = True
        xs = sorted(self._learn_samples)
        if not xs:
            self._learn_note = "link message-rate baseline learning rejected (no rate samples); configured thresholds kept"
            return False
        med = xs[len(xs) // 2] if len(xs) % 2 else 0.5 * (xs[len(xs) // 2 - 1] + xs[len(xs) // 2])
        p95 = xs[min(len(xs) - 1, int(0.95 * len(xs)))]
        if xs[-1] <= self._cfg_max and p95 > min(5.0, self.spike_factor) * med:
            # A step or temporary dip (e.g., GCS connecting part-way through, or ArduPilot slowing telemetry
            # 4x during a slow mission upload): adopt the final plateau only once it has settled near the
            # upper rate, otherwise grant one extension window so a slow upload can finish.
            tail = self._stable_tail(frame.t)
            tail_med = sorted(tail)[len(tail) // 2] if tail is not None else None
            tail_settled = tail_med is not None and tail_med >= 0.7 * p95
            if not tail_settled and self._learn_extra == 0.0:
                self._learn_extra = self.rate_learn_s
                self._learn_done = False
                if frame.msg_rate_hz > 0.0:
                    self._learn_samples.append(float(frame.msg_rate_hz))
                    self._learn_times.append(float(frame.t))
                return True
            if tail_settled and tail_med is not None:
                self.nominal_rate = max(self._cfg_nominal, tail_med)
                self.max_rate = max(self._cfg_max, 4.0 * tail_med)
                self._learn_note = (
                    f"link message-rate baseline learned from the final plateau after a step (median {med:.0f} -> "
                    f"{tail_med:.0f} msg/s): nominal {self.nominal_rate:.0f}, flood limit {self.max_rate:.0f} (frozen)"
                )
                return False
        if xs[-1] > self._cfg_max or p95 > 5.0 * med:
            self._learn_note = (
                f"link message-rate baseline learning rejected (peak {xs[-1]:.0f} msg/s, p95 {p95:.0f}, "
                f"median {med:.0f}: looks like a flood); configured thresholds kept"
            )
            return False
        self.nominal_rate = max(self._cfg_nominal, med)
        self.max_rate = max(self._cfg_max, 4.0 * med)
        self._learn_note = (
            f"link message-rate baseline learned: median {med:.0f} msg/s -> nominal {self.nominal_rate:.0f}, "
            f"flood limit {self.max_rate:.0f} (frozen)"
        )
        return False

    def process(self, frame: FeatureFrame) -> DetectorResult:
        ctx = self._signing_ctx
        self._signing_ctx = None
        if ctx is not None:
            unsigned_events, sig_invalid_streams, sig_verified_streams, source_msgs = ctx
        else:
            unsigned_events, sig_invalid_streams, sig_verified_streams, source_msgs = {}, None, None, {}

        evidence: list[str] = []
        votes: dict[AttackType, float] = {}
        signals: dict[str, float] = {}
        score = 0.0

        def bump(attack: AttackType, s: float) -> None:
            nonlocal score
            votes[attack] = max(votes.get(attack, 0.0), s)
            score = max(score, s)

        # ---- message-rate flood (DoS) ----
        rate = frame.msg_rate_hz
        learning = self._learn_rate(frame)
        spike = self.nominal_rate * self.spike_factor
        if learning:
            if frame.heartbeat_seen is not False and self._learn_t0 is not None:
                evidence.append("coverage: learning link message-rate baseline (rate alarms suppressed)")
            spike = float("inf")
        if learning and rate < self.max_rate:
            pass  # a rate above the configured hard limit is still a flood while the baseline is being learned
        elif rate >= self.max_rate:
            bump(AttackType.DOS, 1.0)
            evidence.append(f"message flood: {rate:.0f} msg/s ≥ hard limit {self.max_rate:.0f}")
        elif rate > spike:
            s = ramp(rate, spike, self.max_rate)
            bump(AttackType.DOS, max(0.6, s))
            evidence.append(
                f"message-rate spike: {rate:.0f} msg/s > {self.spike_factor:.0f}×nominal "
                f"({spike:.0f})"
            )
        if self.auto_rate_baseline and self._learn_done and not learning:
            self._relearn_plateau(frame.t, rate, spike)
        signals["msg_rate_hz"] = rate

        # ---- per-message heartbeat flood (defeats boot-time flood during rate learning) ----
        hb_rate = float(getattr(frame, "heartbeat_rate_hz", 0.0))
        if self.max_heartbeat_rate_hz > 0.0 and hb_rate > self.max_heartbeat_rate_hz:
            s = ramp(hb_rate, self.max_heartbeat_rate_hz, self.max_heartbeat_rate_hz * 4.0)
            bump(AttackType.DOS, max(0.8, s))
            evidence.append(f"heartbeat flood: {hb_rate:.0f} Hz > {self.max_heartbeat_rate_hz:.0f} Hz")
        signals["heartbeat_rate_hz"] = hb_rate

        # ---- telemetry-stream starvation / suspension DoS ----
        # Suppress during legitimate param/mission transfers or after trusted stream-rate requests (M3).
        _has_xfer_msg = any(
            m.upper() in _STARVATION_SUPPRESS_MSGS
            for msgs in source_msgs.values()
            for m in msgs
        )
        _has_trusted_rate_cmd = any(
            c.command in _STREAM_RATE_COMMANDS
            and (c.sysid in self.expected_gcs or c.sysid in self.expected_sysids)
            for c in frame.commands_recent
        )
        if _has_xfer_msg or _has_trusted_rate_cmd or bool(getattr(frame, "param_writes_recent", ())):
            self._starve_suppress_until = max(self._starve_suppress_until, frame.t + _STARVATION_SUPPRESS_HOLD_S)
        if (
            self.stream_starvation_s > 0.0
            and self._learn_done
            and not learning
            and self.nominal_rate >= 25.0
        ):
            starve_thr = self.nominal_rate * self.stream_starvation_ratio
            hb_alive = frame.heartbeat_seen is True and frame.heartbeat_age_s <= self.hb_timeout
            if frame.t <= self._starve_suppress_until:
                self._starve_since = None
            elif rate < starve_thr and (rate > 0.0 or hb_alive):
                if self._starve_since is None:
                    self._starve_since = frame.t
                elif (frame.t - self._starve_since) >= self.stream_starvation_s:
                    bump(AttackType.DOS, 0.75)
                    evidence.append(
                        f"telemetry stream starved: {rate:.1f} msg/s < "
                        f"{self.stream_starvation_ratio * 100:.0f}% of baseline {self.nominal_rate:.0f}"
                    )
            else:
                self._starve_since = None

        # ---- corrupt / bad-CRC frame burst ----
        bad_rate = float(getattr(frame, "bad_frame_rate_hz", 0.0))
        if self.max_bad_frame_rate_hz > 0.0 and bad_rate >= self.max_bad_frame_rate_hz:
            s = ramp(bad_rate, self.max_bad_frame_rate_hz, self.max_bad_frame_rate_hz * 4.0)
            bump(AttackType.MAVLINK_ANOMALY, max(0.75, s))
            evidence.append(
                f"corrupt/bad-CRC frame burst: {bad_rate:.1f}/s >= {self.max_bad_frame_rate_hz:.0f}/s"
            )
        signals["bad_frame_rate_hz"] = bad_rate

        # ---- sequence gaps (loss / scramble / flood) ----
        if frame.max_seq_gap > self.max_seq_gap:
            s = ramp(frame.max_seq_gap, self.max_seq_gap, self.max_seq_gap * 4)
            # attribute to DoS if the rate is also elevated, else a MAVLink anomaly
            attack = AttackType.DOS if (rate > spike and not learning) else AttackType.MAVLINK_ANOMALY
            bump(attack, max(0.55, s))
            evidence.append(f"sequence gap {frame.max_seq_gap} > {self.max_seq_gap:.0f}")
        signals["max_seq_gap"] = float(frame.max_seq_gap)

        # ---- rogue sources ----
        cmd_src = {(c.sysid, c.compid) for c in frame.commands_recent}
        rogue_telemetry = [
            (s, c)
            for (s, c) in frame.sources
            if s not in self.expected_sysids
            and s not in self.expected_gcs
            and (s, c) not in cmd_src
            and not (source_msgs.get((s, c)) and all(self._is_unsigned_allowed(s, m) for m in source_msgs[(s, c)]))
        ]
        if rogue_telemetry:
            bump(AttackType.MAVLINK_ANOMALY, 0.9)
            shown = rogue_telemetry[:16]
            extra = f" (+{len(rogue_telemetry) - 16} more)" if len(rogue_telemetry) > 16 else ""
            evidence.append(
                "rogue telemetry source(s): "
                + ", ".join(f"sys{s}/comp{c}" for s, c in shown)
                + extra
            )
        signals["n_sources"] = float(frame.n_sources)

        # ---- liveness (heartbeat / GPS dropout -> DoS/blackout) ----
        if self._t0 is None:
            self._t0 = frame.t
        elapsed = frame.t - self._t0
        in_grace = self.startup_grace_s > 0.0 and elapsed < self.startup_grace_s
        # "never received" is read from the explicit extractor flags when present; hand-built
        # frames (flags None) fall back to the 999 s sentinel, as before. For a NEVER-received
        # stream the elapsed monitoring time decides WHEN it may be a fault (only once monitoring
        # has run longer than the rule's own timeout); the SCORE still comes from the age ramp
        # below, which is 1.0 for extractor frames (age = the 999 s sentinel).
        hb_never = (
            (not frame.heartbeat_seen)
            if frame.heartbeat_seen is not None
            else frame.heartbeat_age_s >= _NEVER_SEEN_S
        )
        gps_never = (
            (not frame.gps_seen) if frame.gps_seen is not None else frame.gps_age_s >= _NEVER_SEEN_S
        )
        transport_fault = (frame.transport_connected is False) and (not hb_never)
        transport_note: str | None = None
        if transport_fault:
            # Disconnected local serial/socket port -> silence is a local transport fault,
            # not an RF jamming / blackout attack.
            hb_fault = False
            gps_fault_now = False
            self._gnss_bad = 0
            transport_note = "transport_fault: local telemetry port disconnected (not RF attack)"
        else:
            hb_fault = (
                elapsed > self.hb_timeout and not in_grace
                if hb_never
                else frame.heartbeat_age_s > self.hb_timeout
            )
            gps_fault_now = (
                elapsed > self.gps_dropout and not in_grace
                if gps_never
                else frame.gps_age_s > self.gps_dropout
            )
        if hb_fault:
            s = ramp(frame.heartbeat_age_s, self.hb_timeout, self.hb_timeout * 2)
            # (#22) When other telemetry channels remain healthy and frames continue arriving,
            # selective heartbeat starvation is packet loss (MAVLINK_ANOMALY) rather than blackout (DOS).
            selective_loss = (
                self.semantic_link_attribution
                and not hb_never
                and not gps_fault_now
                and rate >= self.semantic_link_min_rate_hz
            )
            bump(AttackType.MAVLINK_ANOMALY if selective_loss else AttackType.DOS, max(0.6, s))
            if hb_never:
                evidence.append(
                    "heartbeat stale (never received: no HEARTBEAT since monitoring began) "
                    f"> {self.hb_timeout:.1f}s"
                )
            else:
                evidence.append(
                    f"heartbeat stale {frame.heartbeat_age_s:.1f}s > {self.hb_timeout:.1f}s"
                )
        coverage: str | None = None
        if gps_never and not self.require_global_position:
            # coverage condition: no vote, no score (exact substring matched by acceptance tests).
            # Appended LAST (just before return), so it never heads an alert raised by another rule.
            raw = {True: "GPS_RAW_INT present", False: "GPS_RAW_INT never received"}.get(
                frame.gps_raw_seen, "GPS_RAW_INT presence unknown"
            )
            coverage = (
                f"coverage: GLOBAL_POSITION_INT never received ({raw}); position-dependent checks "
                "inactive; not attack evidence under this profile "
                "(protocol.require_global_position=false)"
            )
        elif gps_fault_now:
            s = max(0.5, ramp(frame.gps_age_s, self.gps_dropout, self.gps_dropout * 3))
            if gps_never:
                bump(self.never_seen_gps_vote, min(s, self.never_seen_gps_max))
                evidence.append(
                    "GPS dropout: never received (no GLOBAL_POSITION_INT since monitoring began;"
                    f" incomplete telemetry, not a measured dropout) > {self.gps_dropout:.1f}s"
                )
            else:
                bump(AttackType.DOS, s)
                evidence.append(f"GPS dropout {frame.gps_age_s:.1f}s > {self.gps_dropout:.1f}s")

        # ---- GNSS fix loss (navigation-channel denial / jamming) ----
        gnss_coverage: str | None = None
        snap = frame.snapshot
        fix, sats = snap.gps_fix_type, snap.satellites
        # sats None with a fix report = satellite count unknown (MAVLink 255): judge the fix type alone
        if fix is not None and (fix < self.min_fix_type or (sats is not None and sats < self.min_sats)):
            self._gnss_bad += 1
        else:
            self._gnss_bad = 0
            if fix is not None:
                self._gnss_ever_valid = True
        if self._gnss_bad >= self.gnss_loss_ticks:
            if self._gnss_ever_valid:  # exact text parsed by scripts/sitl/make_p2n_summary.py
                bump(AttackType.DOS, 0.7)
                evidence.append(f"GNSS fix lost: fix_type={fix}, satellites={sats} "
                                f"for {self._gnss_bad} decisions")
            elif self.gnss_never_acquired_policy == "dos":
                bump(AttackType.DOS, 0.7)
                evidence.append(f"GNSS fix never acquired: fix_type={fix}, satellites={sats} "
                                f"for {self._gnss_bad} decisions (no valid fix since monitoring began)")
            else:
                gnss_coverage = (
                    f"coverage: GNSS fix never acquired (fix_type={fix}, satellites={sats} "
                    f"for {self._gnss_bad} decisions; no valid fix since monitoring began); "
                    "not attack evidence under this profile"
                )
        signals["gnss_bad_ticks"] = float(self._gnss_bad)

        # ---- command provenance (injection) ----
        unexpected = [
            c
            for c in frame.commands_recent
            if c.sysid not in self.expected_gcs
            and not (c.sysid in self.expected_sysids and c.compid == self.autopilot_compid)
        ]
        if unexpected:
            names = {command_name_from_id(c.command) for c in unexpected}
            sensitive_hit = names & self.sensitive
            s = 0.9 if sensitive_hit else 0.65
            if len(unexpected) > self.burst_max:
                s = max(s, 0.95)
            bump(AttackType.COMMAND_INJECTION, s)
            src = {(c.sysid, c.compid) for c in unexpected}
            ev = (
                f"{len(unexpected)} command(s) from unexpected source "
                + ", ".join(f"sys{a}/comp{b}" for a, b in src)
            )
            if sensitive_hit:
                ev += f"; sensitive: {', '.join(sorted(sensitive_hit))}"
            evidence.append(ev)
        signals["cmd_rate_hz"] = frame.cmd_rate_hz

        # ---- state-aware command cadence guard (unsigned replay & mid-air disarm protection) ----
        # A disarm held back because the armed state was not yet confirmed True is re-checked on
        # later decisions, but only while the command is still in the sliding window.
        if self._disarm_pending:
            live = {(c.sysid, c.recv_time) for c in frame.commands_recent}
            self._disarm_pending &= live
        if frame.commands_recent:
            high_risk_cmds = {400, 176, 20, 21}  # ARM_DISARM, DO_SET_MODE, RTL, LAND
            seen_in_window: dict[tuple[int, int], float] = {}
            for c in frame.commands_recent:
                if c.command not in high_risk_cmds:
                    continue
                key = (c.sysid, c.command)
                pend_key = (c.sysid, c.recv_time)
                last = self._last_cmd_seen.get(key)
                already = last is not None and c.recv_time <= last
                if already and pend_key not in self._disarm_pending:
                    continue  # already evaluated on an earlier decision (commands_recent is a sliding window)
                prev_t = seen_in_window.get(key, last)
                if (
                    not already
                    and self.cadence_guard_enabled
                    and prev_t is not None
                    and 0.0 < (c.recv_time - prev_t) < self.cadence_min_interval_s
                ):
                    bump(AttackType.COMMAND_INJECTION, 0.90)
                    evidence.append(
                        f"duplicate high-risk command {command_name_from_id(c.command)} "
                        f"from sys{c.sysid} violates operator cadence "
                        f"(Δt={c.recv_time - prev_t:.2f}s < {self.cadence_min_interval_s:.1f}s)"
                    )
                if c.command == 400 and (not c.params or c.params[0] == 0.0):
                    is_force_disarm = len(c.params) >= 2 and c.params[1] == 21196.0
                    airborne = (snap.groundspeed or 0.0) > 1.0 or (snap.rel_alt or 0.0) > 0.5
                    if not snap.armed:
                        # Armed state unknown (None) or possibly stale-False (heartbeat is ~1 Hz):
                        # do not consume this command; re-check while it is in the window.
                        self._disarm_pending.add(pend_key)
                    else:
                        self._disarm_pending.discard(pend_key)
                        if is_force_disarm or (self.cadence_guard_enabled and airborne):
                            bump(AttackType.COMMAND_INJECTION, 0.95)
                            reason = "force-disarm (param2=21196)" if is_force_disarm else "mid-air motor disarm"
                            evidence.append(
                                f"state-aware cadence guard: {reason} (sys{c.sysid}) "
                                f"at groundspeed={snap.groundspeed or 0.0:.1f} m/s, rel_alt={snap.rel_alt or 0.0:.1f} m"
                            )
                if already:
                    continue
                seen_in_window[key] = c.recv_time
                if key not in self._last_cmd_seen and len(self._last_cmd_seen) >= 512:
                    self._last_cmd_seen.pop(next(iter(self._last_cmd_seen)))
                self._last_cmd_seen[key] = c.recv_time

        # ---- airborne semantic firewall (PARAM_SET / geofence mutations while armed) ----
        if self.semantic_firewall_enabled and snap.armed:
            for _pt, psys, _pcomp, pid, _pval in frame.param_writes_recent:
                up = pid.upper()
                if any(up.startswith(pref) for pref in DEFAULT_PROTECTED_PARAM_PREFIXES):
                    bump(AttackType.COMMAND_INJECTION, 0.90)
                    evidence.append(
                        f"semantic firewall: protected parameter write {pid} from sys{psys} while armed"
                    )
            for _ft, fsys, _fcomp, fname, fcnt in frame.fence_changes_recent:
                bump(AttackType.COMMAND_INJECTION, 0.90)
                evidence.append(
                    f"semantic firewall: armed geofence mutation {fname} (count={fcnt}) from sys{fsys}"
                )

        # ---- GNSS-vs-monotonic clock skew (SDR spoofing signature) ----
        if self.gnss_clock_skew_enabled:
            if frame.gnss_clock_backward:
                bump(AttackType.GPS_SPOOFING, 0.90)
                evidence.append("GNSS receiver clock stepped backward against monotonic companion clock")
            elif frame.gnss_clock_jump_s is not None and frame.gnss_clock_jump_s >= self.gnss_clock_max_jump_s:
                signals["gnss_clock_jump_s"] = frame.gnss_clock_jump_s
                bump(AttackType.GPS_SPOOFING, 0.80)
                evidence.append(
                    f"GNSS clock-skew jump {frame.gnss_clock_jump_s:.2f}s >= {self.gnss_clock_max_jump_s:.1f}s"
                )

        # ---- signing policy (#19: per-stream bootstrap settle + per-source unsigned allowlist) ----
        settling_note: str | None = None
        if self.require_signing:
            if self._sig_t0 is None:
                self._sig_t0 = frame.t
            if sig_verified_streams:
                # Settle window closes permanently for verified streams; never re-opens.
                for sk in sig_verified_streams:
                    if len(self._sig_verified_streams) < 512 or sk in self._sig_verified_streams:
                        self._sig_verified_streams.add(sk)

            # 1) Invalid / rejected signatures (with per-stream bootstrap settle window)
            if sig_invalid_streams is not None:
                settled_invalid = 0
                settling_streams: list[tuple[int, int, int]] = []
                for skey, cnt in sorted(sig_invalid_streams.items()):
                    if cnt <= 0:
                        continue
                    in_settle = (
                        skey not in self._sig_verified_streams
                        and (frame.t - self._sig_t0) < self.signing_settle_s
                    )
                    if in_settle:
                        settling_streams.append(skey)
                    else:
                        settled_invalid += cnt
                tracked_total = sum(sig_invalid_streams.values())
                if frame.sig_invalid_count > tracked_total:
                    if (frame.t - self._sig_t0) >= self.signing_settle_s:
                        settled_invalid += frame.sig_invalid_count - tracked_total
                if settling_streams:
                    settling_note = (
                        "coverage: signing bootstrap settling for stream(s) "
                        + ", ".join(f"sys{a}/comp{b}/link{c}" for a, b, c in settling_streams)
                    )
            else:
                # Hand-built synthetic FeatureFrame without stream tracking
                settled_invalid = frame.sig_invalid_count

            if settled_invalid > 0:
                bump(AttackType.COMMAND_INJECTION, 0.95)
                evidence.append(f"{settled_invalid} frame(s) failed MAVLink-2 signature verification")

            # 2) Decoded unsigned messages checked per source against unsigned_allowed
            if unsigned_events:
                cmd_msgs = {"COMMAND_LONG", "COMMAND_INT", "SET_MODE"}
                unexpected_uns: list[tuple[int, str, int]] = []
                unexpected_cmd: list[tuple[int, str, int]] = []
                for (usys, umsg), ucnt in sorted(unsigned_events.items()):
                    if ucnt <= 0 or self._is_unsigned_allowed(usys, umsg):
                        continue
                    if umsg.upper() in cmd_msgs:
                        unexpected_cmd.append((usys, umsg, ucnt))
                    else:
                        unexpected_uns.append((usys, umsg, ucnt))
                if unexpected_cmd:
                    bump(AttackType.COMMAND_INJECTION, 0.95)
                    evidence.append(
                        "unsigned command frame(s) rejected by signing policy: "
                        + ", ".join(f"sys{s}:{m}(x{c})" for s, m, c in unexpected_cmd)
                    )
                if unexpected_uns:
                    bump(AttackType.MAVLINK_ANOMALY, 0.5)
                    evidence.append(
                        "unsigned messages from unexpected source(s): "
                        + ", ".join(f"sys{s}:{m}(x{c})" for s, m, c in unexpected_uns)
                    )
            elif ctx is None and frame.signed_ratio < 1.0:
                # Hand-built synthetic FeatureFrame fallback (no per-source counts attached)
                bump(AttackType.MAVLINK_ANOMALY, 0.5)
                evidence.append(f"unsigned messages present (signed ratio {frame.signed_ratio:.2f})")

        if settling_note is not None:
            evidence.append(settling_note)
        if self._learn_note is not None and "rejected" in self._learn_note:
            evidence.append(f"coverage: {self._learn_note}")
        if coverage is not None:  # score-0 coverage note: always the last protocol evidence item
            evidence.append(coverage)
        if gnss_coverage is not None:
            evidence.append(gnss_coverage)
        if transport_note is not None:
            evidence.append(transport_note)

        return DetectorResult(
            detector=self.name,
            score=score,
            triggered=score >= 0.5,
            evidence=evidence,
            attack_votes=votes,
            signals=signals,
        )

    def reset(self) -> None:
        self._gnss_bad = 0
        self._gnss_ever_valid = False
        self._t0 = None
        self._sig_t0 = None
        self._sig_verified_streams.clear()
        self._signing_ctx = None
        self._last_cmd_seen.clear()
        self._disarm_pending.clear()
        self.nominal_rate, self.max_rate = self._cfg_nominal, self._cfg_max
        self._learn_t0 = None
        self._learn_samples.clear()
        self._learn_times.clear()
        self._learn_extra = 0.0
        self._learn_done = not self.auto_rate_baseline
        self._learn_note = None
        self._plateau.clear()
        self._plateau_dips = 0
        self._relearns = 0
        self._starve_since = None
        self._starve_suppress_until = -1e9
