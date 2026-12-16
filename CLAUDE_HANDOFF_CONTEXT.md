# AegisFlight — Cross-Agent Handoff & Complete Project Context (`CLAUDE_HANDOFF_CONTEXT.md`)

**Last Updated:** 2026-12-01 (Team Ardra — Techfest Quadcopter X IDS/IPS)  
**Workspace Root:** `c:\Users\pozo\Desktop\latest techfest\aegis-flight`  
**Purpose:** Shared source of truth so **Claude** and **Antigravity** can work seamlessly on the same folder with zero context loss.

> **IMPORTANT:** Read `AGENTS.md`, `CLAUDE.md`, and `CURRENT_STATE_NEXT_STATE.md` alongside this file. Always update `CURRENT_STATE_NEXT_STATE.md` after every review, fix, or hardware test so Claude and Antigravity stay 100% in sync.

---

## 1. Strict Rules & Non-Negotiable Invariants

1. **DO NOT `git commit` or `git push`** — keep all local edits uncommitted in the working tree unless the user explicitly asks to commit.
2. **DO NOT modify frozen artifacts / files:**
   - `models/isoforest.joblib`, `models/isoforest_px4.joblib`, `models/MODELS.sha256`
   - `golden.json` (maintainer-owned; `tests/unit/test_golden_equivalence.py` currently has an expected `frame_r` digest diff from the heading-vs-yaw fix — leave `golden.json` untouched)
   - `aegis-bridgeq` / Issue #29 worktrees or branches
   - `ML_FEATURES` feature list in `src/aegisflight/features/extractor.py` (must stay frozen for Stage-1 compatibility)
3. **Regression Gates (must stay green):**
   - Stage-1 benchmark (`aegis benchmark`): exact `TP/FP/TN/FN = 6535 / 4 / 16826 / 65` (`acc=0.9971`, `recall=0.9902`, `FPR=0.0002`, `F1=0.9947`)
   - `ruff check src tests scripts backend` → clean
   - Core + backend unit tests (`pytest`) and frontend tests (`npm --prefix frontend test` — `81 passed`)
4. **Hardware Safety Boundaries:**
   - **NEVER** run attack injections, arming/motor commands, or `active-ips` counter-command actuation against physical flight-controller hardware (Pixhawk 6X). Only safe, benign read-only/advisory tests on real Pixhawk hardware.
   - **NEVER** print or log MAVLink signing keys or `AEGIS_ANCHOR_KEY`.
   - Preserve `MavlinkActuator.ALLOW_NON_COPTER_DIALECTS = False` (fail-closed dialect lock).

---

## 2. System & Hardware Architecture

### Physical Deployment Topology (`Topology B` — Inline Bump-in-the-Wire)
```
Control Path (2.4 GHz, independent of Pi/LR900):
  FlySky FS-i6 (SwC -> Ch5 FLTMODE_CH) ---> FS-iA6B RX (iBUS) ---> Pixhawk 6X RCIN

Telemetry & Security Path (900 MHz LR900):
  Pixhawk 6X (USB / SERIAL0, MAVLink 2 @ 115200)
     <---> Raspberry Pi 5 (`aegis onboard`, inline bridge + 5 Hz IDS/IPS + HMAC SQLite)
     <---> Air LR900 Radio (`/dev/ttyUSB0`, 115200, paced `gcs_max_bytes_per_s: 2800`)
           ~~~~~~ 900 MHz RF ~~~~~~
     <---> GCS LR900 Radio (Windows `COM3`, 115200)
     <---> `demo_radio_mux.py` ---> Mission Planner (UDP 14550)
                                \-> AegisFlight GCS (`aegis serve`, UDP 14552 -> http://127.0.0.1:8000)
```

### Connected Hardware & Dev Environment
- **Windows Laptop (Parallels Win11):**
  - Python venv: `c:\Users\pozo\AppData\Local\Temp\claude\dc20527839727cf7\dc0b8330-7cec-437a-9cf5-f81a269650ba\scratchpad\venv\Scripts\python.exe`
  - `COM3`: GCS LR900 (`Silicon Labs CP210x`, `115200`)
  - `COM4`: Real Pixhawk 6X (`ArduPilot MAVLink`, `sysid=1, autopilot=3, mav_type=2, STABILIZE, disarmed`)
  - `COM5`: Pixhawk 6X (`ArduPilot SLCAN`)
- **Raspberry Pi 5 (ARM64, Ethernet SSH):**
  - Host: `ardra2@192.168.50.2` (SSH key: `%USERPROFILE%\.ssh\id_ed25519_rpi5`)
  - Air LR900: `/dev/ttyUSB0` (`Silicon Labs CP2102`, `115200`)
  - Persistent venv: `/home/ardra2/aegis-venv/bin/python`
  - Latest synced code for testing: `/tmp/aegis_hw_test` (ephemeral across reboots; persistent older copy is in `~/aegis-flight`).

---

## 3. Complete Map of Key Project Files

### Core Detection & Feature Pipeline
- `src/aegisflight/pipeline.py` — `IDSPipeline`: orchestrates feature extraction, detectors, fusion, and threat assessments at `5 Hz` (`dt=0.2 s`).
- `src/aegisflight/features/extractor.py` — `FeatureExtractor` & `FeatureFrame` (frozen `ML_FEATURES` + additive live fields: `heartbeat_rate_hz`, `bad_frame_rate_hz`, `gps_eph_m`, `gps_epv_m`, `gps_vel_acc_ms`, `gps_sats_rel_drop`, `gps_fix_ever_valid`, online baro offset tracking).
- `src/aegisflight/detectors/physics.py` — Physics & cross-message consistency checks (GPS/baro/IMU/VFR/battery/attitude, GNSS receiver RF integrity, CUSUM, 5 s post-disarm LiPo rebound guard).
- `src/aegisflight/detectors/protocol.py` — MAVLink protocol rules (rate baseline, `max_heartbeat_rate_hz`, `stream_starvation_s`, `bad_frame_rate_hz`, rogue sysids, command bursts, GNSS never-acquired coverage policy).
- `src/aegisflight/detectors/anomaly.py` — Isolation Forest ML anomaly detector (`_FastScorer` ~`228 µs/tick` on Pi 5 ARM64).
- `src/aegisflight/detectors/integrity.py` — Firmware manifest / `AUTOPILOT_VERSION` integrity verifier.
- `src/aegisflight/fusion/engine.py` — `FusionEngine`: weighted score fusion, Decision D13 (`ml_require_corroboration`), opt-in `ml_persist_ticks`.

### Mitigation, Inline IPS & Safety Interlocks
- `src/aegisflight/mitigation/controller.py` — `MitigationController`: 4-state FSM (`NOMINAL`, `AUTO_MITIGATING`, `SAFE_HOLD`, `GCS_TAKEOVER`), `PILOT_RC_OVERRIDE` detection from `HEARTBEAT`, `_gps_ladder` (never commands `RTL`/`TERMINATION` under GPS spoof; `ALT_HOLD` only for position-dependent modes), D13 ML corroboration gate, episode/minute command caps (`4/ep`, `6/min`).
- `src/aegisflight/mitigation/actuator.py` — `MavlinkActuator`: signed MAVLink-2 counter-command builder, `ALLOW_NON_COPTER_DIALECTS = False` (ArduCopter-only `DO_SET_MODE` fail-closed lock), persistent monotonic signing timestamp floor.
- `src/aegisflight/mitigation/inline_policy.py` — `InlinePolicy`: uplink cryptographic MAVLink-2 signature verification, sequence provenance, streaming control replay TTL (`2.0 s` for `RC_CHANNELS_OVERRIDE`/`MANUAL_CONTROL`), `FORCE_MAGIC = 21196` trusted emergency kill pass-through, downlink sanitizer TTL (`3.0 s`), fail-open exception guard.
- `src/aegisflight/mitigation/semantic_firewall.py` — `SemanticFirewall`: blocks armed in-flight tampering of `FENCE_*`, `FS_*`, `EK3_*`, `ATC_*`, `MOT_*` params and geofence clearing.

### Onboard Companion Runtime & HAL
- `src/aegisflight/onboard.py` — Unified `aegis onboard` runner (config loading, `allow_hardware_active_ips` opt-in guard requiring `signing_key_file` and refusing `allow_unsigned`, inline vs side-tap startup, archive/retention).
- `src/aegisflight/hal/inline_ips.py` — `InlineIPSBridge`: serial/PTY/socket forwarding, `MEMORY_VECT` bridge status beacon, `STATUSTEXT` forwarding, egress pacing (`gcs_max_bytes_per_s`), RX overflow tracking.
- `src/aegisflight/hal/egress.py` & `src/aegisflight/hal/rx_overflow.py` — Bounded egress pacing queue & RX overflow telemetry counters.
- `src/aegisflight/hal/run_archive.py` & `src/aegisflight/logging/{store.py,anchors.py}` — Tamper-evident SHA-256 hash-chained SQLite (`events`, `actions`) + HMAC-SHA256 periodic anchors (`events.anchors.jsonl`).

### GCS Backend & React Flight Ops Frontend
- `src/aegisflight/backend/app.py` — FastAPI server (`aegis serve`, REST `/api/status`, `/api/metrics`, `/api/events`, `/api/defense/mode`, `/api/defense/override`, `/api/bridge/posture`, WebSocket live stream).
- `src/aegisflight/backend/engine.py` — Live GCS telemetry/IDS engine (includes Null-Island `(0.0, 0.0)` pre-lock GPS distance-accumulator fix).
- `src/aegisflight/backend/bridge_remote.py` — Decodes Pi 5 `MEMORY_VECT` security heartbeats over radio/UDP into `/api/status.bridge_remote`.
- `frontend/src/components/{panels.tsx,AlertsPanel.tsx,...}` — React + Vite Flight Ops UI (built into `frontend/dist`, 81 Vitest unit tests).

### Configs & Models
- `configs/ardupilot_copter/detector.yaml` — Quadcopter X ArduCopter live profile (`auto_rate_baseline: true`, `max_heartbeat_rate_hz: 15.0`, `learn_baro_offset: true`, `cusum_enabled: true`, `ml_require_corroboration: true`, `ml_persist_ticks: 0`).
- `configs/px4_sitl/detector.yaml` — PX4 SIH/SITL profile.
- `configs/onboard_default.yaml` — Safe passive side-tap default config (with `allow_hardware_active_ips: false`).
- `models/isoforest.joblib` & `models/isoforest_px4.joblib` — **Frozen** Stage-1 models (do not touch).
- `models/isoforest_quadx_{ardupilot,px4,universal}_realaug.joblib` — Retrained `v4_REAL_AUG` Quad X models (trained on SITL + adapted real outdoor PX4 `.ulg` flights; `AUC = 0.9868` on unseen outdoor flights).

---

## 4. Inventory of Local Uncommitted Changes (`git status`)

### Modified Files (25)
- **Hardware `active-ips` opt-in parity & CLI:** `src/aegisflight/onboard.py`, `src/aegisflight/cli/main.py`, `configs/onboard_default.yaml`, `tests/unit/test_inline_ips.py`
- **Protocol hardening (#1) & ML persistence (#2):** `src/aegisflight/features/extractor.py`, `src/aegisflight/detectors/protocol.py`, `src/aegisflight/fusion/engine.py`, `configs/ardupilot_copter/detector.yaml`, `tests/unit/test_real_link_hardening.py`
- **GNSS receiver RF integrity + disarm battery-rebound + online baro offset + CUSUM:** `src/aegisflight/features/extractor.py`, `src/aegisflight/detectors/physics.py`, `src/aegisflight/external/ulog_adapter.py`, `tests/unit/test_xmsg_checks.py`
- **Inline bridge egress pacing / RX overflow / archive / side-tap / radio scripts:** `src/aegisflight/hal/inline_ips.py`, `src/aegisflight/hal/run_archive.py`, `src/aegisflight/hal/side_tap.py`, `scripts/hardware/paced_replay.py`, `scripts/hardware/run_serial_ids.py`, `scripts/radio_test/pi_monitor.py`
- **GCS Backend Null-Island fix:** `src/aegisflight/backend/engine.py` (skip `(0.0, 0.0)` sentinel in `_accumulate_distance`)
- **Frontend cosmetic spacing polish (rebuilt in `frontend/dist`):** `frontend/src/components/panels.tsx`, `frontend/src/components/AlertsPanel.tsx`
- **Data/figure updates:** `data/external/manifests/{alfa.json,px4_review_v2.json}`, `artifacts/figures/{latency.png,resource_usage.png}`

### Untracked New Files (8 + this handoff doc)
- `src/aegisflight/hal/egress.py`, `src/aegisflight/hal/rx_overflow.py`, `scripts/hardware/companion_manifest.py`
- `tests/unit/test_bridge_egress_queue.py`, `tests/unit/test_bridge_rx_overflow.py`, `tests/unit/test_bridge_send_queue.py`, `tests/unit/test_bridge_slow_gcs.py`, `tests/unit/test_companion_manifest.py`

---

## 5. Latest Verified Results (2026-12-01)

- **Stage-1 Core (`SIM`):** `99.71%` acc, `99.94%` prec, `99.02%` rec, `0.9947` F1, `0.02%` FPR (`6535 / 4 / 16826 / 65`).
- **12× Full Pipeline Matrix (`ArduCopter X` & `PX4 X` × `passive`/`advisory`/`active-ips` × `ML OFF`/`ML ON`):** **12/12 PASS**, `0` benign FP, `3/3` unsigned rogue cmds dropped in `active-ips`, signed pilot cmds passed, SQLite chain + HMAC anchor + tamper detection all `True`.
- **Mix-Mash Realistic Suite (`SIM`):** ArduCopter X `98.87%` acc / `0.9825` F1 / `0` benign FP (`ML ON`); PX4 X `98.70%` acc / `0.9796` F1 / `0` benign FP (`ML ON`).
- **Composite 2/3/4-Vector Assaults (`SIM`):** `99.43%` aggregate recall (`100%` on 3-vector and 4-vector simultaneous assaults, `0.0–0.8 s` TTD).
- **Whelan Physical Outdoor Quadcopter RF (`REPLAY`):** `0.00%` benign FPR; `91.8%` live GPS jamming recall (`ML ON`) / `91.0%` (`ML OFF`); `100.0%` live HackRF spoof recall (`ML ON`) / `98.9%` (`ML OFF`).
- **Real Hardware Pipeline (`HARDWARE`, safe benign `advisory`):** Real Pixhawk 6X (`COM4`) → Pi 5 virtual USB PTY → `aegis onboard` → Air LR900 (`/dev/ttyUSB0`) ~~~ 900 MHz RF ~~~ GCS LR900 (`COM3`): `34,654 B` downlink, `361 B` uplink (`REQUEST_DATA_STREAM`), `22` Pi `MEMORY_VECT`, `0` false alarms.
- **Pi 5 Live Hardware Efficiency (`HARDWARE`, real-time 1× flight `ML ON`):** `2.32 W` PMIC rails (`2.75 W` idle baseline; `+0.11–0.14 W` max stress), `0.20%` of 1 CPU core, `248.2 µs/tick` (`6,519 msg/s` peak), `190.8 MiB` RSS, `59.8 °C` max.

### Pixhawk 6X `.param` Pre-Flight Audit Findings (User's Real Quad X)
- Compatible with AegisFlight (`FRAME_CLASS=1, FRAME_TYPE=1`, `MAV_SYSID=1`, `MAV_GCS_SYSID=255`, `SERIAL0/1/2` MAVLink 2 @ `115200`, `GPS1_RATE_MS=200`, `BATT_MONITOR=21`, `FS_GCS_ENABLE=0`).
- **User must fix in Mission Planner before real flight:** (1) `FLTMODE1..6` are all `0` (`STABILIZE`) — map `SwC` (`FLTMODE_CH=5`) to `STABILIZE / ALT_HOLD / LOITER`; (2) copy `MAV2_*` stream rates to `MAV1_*` for USB auto-streaming; (3) run Accel, Compass, and FlySky RC calibrations (`INS_ACCOFFS_*`, `COMPASS_OFS_*`, `RC1..5` are at factory defaults); (4) set `ARMING_SKIPCHK=0` and configure `BATT_FS_LOW_ACT` for actual LiPo cell count.

---

## 6. Known Non-Blocking Quirks & Suggested Review Focus Areas

1. **Expected non-regression:** `tests/unit/test_golden_equivalence.py` fails on `frame_r` digests due to the heading-vs-yaw fix (`golden.json` intentionally untouched).
2. **Pi 5 `/tmp` persistence:** Latest synced code is in `/tmp/aegis_hw_test` on Pi 5 (cleared on reboot); `~/aegis-flight` is still the older Nov 27–28 copy until user approves syncing it persistently.
3. **High-value areas for Claude's bug/code review:**
   - Race conditions, thread safety, or lock contention in `hal/inline_ips.py`, `hal/egress.py`, `hal/rx_overflow.py`, and `mitigation/inline_policy.py`.
   - Edge cases in `detectors/physics.py` (GNSS RF integrity, baro offset learning, 5 s disarm rebound) and `detectors/protocol.py` (stream starvation, heartbeat rate, bad-frame rate) that could cause false positives on noisy outdoor flights or missed detections.
   - `mitigation/controller.py` & `actuator.py` safety interlocks (`PILOT_RC_OVERRIDE`, `_gps_ladder`, `GCS_TAKEOVER`, `ACTIVE_IPS` command budgets, signed timestamp monotonicity across restarts).
   - `onboard.py` hardware `active-ips` opt-in enforcement & fail-closed behavior on malformed YAML / missing signing key / disconnect recovery.
   - `backend/engine.py`, `backend/app.py`, `backend/bridge_remote.py`, and `frontend/src/` WebSocket/REST state consistency and error handling.
