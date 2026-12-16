"""Universal Stage-3 PUSHPAK Jury Event/Data Analyzer (.tlog, .ulg, .bin, .csv).

Runs offline through AegisFlight's full IDSPipeline (Physics + Protocol + Integrity + ML)
and prints a clean judge-ready attack timeline + summary report in seconds.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from pathlib import Path

REPO_SRC = Path(r"c:\Users\pozo\Desktop\latest techfest\aegis-flight\src")
if str(REPO_SRC) not in sys.path:
    sys.path.insert(0, str(REPO_SRC))

from aegisflight.config import load_config
from aegisflight.core.types import MessageEnvelope as MavlinkEnvelope
from aegisflight.mavlink.codec import MavlinkDecoder
from aegisflight.pipeline import IDSPipeline
from aegisflight.sources.stream import TelemetryTick


def _make_pipeline(config_dir: str, use_ml: bool) -> IDSPipeline:
    cfg = load_config(config_dir)
    model_path = None
    if use_ml:
        mp = Path(r"c:\Users\pozo\Desktop\latest techfest\aegis-flight\models\isoforest.joblib")
        if mp.exists():
            cfg.detector["anomaly"]["enabled"] = True
            cfg.detector["fusion"]["ml_require_corroboration"] = True
            cfg.detector["fusion"]["ml_persist_ticks"] = 0
            model_path = str(mp)
    return IDSPipeline(cfg, model_path=model_path)


def _summarize(path: Path, ticks_iter, pipe: IDSPipeline) -> dict:
    total_ticks = 0
    alert_ticks = 0
    by_type: dict[str, dict] = {}
    timeline: list[dict] = []
    last_type = None

    for tick in ticks_iter:
        total_ticks += 1
        a = pipe.process_tick(tick)
        if a is None or not a.is_alert:
            last_type = None
            continue
        alert_ticks += 1
        atype = a.attack_type.value
        rec = by_type.setdefault(
            atype,
            {"count": 0, "first_s": round(tick.t, 2), "last_s": round(tick.t, 2), "max_score": 0.0, "severity": a.severity.value, "sample_evidence": ""},
        )
        rec["count"] += 1
        rec["last_s"] = round(tick.t, 2)
        if a.threat_score > rec["max_score"]:
            rec["max_score"] = round(a.threat_score, 4)
            rec["severity"] = a.severity.value
            rec["sample_evidence"] = "; ".join(a.evidence[:3]) if a.evidence else ""
        if atype != last_type:
            timeline.append({
                "t_s": round(tick.t, 2),
                "attack_type": atype,
                "severity": a.severity.value,
                "score": round(a.threat_score, 3),
                "evidence": a.evidence[:2],
            })
            last_type = atype

    return {
        "file": str(path),
        "ext": path.suffix.lower(),
        "ml_available": pipe.ml_available,
        "total_ticks": total_ticks,
        "alert_ticks": alert_ticks,
        "verdict": "ATTACK DETECTED" if alert_ticks > 0 else "BENIGN / NOMINAL",
        "by_attack_type": by_type,
        "transitions": timeline[:25],
    }


def _ticks_from_tlog(path: Path):
    from pymavlink import mavutil

    m = mavutil.mavlink_connection(str(path))
    dec = MavlinkDecoder()
    buckets: dict[int, list[MavlinkEnvelope]] = {}
    t0: float | None = None
    while True:
        msg = m.recv_match(blocking=False)
        if msg is None:
            break
        if msg.get_type() == "BAD_DATA":
            continue
        raw = msg.get_msgbuf()
        if not raw:
            continue
        ts = float(getattr(msg, "_timestamp", 0.0) or 0.0)
        if t0 is None:
            t0 = ts
        rel = max(0.0, ts - t0)
        b = int(rel / 0.2)
        envs = dec.decode(bytes(raw), rel)
        if envs:
            buckets.setdefault(b, []).extend(envs)
    if not buckets:
        return
    for b in range(max(buckets) + 1):
        yield TelemetryTick(tick=b, t=b * 0.2, messages=buckets.get(b, []))


def _ticks_from_ulg(path: Path):
    from aegisflight.external.ulog_adapter import ulog_to_ticks

    yield from ulog_to_ticks(str(path))


def _ticks_from_bin(path: Path):
    from pymavlink import DFReader

    df = DFReader.DFReader_binary(str(path))
    buckets: dict[int, list[MavlinkEnvelope]] = {}
    t0: float | None = None
    seq = 0
    while True:
        msg = df.recv_msg()
        if msg is None:
            break
        mtype = msg.get_type()
        ts = getattr(msg, "TimeUS", None)
        if ts is None:
            continue
        t_s = float(ts) / 1e6
        if t0 is None:
            t0 = t_s
        rel = max(0.0, t_s - t0)
        b = int(rel / 0.2)
        seq = (seq + 1) % 256
        env = None
        if mtype in ("GPS", "GPS2"):
            lat = getattr(msg, "Lat", 0.0)
            lon = getattr(msg, "Lng", 0.0)
            alt = getattr(msg, "Alt", 0.0)
            spd = getattr(msg, "Spd", 0.0)
            sats = int(getattr(msg, "NSats", 0))
            hdop = float(getattr(msg, "HDop", 1.0))
            status = int(getattr(msg, "Status", 3))
            env = MavlinkEnvelope(
                msgid=24, msg_name="GPS_RAW_INT", sysid=1, compid=1, seq=seq, recv_time=rel,
                fields={"fix_type": status, "lat": int(lat * 1e7), "lon": int(lon * 1e7), "alt": int(alt * 1000),
                        "eph": int(hdop * 100), "epv": int(hdop * 100), "vel": int(spd * 100), "satellites_visible": sats},
            )
            buckets.setdefault(b, []).append(env)
            env2 = MavlinkEnvelope(
                msgid=33, msg_name="GLOBAL_POSITION_INT", sysid=1, compid=1, seq=(seq + 1) % 256, recv_time=rel,
                fields={"lat": int(lat * 1e7), "lon": int(lon * 1e7), "alt": int(alt * 1000),
                        "relative_alt": int(alt * 1000), "vx": int(spd * 100), "vy": 0, "vz": 0, "hdg": 0},
            )
            buckets[b].append(env2)
            continue
        elif mtype == "ATT":
            env = MavlinkEnvelope(
                msgid=30, msg_name="ATTITUDE", sysid=1, compid=1, seq=seq, recv_time=rel,
                fields={"roll": math.radians(getattr(msg, "Roll", 0.0)), "pitch": math.radians(getattr(msg, "Pitch", 0.0)),
                        "yaw": math.radians(getattr(msg, "Yaw", 0.0)), "rollspeed": 0.0, "pitchspeed": 0.0, "yawspeed": 0.0},
            )
        elif mtype == "BARO":
            alt = float(getattr(msg, "Alt", 0.0))
            env = MavlinkEnvelope(
                msgid=74, msg_name="VFR_HUD", sysid=1, compid=1, seq=seq, recv_time=rel,
                fields={"airspeed": 0.0, "groundspeed": 0.0, "heading": 0, "throttle": 0, "alt": alt, "climb": 0.0},
            )
        elif mtype == "MODE":
            env = MavlinkEnvelope(
                msgid=0, msg_name="HEARTBEAT", sysid=1, compid=1, seq=seq, recv_time=rel,
                fields={"type": 2, "autopilot": 3, "base_mode": 128, "custom_mode": int(getattr(msg, "ModeNum", 0)), "system_status": 4},
            )
        if env is not None:
            buckets.setdefault(b, []).append(env)
    if not buckets:
        return
    for b in range(max(buckets) + 1):
        yield TelemetryTick(tick=b, t=b * 0.2, messages=buckets.get(b, []))


def _ticks_from_csv(path: Path):
    with path.open("r", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        t0 = None
        for idx, row in enumerate(reader):
            lower = {k.strip().lower(): v for k, v in row.items() if k}
            t_val = None
            for tk in ("time", "timestamp", "t", "time_s", "t_s", "sim_time_s"):
                if tk in lower and lower[tk]:
                    try:
                        t_val = float(lower[tk])
                        break
                    except ValueError:
                        pass
            if t_val is None:
                t_val = idx * 0.2
            if t0 is None:
                t0 = t_val
            rel = max(0.0, t_val - t0)
            msgs: list[MavlinkEnvelope] = []
            lat = float(lower.get("lat") or lower.get("latitude") or 0.0)
            lon = float(lower.get("lon") or lower.get("longitude") or lower.get("lng") or 0.0)
            alt = float(lower.get("alt") or lower.get("altitude") or lower.get("rel_alt") or 0.0)
            if lat or lon or alt:
                msgs.append(MavlinkEnvelope(
                    msgid=33, msg_name="GLOBAL_POSITION_INT", sysid=1, compid=1, seq=idx % 256, recv_time=rel,
                    fields={"lat": int(lat * 1e7), "lon": int(lon * 1e7), "alt": int(alt * 1000),
                            "relative_alt": int(alt * 1000), "vx": 0, "vy": 0, "vz": 0, "hdg": 0},
                ))
            msgs.append(MavlinkEnvelope(
                msgid=0, msg_name="HEARTBEAT", sysid=1, compid=1, seq=idx % 256, recv_time=rel,
                fields={"type": 2, "autopilot": 3, "base_mode": 128, "custom_mode": 3, "system_status": 4},
            ))
            yield TelemetryTick(tick=idx, t=rel, messages=msgs)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("file", help="Path to jury event/flight file (.tlog, .ulg, .bin, .csv)")
    ap.add_argument("--config-dir", default=r"c:\Users\pozo\Desktop\latest techfest\aegis-flight\configs\ardupilot_copter")
    ap.add_argument("--ml", action="store_true", default=True, help="Enable SHA-256 verified ML corroboration")
    ap.add_argument("--json-out", default=None, help="Optional JSON report path")
    args = ap.parse_args()

    p = Path(args.file)
    if not p.exists():
        print(f"ERROR: file not found: {p}", file=sys.stderr)
        return 2

    ext = p.suffix.lower()
    if ext == ".tlog":
        gen = _ticks_from_tlog(p)
    elif ext == ".ulg":
        gen = _ticks_from_ulg(p)
    elif ext == ".bin":
        gen = _ticks_from_bin(p)
    elif ext == ".csv":
        gen = _ticks_from_csv(p)
    else:
        print(f"ERROR: unsupported extension {ext!r} (supported: .tlog, .ulg, .bin, .csv)", file=sys.stderr)
        return 2

    pipe = _make_pipeline(args.config_dir, args.ml)
    report = _summarize(p, gen, pipe)

    print("=" * 72)
    print(f"  AEGISFLIGHT JURY DATA ANALYSIS  |  {p.name}")
    print("=" * 72)
    print(f"  Verdict      : {report['verdict']}")
    print(f"  ML Engine    : {'ONLINE (SHA-256 verified)' if report['ml_available'] else 'OFFLINE'}")
    print(f"  Ticks        : {report['total_ticks']} total | {report['alert_ticks']} alerted")
    if report["by_attack_type"]:
        print("-" * 72)
        for k, v in report["by_attack_type"].items():
            print(f"  [{k:22s}] {v['severity']:8s} | max_score={v['max_score']:.3f} | ticks={v['count']} | t={v['first_s']}s..{v['last_s']}s")
            if v["sample_evidence"]:
                print(f"      evidence: {v['sample_evidence']}")
    print("=" * 72)

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"Saved JSON report: {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
