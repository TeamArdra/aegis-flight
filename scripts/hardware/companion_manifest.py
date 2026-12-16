"""Manifest and acceptance checklist for a companion-computer evidence bundle (issue #30, Part B).

Run it ON THE BOARD that produced the runs, after they finish:

    python scripts/hardware/companion_manifest.py artifacts/hardware/companion_<board>_<date>

The bundle directory holds the ``run_serial_ids.py`` out-dirs (each with ``summary.json``), the ``paced_replay.py``
JSON files and any photos. The tool writes ``manifest.json``: board model, OS, Python and package versions, a SHA-256
of every file, what each run recorded, the receive-only evidence, and which acceptance items the files support.

Nothing is estimated. Power and mass appear only when a person passes the readings (``--power-idle-w`` with
``--power-running-w`` and ``--power-meter``; ``--mass-g``); otherwise they say "not measured". The checklist reports
what the files show. It does not close the issue.
"""

from __future__ import annotations

import argparse
import importlib.metadata as md
import json
import platform
import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import paced_replay as pr  # noqa: E402

SCHEMA = "aegisflight.companion_manifest/1"
SERIAL_SCHEMA = "aegisflight.serial_monitor_run/1"
NOT_MEASURED = "not measured"
MANIFEST_NAME = "manifest.json"
PACKAGES = ("aegisflight", "pymavlink", "pyserial", "numpy", "scipy", "scikit-learn", "joblib", "psutil", "pyyaml")
PHOTO_SUFFIXES = {".jpg", ".jpeg", ".png", ".heic", ".webp"}
LIVE_MIN_S = 600.0
HIGH_RATE_MIN_PER_S = 300.0  # the issue names a PX4 SITL capture of about 338 msg/s


def host_facts() -> dict:
    pkgs = {}
    for name in PACKAGES:
        try:
            pkgs[name] = md.version(name)
        except md.PackageNotFoundError:
            pkgs[name] = pr.NOT_RECORDED
    prov = pr.provenance()
    return {"board_model": pr.board_model(), "os": pr.os_name(), "kernel": platform.release(), "machine": platform.machine(),
            "python": platform.python_version(), "packages": pkgs, "memory_total_gib": prov["memory_total_gib"],
            "logical_cpus": prov["logical_cpus"], "hostname_sha256_8": prov["hostname_sha256_8"],
            "aegisflight_commit": prov["aegisflight_commit"], "working_tree_dirty": prov["working_tree_dirty"]}


def _load(path: Path) -> dict | None:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def live_run(rel: str, doc: dict) -> dict:
    check = doc.get("passive_check") or {}
    transport = doc.get("transport") or {}
    return {"file": rel, "port": doc.get("port"), "ml_enabled": bool(doc.get("ml_enabled")), "wall_s": doc.get("wall_s"),
            "frames_received": transport.get("frames_received"), "dropped_overflow": transport.get("dropped_overflow"),
            "decisions": doc.get("decisions"), "decision_latency_ms": doc.get("decision_latency_ms"),
            "cpu_pct_of_one_core_mean": doc.get("cpu_pct_of_one_core_mean"), "rss_mb_max": doc.get("rss_mb_max"),
            "bytes_sent": check.get("bytes_sent"), "write_errors": check.get("write_errors"),
            "receive_only_passed": check.get("passed") is True and check.get("bytes_sent") == 0,
            "exit_code": doc.get("exit_code")}


def paced(rel: str, doc: dict) -> dict:
    prov = doc.get("provenance") or {}
    return {"file": rel, "measured_on": (doc.get("evidence") or {}).get("measured_on"),
            "hostname_sha256_8": prov.get("hostname_sha256_8"), "board_model": prov.get("board_model"),
            "input_tlog_sha256": (doc.get("input") or {}).get("tlog_sha256"),
            "runs": [{"factor": r.get("factor"), "ml_enabled": r.get("ml_enabled"),
                      "offered_rate_per_s": (r.get("frames") or {}).get("offered_rate_per_s"),
                      "dropped": (r.get("frames") or {}).get("dropped"), "late_frames": (r.get("frames") or {}).get("late"),
                      "ticks": r.get("ticks"), "verdicts_identical_to_unpaced": r.get("verdicts_identical_to_unpaced")}
                     for r in doc.get("runs") or []]}


def checklist(lives: list[dict], paced_docs: list[dict], *, power: object, mass: object, photos: list[str],
              host: dict) -> dict[str, bool]:
    def live_ok(ml: bool) -> bool:
        return any(r["ml_enabled"] is ml and (r["wall_s"] or 0) >= LIVE_MIN_S and (r["frames_received"] or 0) > 0
                   and r["receive_only_passed"] and r["exit_code"] == 0 for r in lives)

    # paced runs only count when they were measured on this board (same host that builds the manifest)
    here = [d for d in paced_docs if d["hostname_sha256_8"] == host["hostname_sha256_8"]]
    cells = [(r, d) for d in here for r in d["runs"]]

    def paced_ok(factor: float, ml: bool, high_rate: bool = False) -> bool:
        for r, _ in cells:
            if r["factor"] == factor and r["ml_enabled"] is ml:
                base = (r["offered_rate_per_s"] or 0) / factor
                if not high_rate or base >= HIGH_RATE_MIN_PER_S:
                    return True
        return False

    out = {"target_board_identified": host["board_model"] != pr.NOT_RECORDED,
           "live_10min_ml_off": live_ok(False), "live_10min_ml_on": live_ok(True)}
    for f in (1.0, 3.0):
        for ml in (False, True):
            name = f"paced_{int(f)}x_ml_{'on' if ml else 'off'}"
            out[name] = paced_ok(f, ml)
            out[name + "_at_338_msg_s_class_capture"] = paced_ok(f, ml, high_rate=True)
    out.update(power_measured=power != NOT_MEASURED, mass_measured=mass != NOT_MEASURED, photos_present=bool(photos))
    return out


def build(bundle: Path, a: argparse.Namespace) -> dict:
    if not bundle.is_dir():
        raise pr.InputError(f"bundle directory not found: {bundle}")
    given = [a.power_idle_w is not None, a.power_running_w is not None, bool(a.power_meter)]
    if any(given) and not all(given):
        raise pr.InputError("power needs all of --power-idle-w, --power-running-w and --power-meter, or none of them")
    for label, v in (("--power-idle-w", a.power_idle_w), ("--power-running-w", a.power_running_w), ("--mass-g", a.mass_g)):
        if v is not None and not 0 < v < float("inf"):
            raise pr.InputError(f"{label} must be a positive number")
    files, lives, paced_docs, photos = [], [], [], []
    for p in sorted(bundle.rglob("*")):
        rel = p.relative_to(bundle).as_posix()
        if not p.is_file() or p.is_symlink() or rel == MANIFEST_NAME:
            continue
        files.append({"path": rel, "bytes": p.stat().st_size, "sha256": pr._sha256(p)})
        if p.suffix.lower() in PHOTO_SUFFIXES:
            photos.append(rel)
        elif p.suffix.lower() == ".json":
            doc = _load(p)
            if doc and doc.get("schema") == SERIAL_SCHEMA:
                lives.append(live_run(rel, doc))
            elif doc and doc.get("schema") == pr.SCHEMA:
                paced_docs.append(paced(rel, doc))
    if not lives and not paced_docs:
        raise pr.InputError(f"no serial-monitor summary.json or paced replay JSON under {bundle}")
    host = host_facts()
    power = NOT_MEASURED if not all(given) else {"idle_w": a.power_idle_w, "ids_running_w": a.power_running_w,
                                                 "meter": a.power_meter, "source": "reading entered by the operator"}
    mass = NOT_MEASURED if a.mass_g is None else {"grams": a.mass_g, "source": "reading entered by the operator"}
    receive_only = bool(lives) and all(r["receive_only_passed"] for r in lives)
    return {
        "schema": SCHEMA, "generated_utc": datetime.now(UTC).isoformat(),
        "host_that_built_this_manifest": host,
        "paced_runs_from_other_hosts": [d["file"] for d in paced_docs if d["hostname_sha256_8"] != host["hostname_sha256_8"]],
        "tx_isolation": {
            "physical_tx_disconnect": False,
            "method": "software receive-only: run_serial_ids.py never calls a send function and fails if bytes_sent != 0",
            "all_live_runs_bytes_sent_zero": receive_only if lives else NOT_MEASURED,
            "note": a.tx_note or "no physical TX disconnect is claimed",
        },
        "power": power, "mass": mass, "photos": photos or "none",
        "live_runs": lives, "paced_replays": paced_docs, "files": files,
        "checklist": checklist(lives, paced_docs, power=power, mass=mass, photos=photos, host=host),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("bundle")
    ap.add_argument("--power-idle-w", type=float, default=None)
    ap.add_argument("--power-running-w", type=float, default=None)
    ap.add_argument("--power-meter", default=None, help="make and model of the meter used")
    ap.add_argument("--mass-g", type=float, default=None, help="board, case and cables on a scale")
    ap.add_argument("--tx-note", default=None, help="e.g. 'USB cable only between the board and the flight controller'")
    a = ap.parse_args(argv)
    bundle = Path(a.bundle)
    out = bundle / MANIFEST_NAME
    try:
        if out.exists():
            raise pr.InputError(f"{out} already exists (a manifest is never overwritten)")
        doc = build(bundle, a)
    except pr.InputError as exc:
        print(f"companion_manifest: {exc}", file=sys.stderr)
        return 2
    with open(out, "x", encoding="utf-8") as fh:
        fh.write(json.dumps(doc, indent=2) + "\n")
    done = [k for k, v in doc["checklist"].items() if v]
    print(f"wrote {out}\nsupported by these files: {', '.join(done) or 'none'}")
    print(f"not supported: {', '.join(k for k, v in doc['checklist'].items() if not v) or 'none'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
