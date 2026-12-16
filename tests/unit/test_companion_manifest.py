"""Tests for the companion-computer manifest tool (issue #30, Part B bundle). SYNTHETIC run files only."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts" / "hardware"))

import companion_manifest as cm  # noqa: E402
import paced_replay as pr  # noqa: E402

HOST = "aaaaaaaa"


@pytest.fixture(autouse=True)
def _fixed_host(monkeypatch):
    facts = {"board_model": "Raspberry Pi 5 Model B Rev 1.0", "os": "Debian GNU/Linux 13", "kernel": "6.12",
             "machine": "aarch64", "python": "3.13.5", "packages": {"numpy": "2.0"}, "memory_total_gib": 7.9,
             "logical_cpus": 4, "hostname_sha256_8": HOST, "aegisflight_commit": "abc", "working_tree_dirty": False}
    monkeypatch.setattr(cm, "host_facts", lambda: dict(facts))


def _live(bundle: Path, name: str, *, ml: bool, wall_s: float = 601.0, bytes_sent: int = 0, frames: int = 30000) -> None:
    d = bundle / name
    d.mkdir(parents=True)
    (d / "summary.json").write_text(json.dumps({
        "schema": cm.SERIAL_SCHEMA, "port": "/dev/ttyACM0", "ml_enabled": ml, "wall_s": wall_s, "decisions": 6000,
        "transport": {"frames_received": frames, "dropped_overflow": 0}, "rss_mb_max": 100.0,
        "passive_check": {"bytes_sent": bytes_sent, "write_errors": 0, "passed": bytes_sent == 0},
        "exit_code": 0 if bytes_sent == 0 else 3}), encoding="utf-8")


def _paced(bundle: Path, name: str, *, base_rate: float = 338.0, host: str = HOST) -> None:
    bundle.mkdir(parents=True, exist_ok=True)
    runs = [{"factor": f, "ml_enabled": ml, "frames": {"offered_rate_per_s": base_rate * f, "dropped": 0, "late": 0},
             "ticks": {"expected": 10, "emitted": 10}} for f in (1.0, 3.0) for ml in (False, True)]
    (bundle / name).write_text(json.dumps({"schema": pr.SCHEMA, "evidence": {"measured_on": "pi5"},
                                           "provenance": {"hostname_sha256_8": host}, "input": {}, "runs": runs}),
                               encoding="utf-8")


def _manifest(bundle: Path, *args: str) -> dict:
    assert cm.main([str(bundle), *args]) == 0
    return json.loads((bundle / cm.MANIFEST_NAME).read_text(encoding="utf-8"))


def test_complete_bundle_is_hashed_and_checked(tmp_path):
    b = tmp_path / "companion_pi5"
    _live(b, "live_noml", ml=False)
    _live(b, "live_ml", ml=True)
    _paced(b, "paced.json")
    (b / "photo.jpg").write_bytes(b"jpeg")
    doc = _manifest(b, "--power-idle-w", "3.1", "--power-running-w", "4.2", "--power-meter", "UM25C", "--mass-g", "142")
    assert all(doc["checklist"].values()), doc["checklist"]
    assert doc["host_that_built_this_manifest"]["board_model"].startswith("Raspberry Pi 5")
    assert doc["host_that_built_this_manifest"]["os"] and doc["host_that_built_this_manifest"]["packages"]
    hashes = {f["path"]: f["sha256"] for f in doc["files"]}
    assert hashes["photo.jpg"] == hashlib.sha256(b"jpeg").hexdigest()
    assert cm.MANIFEST_NAME not in hashes
    assert doc["tx_isolation"]["physical_tx_disconnect"] is False
    assert doc["tx_isolation"]["all_live_runs_bytes_sent_zero"] is True


def test_unmeasured_items_say_so_and_are_never_filled_in(tmp_path):
    b = tmp_path / "b"
    _paced(b, "paced.json", base_rate=57.0)
    doc = _manifest(b)
    assert doc["power"] == cm.NOT_MEASURED and doc["mass"] == cm.NOT_MEASURED and doc["photos"] == "none"
    assert doc["tx_isolation"]["all_live_runs_bytes_sent_zero"] == cm.NOT_MEASURED
    c = doc["checklist"]
    assert c["paced_1x_ml_off"] and c["paced_3x_ml_on"]
    assert not c["paced_1x_ml_off_at_338_msg_s_class_capture"]  # 57 msg/s is not the capture the issue names
    assert not c["paced_3x_ml_on_at_338_msg_s_class_capture"]   # 3x of a slow capture does not count either
    assert not (c["live_10min_ml_off"] or c["live_10min_ml_on"] or c["power_measured"] or c["mass_measured"])


@pytest.mark.parametrize("kwargs", [{"wall_s": 599.0}, {"bytes_sent": 12}, {"frames": 0}])
def test_short_transmitting_or_dead_link_runs_do_not_count(tmp_path, kwargs):
    b = tmp_path / "b"
    _live(b, "live", ml=False, **kwargs)
    doc = _manifest(b)
    assert doc["checklist"]["live_10min_ml_off"] is False
    if "bytes_sent" in kwargs:
        assert doc["tx_isolation"]["all_live_runs_bytes_sent_zero"] is False


def test_paced_runs_from_another_machine_do_not_count_for_this_board(tmp_path):
    b = tmp_path / "b"
    _paced(b, "from_laptop.json", host="bbbbbbbb")
    doc = _manifest(b)
    assert doc["paced_runs_from_other_hosts"] == ["from_laptop.json"]
    assert not any(v for k, v in doc["checklist"].items() if k.startswith("paced_"))


@pytest.mark.parametrize("args", [["--power-idle-w", "3"], ["--mass-g", "-1"], ["--mass-g", "nan"]])
def test_partial_or_impossible_readings_exit_2(tmp_path, args):
    b = tmp_path / "b"
    _paced(b, "paced.json")
    assert cm.main([str(b), *args]) == 2
    assert not (b / cm.MANIFEST_NAME).exists()


def test_empty_or_missing_bundle_and_overwrite_exit_2(tmp_path):
    assert cm.main([str(tmp_path / "nope")]) == 2
    (tmp_path / "empty").mkdir()
    assert cm.main([str(tmp_path / "empty")]) == 2
    b = tmp_path / "b"
    _paced(b, "paced.json")
    assert cm.main([str(b)]) == 0
    assert cm.main([str(b)]) == 2


def test_board_model_and_os_are_read_from_the_system_files(tmp_path):
    tree = tmp_path / "model"
    tree.write_bytes(b"Raspberry Pi 5 Model B Rev 1.0\0")
    assert pr.board_model(tree) == "Raspberry Pi 5 Model B Rev 1.0"
    assert pr.board_model(tmp_path / "absent") == pr.NOT_RECORDED
    rel = tmp_path / "os-release"
    rel.write_text('NAME="Debian"\nPRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n', encoding="utf-8")
    assert pr.os_name(rel) == "Debian GNU/Linux 13 (trixie)"
    assert pr.os_name(tmp_path / "absent")
