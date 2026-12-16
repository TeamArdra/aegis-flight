"""Frames a link's bounded receive queue dropped must show up in the bridge status, end-of-run record and console.

SYNTHETIC: the transports are real ``SerialMavlinkTransport`` objects whose queues are filled by hand; no port is
opened and no thread of theirs runs. A frame dropped there never reaches the bridge, so it is neither forwarded
nor seen by the detectors, and ``dropped_down`` / ``dropped_up`` (policy drops) stay 0.
"""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

import pytest

from aegisflight import run_provenance
from aegisflight.hal.inline_ips import InlineIpsBridge
from aegisflight.hal.rx_overflow import rx_overflow_notice
from aegisflight.hal.side_tap import SideTapRunner
from aegisflight.sources import mavlink_serial
from aegisflight.sources.mavlink_serial import SerialMavlinkTransport

ZERO = {"rx_overflow_down": 0, "rx_overflow_down_bytes": 0, "rx_overflow_up": 0, "rx_overflow_up_bytes": 0}


def transport(queue_size: int = 2) -> SerialMavlinkTransport:
    return SerialMavlinkTransport("fake", serial_factory=lambda: None, queue_size=queue_size)  # type: ignore[arg-type,return-value]


def overflow(tr: SerialMavlinkTransport, frames: int, size: int) -> None:
    """Fill the queue, then ``frames`` more of ``size`` bytes each, which the transport drops."""
    for _ in range(tr._q.maxsize + frames):
        tr._enqueue(1, bytes(size))


class Plain:
    """A transport that does not measure overflow."""

    def poll(self):
        return []

    def send(self, data: bytes) -> bool:
        return True

    def close(self) -> None:
        return None


def rx(status: dict) -> dict:
    return {k: status["frames"][k] for k in ZERO}


def test_status_reports_each_links_receive_overflow_separately():
    fc, gcs = transport(), transport()
    b = InlineIpsBridge(fc, gcs)
    assert rx(b.status()) == ZERO
    overflow(fc, frames=5, size=40)
    overflow(gcs, frames=2, size=17)
    st = b.status()
    assert rx(st) == {"rx_overflow_down": 5, "rx_overflow_down_bytes": 200,
                      "rx_overflow_up": 2, "rx_overflow_up_bytes": 34}
    assert st["frames"]["dropped_down"] == st["frames"]["dropped_up"] == 0  # policy drops are a different thing


def test_a_link_that_does_not_measure_overflow_reports_none_not_zero():
    b = InlineIpsBridge(Plain(), Plain())
    assert rx(b.status()) == dict.fromkeys(ZERO)


def test_side_tap_status_reports_the_fc_link_and_has_no_gcs_link():
    fc = transport()
    runner = SideTapRunner(fc)
    try:
        overflow(fc, frames=3, size=10)
        assert rx(runner.status()) == {"rx_overflow_down": 3, "rx_overflow_down_bytes": 30,
                                       "rx_overflow_up": None, "rx_overflow_up_bytes": None}
    finally:
        runner.close()


def test_console_notice_speaks_only_when_a_counter_grows():
    seen: dict[str, int] = {}
    assert rx_overflow_notice(ZERO, seen) is None
    assert rx_overflow_notice(dict.fromkeys(ZERO), seen) is None
    first = rx_overflow_notice({**ZERO, "rx_overflow_down": 5, "rx_overflow_down_bytes": 200}, seen)
    assert first is not None and "FC link 5 frames (+5)" in first and "GCS link" not in first
    assert rx_overflow_notice({**ZERO, "rx_overflow_down": 5, "rx_overflow_down_bytes": 200}, seen) is None
    both = rx_overflow_notice({**ZERO, "rx_overflow_down": 9, "rx_overflow_up": 2}, seen)
    assert both is not None and "FC link 9 frames (+4)" in both and "GCS link 2 frames (+2)" in both


class _Overflowing(SerialMavlinkTransport):
    """Never opens a port. The FC-side instance starts with 4 frames already lost in its receive queue."""

    def __init__(self, port: str, **kwargs) -> None:
        super().__init__(port, serial_factory=lambda: None, queue_size=1, **kwargs)  # type: ignore[arg-type,return-value]
        if port.endswith(":1"):
            overflow(self, frames=4, size=25)

    def start(self) -> None:
        return None


def test_cli_prints_the_overflow_and_records_it_at_the_end_of_the_run(tmp_path, monkeypatch, capsys):
    cli = importlib.import_module("aegisflight.cli.main")
    monkeypatch.setattr(mavlink_serial, "SerialMavlinkTransport", _Overflowing)
    monkeypatch.setattr(run_provenance, "tree_state",
                        lambda repo=None: {"commit": "c" * 40, "dirty": False, "dirty_paths": []})
    run_dir = tmp_path / "run"
    assert cli.main(["ips-bridge", "--fc-port", "socket://127.0.0.1:1", "--gcs-port", "socket://127.0.0.1:2",
                     "--allow-url", "--seconds", "0.3", "--status-interval", "0.1", "--run-dir", str(run_dir)]) == 0
    out = capsys.readouterr().out.splitlines()
    warnings = [line for line in out if line.startswith("aegis ips-bridge: WARNING receive overflow")]
    assert len(warnings) == 1 and "FC link 4 frames (+4)" in warnings[0]  # once: the counter did not grow again
    status_lines = [json.loads(line) for line in out if line.startswith("{")]
    assert status_lines and status_lines[-1]["frames"]["rx_overflow_down"] == 4
    final = json.loads((run_dir / "run_manifest.json").read_text())["bridge"]["final_status"]
    assert rx(final) == {**ZERO, "rx_overflow_down": 4, "rx_overflow_down_bytes": 100}


def test_onboard_prints_the_overflow_and_records_it_at_the_end_of_the_run(tmp_path, monkeypatch, capsys):
    from aegisflight import onboard

    monkeypatch.setattr(onboard, "_open_serial_transport", lambda *a, **k: _Overflowing("socket://127.0.0.1:1"))
    monkeypatch.setattr(run_provenance, "tree_state",
                        lambda repo=None: {"commit": "c" * 40, "dirty": False, "dirty_paths": []})
    cfg = onboard.OnboardConfig(topology="side-tap", fc_port="/dev/ttyAMA0", defense_mode="passive",
                                run_root=str(tmp_path / "runs"), status_port=0)
    assert onboard.run_onboard(cfg, seconds=0.3) == 0
    out = capsys.readouterr().out
    assert out.count("aegis onboard: WARNING receive overflow") == 1
    (manifest,) = Path(tmp_path / "runs").rglob("run_manifest.json")
    assert json.loads(manifest.read_text())["bridge"]["final_status"]["frames"]["rx_overflow_down"] == 4


def test_onboard_startup_failure_keeps_its_own_error_and_still_writes_the_manifest(tmp_path, monkeypatch):
    from aegisflight import onboard

    class NoPort:
        def __init__(self, *a, **k) -> None:
            raise OSError("status port in use")

    monkeypatch.setattr(onboard, "_open_serial_transport", lambda *a, **k: _Overflowing("socket://127.0.0.1:1"))
    monkeypatch.setattr(onboard, "BridgeStatusServer", NoPort)
    monkeypatch.setattr(run_provenance, "tree_state",
                        lambda repo=None: {"commit": "c" * 40, "dirty": False, "dirty_paths": []})
    cfg = onboard.OnboardConfig(topology="side-tap", fc_port="/dev/ttyAMA0", defense_mode="passive",
                                run_root=str(tmp_path / "runs"), status_port=8099)
    with pytest.raises(OSError, match="status port in use"):
        onboard.run_onboard(cfg, seconds=0.1)
    assert list(Path(tmp_path / "runs").rglob("run_manifest.json"))


def test_pi_monitor_tracks_the_new_counters():
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts" / "radio_test"))
    try:
        pm = importlib.import_module("pi_monitor")
    finally:
        sys.path.pop(0)
    flat = pm.extract_status({"frames": {**ZERO, "rx_overflow_down": 7, "rx_overflow_up": 1}})
    assert (flat["rx_overflow_down"], flat["rx_overflow_up"]) == (7, 1)
    assert {"rx_overflow_down", "rx_overflow_up"} <= set(pm.COUNTER_KEYS)
