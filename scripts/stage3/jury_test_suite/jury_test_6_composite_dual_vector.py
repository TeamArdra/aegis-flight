"""Jury QA Test 6: Composite Dual-Vector Assault (Telemetry +6m Bias + Rogue SysID Seq Gaps, 5 s).

Tests AegisFlight's multi-detector fusion under simultaneous dual-vector perturbation
with zero physical flight-controller impact.
Loopback-only (127.0.0.1).
"""

from __future__ import annotations

import argparse
import socket
import time
from pymavlink.dialects.v20 import ardupilotmega as mav2


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", type=int, default=5760)
    args = ap.parse_args()

    enc_fc = mav2.MAVLink(None, srcSystem=1, srcComponent=1)
    enc_rogue = mav2.MAVLink(None, srcSystem=204, srcComponent=190)
    with socket.create_connection(("127.0.0.1", args.port), timeout=3.0) as s:
        print(f"[JURY TEST 6] Composite dual-vector (VFR +6m/+4m/s + rogue sysid=204 seq gaps, 5 s) -> 127.0.0.1:{args.port}")
        rseq = 0
        for i in range(25):  # 5.0 s @ 5 Hz
            enc_fc.seq = i % 256
            raw_vfr = bytes(enc_fc.vfr_hud_encode(4.2, 4.2, 45, 42, 9.0, 0.5).pack(enc_fc))
            rseq = (rseq + 53) % 256
            enc_rogue.seq = rseq
            raw_hb = bytes(enc_rogue.heartbeat_encode(mav2.MAV_TYPE_GCS, mav2.MAV_AUTOPILOT_INVALID, 0, 0, 0).pack(enc_rogue))
            s.sendall(raw_vfr + raw_hb)
            time.sleep(0.2)
        print("[JURY TEST 6] Complete (50 composite frames sent).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
