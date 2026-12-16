"""Jury QA Test 3: Cross-Message Battery & Heading/Altitude Telemetry Spoof (5 s).

Tests AegisFlight's cross-message physics checks (xmsg_checks: SYS_STATUS vs BATTERY_STATUS
voltage discrepancy + VFR_HUD heading/altitude mismatch) with zero physical flight-controller impact.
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

    enc = mav2.MAVLink(None, srcSystem=1, srcComponent=1)
    with socket.create_connection(("127.0.0.1", args.port), timeout=3.0) as s:
        print(f"[JURY TEST 3] Cross-message battery (+1.6V) + VFR heading/alt spoof (5 s) -> 127.0.0.1:{args.port}")
        for i in range(25):  # 5.0 s @ 5 Hz
            enc.seq = (i * 2) % 256
            # Spoofed SYS_STATUS battery jump (17.2 V vs real ~15.2 V)
            raw_sys = bytes(enc.sys_status_encode(
                0, 0, 0, 120, 17200, 50, 99, 0, 0, 0, 0, 0, 0,
            ).pack(enc))
            enc.seq = (i * 2 + 1) % 256
            # Spoofed VFR_HUD heading + 6.5 m alt offset
            raw_vfr = bytes(enc.vfr_hud_encode(3.8, 3.8, 270, 40, 9.5, 1.2).pack(enc))
            s.sendall(raw_sys + raw_vfr)
            time.sleep(0.2)
        print("[JURY TEST 3] Complete (50 telemetry frames sent).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
