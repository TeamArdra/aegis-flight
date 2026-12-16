"""Jury QA Test 5: Semantic Firewall Failsafe & Speed Param Tamper Probe (3 s).

Attempts unauthorized PARAM_SET writes to FS_GCS_ENABLE=0 and WP_SPD=12.0 from sysid=203.
In active-ips, SemanticFirewall drops these inline before reaching Pixhawk.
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

    enc = mav2.MAVLink(None, srcSystem=203, srcComponent=190)
    targets = [
        (b"FS_GCS_ENABLE", 0.0, mav2.MAV_PARAM_TYPE_INT8),
        (b"WP_SPD", 12.0, mav2.MAV_PARAM_TYPE_REAL32),
    ]
    with socket.create_connection(("127.0.0.1", args.port), timeout=3.0) as s:
        print(f"[JURY TEST 5] Semantic Firewall param tamper probe (FS_GCS_ENABLE / WP_SPD) -> 127.0.0.1:{args.port}")
        for i in range(12):
            name, val, ptype = targets[i % 2]
            enc.seq = i % 256
            raw = bytes(enc.param_set_encode(1, 1, name, val, ptype).pack(enc))
            s.sendall(raw)
            time.sleep(0.25)
        print("[JURY TEST 5] Complete (12 param tamper frames sent).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
