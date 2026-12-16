"""Jury QA Test 4: Non-Heartbeat Mixed-Message Rate Flood (55 Hz, 4 s, ~1100 B/s).

Tests AegisFlight's auto_rate_baseline DoS detection using STATUSTEXT + NAMED_VALUE_FLOAT
instead of HEARTBEAT frames, staying safely below LR900's 2800 B/s link cap.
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

    enc = mav2.MAVLink(None, srcSystem=202, srcComponent=190)
    with socket.create_connection(("127.0.0.1", args.port), timeout=3.0) as s:
        print(f"[JURY TEST 4] Mixed-message DoS burst (55 Hz NAMED_VALUE_FLOAT, 4 s) -> 127.0.0.1:{args.port}")
        for i in range(220):  # ~4.0 s @ 55 Hz
            enc.seq = i % 256
            raw = bytes(enc.named_value_float_encode(i * 18, b"FLOOD_QA", float(i)).pack(enc))
            s.sendall(raw)
            time.sleep(0.018)
        print("[JURY TEST 4] Complete (220 flood frames sent).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
