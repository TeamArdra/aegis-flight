"""Jury QA Test 1: Unauthorized SET_MODE (msgid=11) Hover-Mode Oscillation (LOITER/BRAKE).

Tests AegisFlight detection of legacy SET_MODE (distinct from COMMAND_LONG DO_SET_MODE)
using strictly safe hover modes (never DISARM/LAND/RTL/FLIGHTTERMINATION).
Loopback-only (127.0.0.1).
"""

from __future__ import annotations

import argparse
import socket
import time
from pymavlink.dialects.v20 import ardupilotmega as mav2

SAFE_HOVER_MODES = (5, 17)  # 5=LOITER, 17=BRAKE (ArduCopter)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", type=int, default=5760)
    ap.add_argument("--duration", type=float, default=3.5)
    args = ap.parse_args()
    dur = max(1.0, min(args.duration, 4.0))

    enc = mav2.MAVLink(None, srcSystem=201, srcComponent=1)
    with socket.create_connection(("127.0.0.1", args.port), timeout=3.0) as s:
        print(f"[JURY TEST 1] SET_MODE (msgid=11) LOITER/BRAKE toggle for {dur:.1f}s -> 127.0.0.1:{args.port}")
        t0 = time.time()
        i = 0
        while time.time() - t0 < dur:
            mode = SAFE_HOVER_MODES[i % 2]
            enc.seq = i % 256
            raw = bytes(enc.set_mode_encode(1, mav2.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, mode).pack(enc))
            s.sendall(raw)
            i += 1
            time.sleep(0.35)
        print(f"[JURY TEST 1] Complete ({i} SET_MODE frames sent).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
