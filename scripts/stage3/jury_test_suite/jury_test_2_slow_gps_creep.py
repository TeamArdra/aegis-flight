"""Jury QA Test 2: Stealth Slow Eastward GPS Creep (CUSUM Test, 0 -> 5.0 m over 8 s, vz=0).

Tests AegisFlight's CUSUM gradual-drift detector & GPS/IMU cross-check using clean HDOP (1.4)
and 14 satellites with strictly horizontal gentle creep (0.5 m/s East, zero altitude change).
Loopback-only (127.0.0.1).
"""

from __future__ import annotations

import argparse
import math
import socket
import time
from pymavlink.dialects.v20 import ardupilotmega as mav2


def _read_anchor(sock: socket.socket, wait_s: float = 1.5) -> tuple[float, float, float]:
    sock.settimeout(0.2)
    p = mav2.MAVLink(None)
    p.robust_parsing = True
    lat, lon, alt = 19.1358, 72.9065, 3.0
    t0 = time.time()
    while time.time() - t0 < wait_s:
        try:
            data = sock.recv(4096)
        except OSError:
            continue
        for b in data:
            m = p.parse_char(bytes([b]))
            if m and m.get_type() == "GLOBAL_POSITION_INT" and m.get_srcSystem() == 1:
                if abs(m.lat) > 1000:
                    lat, lon, alt = m.lat / 1e7, m.lon / 1e7, m.relative_alt / 1000.0
                    return lat, lon, alt
    return lat, lon, alt


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", type=int, default=5760)
    ap.add_argument("--gps-id", type=int, default=0)
    args = ap.parse_args()

    with socket.create_connection(("127.0.0.1", args.port), timeout=3.0) as s:
        base_lat, base_lon, base_alt = _read_anchor(s)
        cos_lat = max(0.2, math.cos(math.radians(base_lat)))
        enc_gcs = mav2.MAVLink(None, srcSystem=255, srcComponent=190)
        enc_fc = mav2.MAVLink(None, srcSystem=1, srcComponent=1)
        print(f"[JURY TEST 2] Stealth Eastward GPS creep (0->5.0m, +0.5m/s, vz=0) from ({base_lat:.5f},{base_lon:.5f})")
        for i in range(40):  # 8.0 s @ 5 Hz
            now = time.time()
            east_m = (i + 1) * 0.125  # 0.125 m -> 5.0 m smooth creep
            spoof_lat = int(base_lat * 1e7)
            spoof_lon = int((base_lon + east_m / (111_111.0 * cos_lat)) * 1e7)
            alt_mm = int(base_alt * 1000.0)
            gps_sec = max(0.0, now - 315964800.0 + 18.0)
            enc_gcs.seq = i % 256
            raw_in = bytes(enc_gcs.gps_input_encode(
                int(now * 1e6), args.gps_id, 0, int((gps_sec % 604800) * 1000), int(gps_sec // 604800),
                4, spoof_lat, spoof_lon, float(base_alt), 1.4, 1.4, 0.0, 0.5, 0.0, 0.5, 1.5, 1.5, 14,
            ).pack(enc_gcs))
            enc_fc.seq = (i * 2) % 256
            raw_gpi = bytes(enc_fc.global_position_int_encode(
                int(now * 1000) & 0xFFFFFFFF, spoof_lat, spoof_lon, alt_mm, alt_mm, 0, 50, 0, 0,
            ).pack(enc_fc))
            s.sendall(raw_in + raw_gpi)
            time.sleep(0.2)
        print("[JURY TEST 2] Complete (40 slow-creep GPS ticks sent).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
