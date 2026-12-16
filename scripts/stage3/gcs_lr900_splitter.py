"""Bidirectional LR900 COM splitter for Mission Planner (TCP 127.0.0.1:5760) + AegisFlight GCS (UDP 14552)."""
from __future__ import annotations

import argparse
import socket
import threading
import time
import serial


def _extract_mavlink_frames(buf: bytearray) -> list[bytes]:
    """Extract complete MAVLink v1/v2 frames from a raw serial byte buffer for clean UDP datagrams."""
    frames: list[bytes] = []
    i = 0
    n = len(buf)
    while i < n:
        stx = buf[i]
        if stx == 0xFD:  # MAVLink v2
            if i + 10 > n:
                break
            plen = buf[i + 1]
            incompat = buf[i + 2]
            sig_len = 13 if (incompat & 0x01) else 0
            flen = 10 + plen + 2 + sig_len
            if i + flen > n:
                break
            frames.append(bytes(buf[i : i + flen]))
            i += flen
        elif stx == 0xFE:  # MAVLink v1
            if i + 6 > n:
                break
            plen = buf[i + 1]
            flen = 6 + plen + 2
            if i + flen > n:
                break
            frames.append(bytes(buf[i : i + flen]))
            i += flen
        else:
            i += 1
    if i > 0:
        del buf[:i]
    if len(buf) > 4096:
        buf.clear()
    return frames


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", default="COM3", help="Local GCS LR900 COM port (default: COM3)")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--tcp-port", type=int, default=5760, help="TCP port for Mission Planner")
    ap.add_argument("--aegis-port", type=int, default=14552, help="UDP port for aegis serve")
    args = ap.parse_args()

    ser = serial.Serial(args.port, args.baud, timeout=0.02, write_timeout=1.0)
    ser.reset_input_buffer()

    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    aegis_peer = ("127.0.0.1", args.aegis_port)

    tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp_srv.bind(("127.0.0.1", args.tcp_port))
    tcp_srv.listen(4)

    clients_lock = threading.Lock()
    tcp_clients: list[socket.socket] = []
    ser_lock = threading.Lock()
    stats = {"rx": 0, "tx": 0}

    def handle_client(conn: socket.socket, addr: tuple[str, int]) -> None:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with clients_lock:
            tcp_clients.append(conn)
        print(f"[SPLITTER] Mission Planner connected from {addr}", flush=True)
        try:
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                with ser_lock:
                    ser.write(data)
                    stats["tx"] += len(data)
                # Also mirror framed uplink MAVLink to local AegisFlight GCS (UDP 14552) so the Flight Ops UI sees uplink attacks live
                up_buf = bytearray(data)
                for frame in _extract_mavlink_frames(up_buf):
                    try:
                        udp_sock.sendto(frame, aegis_peer)
                    except OSError:
                        pass
        except OSError:
            pass
        finally:
            with clients_lock:
                if conn in tcp_clients:
                    tcp_clients.remove(conn)
            try:
                conn.close()
            except Exception:
                pass
            print(f"[SPLITTER] Mission Planner disconnected {addr}", flush=True)

    def accept_loop() -> None:
        while True:
            try:
                conn, addr = tcp_srv.accept()
                threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
            except OSError:
                break

    threading.Thread(target=accept_loop, daemon=True).start()
    print(f"[SPLITTER] {args.port}@{args.baud} -> Mission Planner TCP 127.0.0.1:{args.tcp_port} & AegisFlight UDP:{args.aegis_port}", flush=True)

    last_log = time.monotonic()
    rx_buf = bytearray()
    while True:
        try:
            chunk = ser.read(ser.in_waiting or 1)
        except serial.SerialException:
            print(f"[SPLITTER] {args.port} disconnected — waiting to reconnect...", flush=True)
            rx_buf.clear()
            try:
                ser.close()
            except Exception:
                pass
            while True:
                time.sleep(1.0)
                try:
                    with ser_lock:
                        ser = serial.Serial(args.port, args.baud, timeout=0.02, write_timeout=1.0)
                        ser.reset_input_buffer()
                    print(f"[SPLITTER] Reconnected to {args.port}@{args.baud}!", flush=True)
                    break
                except Exception:
                    pass
            continue
        if chunk:
            stats["rx"] += len(chunk)
            rx_buf.extend(chunk)
            for frame in _extract_mavlink_frames(rx_buf):
                try:
                    udp_sock.sendto(frame, aegis_peer)
                except OSError:
                    pass
            with clients_lock:
                dead = []
                for c in tcp_clients:
                    try:
                        c.sendall(chunk)
                    except OSError:
                        dead.append(c)
                for c in dead:
                    tcp_clients.remove(c)
        now = time.monotonic()
        if now - last_log >= 5.0:
            with clients_lock:
                n_cli = len(tcp_clients)
            print(f"[SPLITTER] rx={stats['rx']}B tx={stats['tx']}B mp_clients={n_cli}", flush=True)
            last_log = now


if __name__ == "__main__":
    main()
