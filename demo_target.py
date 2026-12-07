#!/usr/bin/env python3
"""Interactive safe loopback target simulator for network recon demonstrations."""

from __future__ import annotations

import argparse
import ipaddress
import socket
import threading
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class DemoService:
    label: str
    banner: bytes
    mode: str = "banner"  # "banner", "http", or "redis"


DEMO_SERVICES: dict[int, DemoService] = {
    21: DemoService("FTP (High Risk)", b"220 Demo-FTP Server (vsFTPd 2.3.4-demo) Ready\r\n"),
    22: DemoService("SSH", b"SSH-2.0-OpenSSH_8.9p1 Demo\r\n"),
    23: DemoService("Telnet (Critical)", b"Demo Telnet Server - Login: \r\n"),
    80: DemoService("HTTP", b"", mode="http"),
    445: DemoService("SMB (Critical)", b""),
    3306: DemoService("MySQL (High Risk)", b"5.7.42-DemoMySQL\n"),
    3389: DemoService("RDP (High Risk)", b""),
    5900: DemoService("VNC (Critical)", b"RFB 003.008\n"),
    6379: DemoService("Redis (Critical)", b"", mode="redis"),
    8080: DemoService("HTTP-Alt", b"", mode="http"),
    27017: DemoService("MongoDB (Critical)", b""),
}


def handle_client(
    conn: socket.socket,
    addr: tuple[str, int],
    port: int,
    svc: DemoService,
    quiet: bool,
    hit_lock: threading.Lock,
    hit_counts: dict[int, int],
) -> None:
    """Handle one client probe with realistic banners or protocol replies."""
    with hit_lock:
        hit_counts[port] = hit_counts.get(port, 0) + 1
    if not quiet:
        print(f"[HIT] {addr[0]}:{addr[1]} -> :{port} ({svc.label})")

    with conn:
        conn.settimeout(2.0)
        try:
            if svc.mode == "banner":
                if svc.banner:
                    conn.sendall(svc.banner)
                return

            req = conn.recv(1024)
            if svc.mode == "http":
                body = b"<h1>Demo Recon Target</h1>\n"
                head = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Server: DemoHTTP/1.2\r\n"
                    b"X-Powered-By: CyberDemo\r\n"
                    b"Content-Type: text/html\r\n"
                    b"Connection: close\r\n\r\n"
                )
                conn.sendall(head if req.upper().startswith(b"HEAD") else head + body)
            elif svc.mode == "redis":
                if b"PING" in req.upper():
                    conn.sendall(b"+PONG\r\n")
                else:
                    conn.sendall(b"-ERR unknown command\r\n")
        except OSError:
            pass


def serve_port(
    sock: socket.socket,
    port: int,
    svc: DemoService,
    stop_event: threading.Event,
    quiet: bool,
    hit_lock: threading.Lock,
    hit_counts: dict[int, int],
) -> None:
    """Accept connections on a simulated service socket until stopped."""
    sock.settimeout(0.4)
    while not stop_event.is_set():
        try:
            conn, addr = sock.accept()
            threading.Thread(
                target=handle_client,
                args=(conn, addr, port, svc, quiet, hit_lock, hit_counts),
                daemon=True,
            ).start()
        except socket.timeout:
            continue
        except OSError:
            break


def start_demo_servers(
    host: str = "127.0.0.1",
    selected_ports: list[int] | None = None,
    quiet: bool = False,
) -> tuple[list[socket.socket], list[str], list[int], threading.Event, dict[int, int]]:
    """Bind demo services on a loopback host and start listener threads."""
    ip_obj = ipaddress.ip_address(host)
    if not ip_obj.is_loopback:
        raise ValueError("Refusing to bind demo target to a non-loopback address.")

    family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
    stop_event = threading.Event()
    hit_lock = threading.Lock()
    hit_counts: dict[int, int] = {}
    sockets: list[socket.socket] = []
    active: list[str] = []
    skipped: list[int] = []

    ports_to_bind = selected_ports or sorted(DEMO_SERVICES)
    for port in ports_to_bind:
        svc = DEMO_SERVICES.get(port, DemoService(f"Custom-{port}", f"DemoService-{port}\r\n".encode()))
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
            sock.listen(16)
            sockets.append(sock)
            active.append(f"{port} ({svc.label})")
            threading.Thread(
                target=serve_port,
                args=(sock, port, svc, stop_event, quiet, hit_lock, hit_counts),
                daemon=True,
            ).start()
        except OSError:
            sock.close()
            skipped.append(port)

    return sockets, active, skipped, stop_event, hit_counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Simulate safe loopback services for recon demos.")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback bind IP (default: 127.0.0.1).")
    parser.add_argument("--ports", help="Optional comma-separated ports to simulate.")
    parser.add_argument("--seconds", type=float, default=0, help="Auto-stop after N seconds (0 = until Ctrl+C).")
    parser.add_argument("--quiet", action="store_true", help="Suppress per-connection hit logs.")
    args = parser.parse_args(argv)

    selected = [int(p.strip()) for p in args.ports.split(",") if p.strip()] if args.ports else None
    sockets, active, skipped, stop_event, hit_counts = start_demo_servers(args.host, selected, args.quiet)

    print(f"=== Interactive Demo Target Simulator ({args.host}) ===")
    print("Listening on:", ", ".join(active) if active else "None")
    if skipped:
        print(f"Skipped privileged/busy ports: {skipped} (run with sudo/Admin for <1024 ports)")
    print(f"Run `python3 recon.py {args.host}` in another terminal. Press Ctrl+C to stop.")

    try:
        if args.seconds > 0:
            time.sleep(args.seconds)
        else:
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        for sock in sockets:
            sock.close()
        total_hits = sum(hit_counts.values())
        print(f"\nDemo target stopped. Total connections handled: {total_hits}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
