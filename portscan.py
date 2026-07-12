#!/usr/bin/env python3
"""Threaded TCP port scanner. Standard library only."""

import argparse
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

WELL_KNOWN = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb",
    993: "imaps", 995: "pop3s", 3306: "mysql", 3389: "rdp",
    5432: "postgres", 6379: "redis", 8080: "http-alt", 8443: "https-alt",
    27017: "mongodb",
}


def scan_port(host, port, timeout):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((host, port))
        return port, result == 0
    finally:
        sock.close()


def parse_ports(spec):
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)


def scan(host, ports, timeout, workers):
    open_ports = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(scan_port, host, port, timeout): port for port in ports}
        for future in as_completed(futures):
            port, is_open = future.result()
            if is_open:
                open_ports.append(port)
    return sorted(open_ports)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Threaded TCP port scanner.")
    parser.add_argument("host")
    parser.add_argument("ports", nargs="?", default="1-1024", help="e.g. '22,80,443' or '1-1024' or both")
    parser.add_argument("--timeout", type=float, default=1.0)
    parser.add_argument("--workers", type=int, default=200)
    args = parser.parse_args(argv)

    try:
        host_ip = socket.gethostbyname(args.host)
    except socket.gaierror as e:
        print(f"error: could not resolve '{args.host}': {e}", file=sys.stderr)
        return 1

    ports = parse_ports(args.ports)
    print(f"scanning {args.host} ({host_ip}), {len(ports)} port(s)...")
    open_ports = scan(host_ip, ports, args.timeout, args.workers)

    if not open_ports:
        print("no open ports found")
        return 0

    for port in open_ports:
        service = WELL_KNOWN.get(port, "")
        print(f"  {port}/tcp  open  {service}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
