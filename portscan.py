#!/usr/bin/env python3
"""Threaded TCP port scanner with banner grabbing, presets, and structured output.

Standard library only.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from typing import Iterable

__version__ = "0.2.0"

WELL_KNOWN: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    69: "tftp",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    123: "ntp",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "smb",
    465: "smtps",
    514: "syslog",
    587: "submission",
    636: "ldaps",
    873: "rsync",
    990: "ftps",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1433: "mssql",
    1521: "oracle",
    2049: "nfs",
    2181: "zookeeper",
    2375: "docker",
    2376: "docker-tls",
    3000: "http-dev",
    3306: "mysql",
    3389: "rdp",
    4000: "http-alt",
    5000: "http-alt",
    5432: "postgres",
    5672: "amqp",
    5900: "vnc",
    5984: "couchdb",
    6379: "redis",
    6443: "kubernetes",
    7474: "neo4j",
    8000: "http-alt",
    8008: "http-alt",
    8080: "http-alt",
    8081: "http-alt",
    8443: "https-alt",
    8888: "http-alt",
    9000: "http-alt",
    9042: "cassandra",
    9090: "prometheus",
    9092: "kafka",
    9200: "elasticsearch",
    9300: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
    28017: "mongodb-web",
}

PRESETS: dict[str, list[int]] = {
    "web": [80, 443, 3000, 4000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000],
    "db": [1433, 1521, 3306, 5432, 5984, 6379, 7474, 8529, 9042, 9200, 11211, 27017, 28017],
    "common": [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465,
        587, 993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379,
        8000, 8080, 8443, 27017,
    ],
    "top": [
        7, 9, 13, 20, 21, 22, 23, 25, 26, 37,
        53, 79, 80, 81, 88, 106, 110, 111, 113, 119,
        135, 139, 143, 144, 179, 199, 389, 427, 443, 444,
        445, 465, 513, 514, 515, 543, 544, 548, 554, 587,
        631, 636, 646, 873, 990, 993, 995, 1025, 1026, 1027,
        1028, 1029, 1080, 1110, 1433, 1521, 1720, 1723, 1755, 1900,
        2000, 2001, 2049, 2121, 2181, 2375, 2717, 3000, 3128, 3306,
        3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357,
        5432, 5631, 5666, 5672, 5800, 5900, 6000, 6001, 6379, 6646,
        7070, 8000, 8008, 8080, 8443, 8888, 9090, 9200, 11211, 27017,
    ],
}

HTTP_HINT_PORTS: frozenset[int] = frozenset({
    80, 81, 3000, 4000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090,
})

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


@dataclass(frozen=True)
class PortResult:
    """Result of probing a single TCP port."""

    port: int
    open: bool
    service: str = ""
    latency_ms: float = 0.0
    banner: str | None = None
    protocol: str = "tcp"


def parse_ports(spec: str) -> list[int]:
    """Parse a port specification such as '22,80,443,8000-8010' into sorted ports."""
    if not spec or not spec.strip():
        raise ValueError("port specification cannot be empty")

    ports: set[int] = set()
    for raw_part in spec.split(","):
        part = raw_part.strip()
        if not part:
            continue
        if "-" in part:
            bounds = part.split("-")
            if len(bounds) != 2 or not bounds[0].strip() or not bounds[1].strip():
                raise ValueError(f"invalid port range: {part!r}")
            try:
                start = int(bounds[0].strip())
                end = int(bounds[1].strip())
            except ValueError as exc:
                raise ValueError(f"invalid port range: {part!r}") from exc
            if start < 1 or end > 65535 or start > end:
                raise ValueError(f"port range out of bounds (1-65535): {part!r}")
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(part)
            except ValueError as exc:
                raise ValueError(f"invalid port number: {part!r}") from exc
            if port < 1 or port > 65535:
                raise ValueError(f"port out of bounds (1-65535): {port}")
            ports.add(port)

    if not ports:
        raise ValueError("port specification produced no valid ports")
    return sorted(ports)


def resolve_host(host: str) -> tuple[str, int]:
    """Resolve hostname or IP literal into (ip_address, socket_family)."""
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    for family, _, _, _, sockaddr in infos:
        if family == socket.AF_INET:
            return sockaddr[0], socket.AF_INET
    family, _, _, _, sockaddr = infos[0]
    return sockaddr[0], family


def _sanitize_banner(raw: bytes, max_len: int = 120) -> str | None:
    """Decode and strip control/escape sequences from a raw service banner."""
    if not raw:
        return None
    text = raw.decode("utf-8", errors="replace")
    text = ANSI_ESCAPE_RE.sub("", text)

    lines: list[str] = []
    for line in text.splitlines():
        cleaned = "".join(ch if (32 <= ord(ch) != 127) else " " for ch in line)
        cleaned = " ".join(cleaned.split())
        if cleaned:
            lines.append(cleaned)

    if not lines:
        return None

    joined = " | ".join(lines)
    if len(joined) > max_len:
        joined = joined[: max_len - 3].rstrip() + "..."
    return joined


def _grab_banner(sock: socket.socket, host_header: str, port: int, timeout: float) -> str | None:
    """Safely read an initial banner or send a minimal HEAD probe if silent."""
    passive_timeout = min(timeout, 0.3)
    probe_timeout = min(timeout, 0.45)

    def _send_http_probe() -> bytes:
        probe = (
            f"HEAD / HTTP/1.0\r\nHost: {host_header}\r\n"
            "User-Agent: portscan\r\nConnection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        sock.settimeout(probe_timeout)
        sock.sendall(probe)
        return sock.recv(1024)

    try:
        if port in HTTP_HINT_PORTS:
            data = _send_http_probe()
            return _sanitize_banner(data)

        sock.settimeout(passive_timeout)
        try:
            data = sock.recv(1024)
            if data:
                return _sanitize_banner(data)
            return None
        except socket.timeout:
            data = _send_http_probe()
            return _sanitize_banner(data)
    except OSError:
        return None


def scan_port_detailed(
    host: str,
    port: int,
    timeout: float = 1.0,
    grab_banner: bool = False,
    family: int | None = None,
    banner_host: str | None = None,
) -> PortResult:
    """Probe a single TCP port and return a PortResult with latency and optional banner."""
    if family is None:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET

    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        start = time.perf_counter()
        result = sock.connect_ex((host, port))
        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
        if result != 0:
            return PortResult(port=port, open=False, latency_ms=latency_ms)

        service = WELL_KNOWN.get(port, "")
        banner = (
            _grab_banner(sock, banner_host or host, port, timeout)
            if grab_banner
            else None
        )
        return PortResult(
            port=port,
            open=True,
            service=service,
            latency_ms=latency_ms,
            banner=banner,
        )
    except OSError:
        return PortResult(port=port, open=False)
    finally:
        sock.close()


def scan_port(host: str, port: int, timeout: float = 1.0) -> tuple[int, bool]:
    """Probe a single TCP port and return (port, is_open)."""
    res = scan_port_detailed(host, port, timeout=timeout, grab_banner=False)
    return res.port, res.open


def scan_detailed(
    host: str,
    ports: Iterable[int],
    timeout: float = 1.0,
    workers: int = 200,
    grab_banner: bool = False,
    family: int | None = None,
    banner_host: str | None = None,
) -> list[PortResult]:
    """Scan ports concurrently and return sorted PortResult entries for open ports."""
    port_list = list(ports)
    if not port_list:
        return []

    max_workers = max(1, min(workers, len(port_list)))
    open_results: list[PortResult] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {
            pool.submit(
                scan_port_detailed,
                host,
                port,
                timeout,
                grab_banner,
                family,
                banner_host,
            ): port
            for port in port_list
        }
        for future in as_completed(futures):
            res = future.result()
            if res.open:
                open_results.append(res)

    return sorted(open_results, key=lambda r: r.port)


def scan(host: str, ports: Iterable[int], timeout: float = 1.0, workers: int = 200) -> list[int]:
    """Scan ports concurrently and return a sorted list of open port numbers."""
    return [r.port for r in scan_detailed(host, ports, timeout=timeout, workers=workers)]


def _format_json(
    host: str,
    host_ip: str,
    total_scanned: int,
    elapsed_ms: float,
    results: list[PortResult],
) -> str:
    payload = {
        "host": host,
        "ip": host_ip,
        "scanned": total_scanned,
        "elapsed_ms": round(elapsed_ms, 2),
        "open_ports": [
            {
                "port": r.port,
                "protocol": r.protocol,
                "state": "open",
                "service": r.service,
                "latency_ms": r.latency_ms,
                "banner": r.banner,
            }
            for r in results
        ],
    }
    return json.dumps(payload, indent=2)


def _format_csv(results: list[PortResult]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["port", "protocol", "state", "service", "latency_ms", "banner"])
    for r in results:
        writer.writerow([
            r.port,
            r.protocol,
            "open",
            r.service,
            f"{r.latency_ms:.2f}",
            r.banner or "",
        ])
    return buf.getvalue().rstrip("\n")


def _should_use_color(no_color_flag: bool) -> bool:
    if no_color_flag:
        return False
    if os.environ.get("NO_COLOR", "") != "":
        return False
    return sys.stdout.isatty()


def _format_human(
    host: str,
    host_ip: str,
    total_scanned: int,
    elapsed_ms: float,
    results: list[PortResult],
    show_banner: bool,
    use_color: bool,
) -> str:
    def style(text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if use_color else text

    lines: list[str] = []
    target_label = host if host == host_ip else f"{host} ({host_ip})"
    header_msg = f"scanning {target_label}, {total_scanned} port(s)..."
    lines.append(style(header_msg, "36"))

    if not results:
        lines.append(
            f"no open ports found ({total_scanned} scanned in {elapsed_ms / 1000.0:.2f}s)"
        )
        return "\n".join(lines)

    col_header = f"  {'PORT':<10} {'STATE':<7} {'SERVICE':<12} {'LATENCY':>8}"
    if show_banner:
        col_header += "   BANNER"
    lines.append(style(col_header, "2"))

    for r in results:
        port_col = style(f"{r.port}/{r.protocol}", "1;36")
        port_pad = " " * max(1, 10 - len(f"{r.port}/{r.protocol}"))
        state_col = style("open   ", "32")
        svc = r.service or "-"
        svc_col = f"{svc:<12}"
        lat_col = style(f"{r.latency_ms:>6.2f}ms", "2")
        row = f"  {port_col}{port_pad} {state_col} {svc_col} {lat_col}"
        if show_banner and r.banner:
            row += f"   {r.banner}"
        lines.append(row)

    summary = f"{len(results)} open / {total_scanned} scanned in {elapsed_ms / 1000.0:.2f}s"
    lines.append(style(summary, "2"))
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    epilog = (
        "presets:\n"
        "  web      common HTTP/dev ports (80, 443, 3000, 8000, 8080, 8443, ...)\n"
        "  db       common database ports (1433, 3306, 5432, 6379, 9200, 27017, ...)\n"
        "  common   29 frequently exposed TCP services\n"
        "  top      top 100 well-known TCP ports\n\n"
        "examples:\n"
        "  portscan 127.0.0.1 22,80,443,8000-8010\n"
        "  portscan localhost --preset web --banner\n"
        "  portscan 10.0.0.1 --preset db --json"
    )
    parser = argparse.ArgumentParser(
        prog="portscan",
        description="Threaded TCP port scanner. Standard library only.",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("host", help="target hostname or IP address")
    parser.add_argument(
        "ports",
        nargs="?",
        default=None,
        help="ports/ranges, e.g. '22,80,443,8000-8010' (default: 1-1024)",
    )
    parser.add_argument(
        "-p",
        "--ports",
        dest="ports_flag",
        default=None,
        help="port specification (alternative to positional ports)",
    )
    parser.add_argument(
        "--preset",
        choices=sorted(PRESETS.keys()),
        default=None,
        help="scan a built-in port preset (web, db, common, top)",
    )
    parser.add_argument(
        "--banner",
        action="store_true",
        help="grab initial service banner on open ports",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=1.0,
        help="per-port socket timeout in seconds (default: 1.0)",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=200,
        help="concurrent worker threads (default: 200)",
    )
    output_group = parser.add_mutually_exclusive_group()
    output_group.add_argument(
        "--json",
        action="store_true",
        help="emit scan results as JSON",
    )
    output_group.add_argument(
        "--csv",
        action="store_true",
        help="emit scan results as CSV",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="disable ANSI colors (also respects NO_COLOR)",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _resolve_port_list(
    ports_pos: str | None,
    ports_flag: str | None,
    preset: str | None,
) -> list[int]:
    port_set: set[int] = set()
    if preset is not None:
        port_set.update(PRESETS[preset])
    if ports_pos is not None:
        port_set.update(parse_ports(ports_pos))
    if ports_flag is not None:
        port_set.update(parse_ports(ports_flag))
    if not port_set:
        port_set.update(parse_ports("1-1024"))
    return sorted(port_set)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        print("error: --timeout must be greater than 0", file=sys.stderr)
        return 2
    if args.workers < 1:
        print("error: --workers must be at least 1", file=sys.stderr)
        return 2

    try:
        ports = _resolve_port_list(args.ports, args.ports_flag, args.preset)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    try:
        host_ip, family = resolve_host(args.host)
    except (socket.gaierror, OSError) as exc:
        print(f"error: could not resolve '{args.host}': {exc}", file=sys.stderr)
        return 1

    start = time.perf_counter()
    results = scan_detailed(
        host_ip,
        ports,
        timeout=args.timeout,
        workers=args.workers,
        grab_banner=args.banner,
        family=family,
        banner_host=args.host,
    )
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    if args.json:
        print(_format_json(args.host, host_ip, len(ports), elapsed_ms, results))
    elif args.csv:
        print(_format_csv(results))
    else:
        use_color = _should_use_color(args.no_color)
        print(
            _format_human(
                args.host,
                host_ip,
                len(ports),
                elapsed_ms,
                results,
                show_banner=args.banner,
                use_color=use_color,
            )
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
