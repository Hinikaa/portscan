<div align="center">
  <img src="logo.png" alt="portscan logo" width="110" />
  <h1>portscan</h1>
  <p>A fast, zero-dependency threaded TCP port scanner with banner grabbing, port presets, and JSON/CSV output.</p>

  <p>
    <a href="https://github.com/Hinikaa/portscan/actions/workflows/ci.yml">
      <img src="https://github.com/Hinikaa/portscan/actions/workflows/ci.yml/badge.svg" alt="CI" />
    </a>
    <a href="LICENSE">
      <img src="https://img.shields.io/github/license/Hinikaa/portscan" alt="License" />
    </a>
    <img src="https://img.shields.io/badge/Python-3.10%2B-3776ab" alt="Python 3.10+" />
    <img src="https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey" alt="Linux and macOS" />
  </p>
</div>

![portscan demo](demo.gif)

## What is portscan?

`portscan` is a single-file TCP connect scanner written in pure Python using only the standard library. It resolves a target host, sweeps ports concurrently with a thread pool, measures per-port connect latency in milliseconds, and optionally grabs and sanitizes service banners.

In an interactive terminal, open ports render as a color-coded table; when piped, redirected, or switched to `--json` / `--csv`, it emits clean machine-readable output automatically. Because it uses standard `connect()` sockets rather than raw packets, it runs as an unprivileged user on Linux and macOS with zero third-party packages.

## Install

### Run directly (no install required)

Clone the repo and invoke `portscan.py` with Python 3.10+:

```sh
git clone https://github.com/Hinikaa/portscan.git
cd portscan
python3 portscan.py --help
```

### Install as a CLI command

`pyproject.toml` exposes a `portscan` console entry point (`portscan:main`), so you can install it locally with `pip` or `pipx`:

```sh
pip install .
# or isolated with pipx:
pipx install .
```

Then run `portscan` directly from anywhere on `$PATH`.

## Quick tour

### Port specs, latency, and banner grabbing

Pass comma-separated ports, ranges (`start-end`), or both, and add `--banner` to probe open services:

```text
$ python3 portscan.py 127.0.0.1 54855,41791,60343,47017 --banner
scanning 127.0.0.1, 4 port(s)...
  PORT       STATE   SERVICE       LATENCY   BANNER
  41791/tcp  open    -              0.12ms   HTTP/1.1 200 OK | Server: nginx/1.26.1
  54855/tcp  open    -              0.15ms   SSH-2.0-OpenSSH_9.6
  60343/tcp  open    -              0.08ms   +PONG
3 open / 4 scanned in 0.30s
```

Ports are deduplicated and sorted before scanning. If you omit ports and `--preset`, `portscan` defaults to `1-1024`.

### Built-in presets

Use `--preset` to sweep common service groups without memorizing port lists (`web`, `db`, `common`, or `top`):

```sh
portscan localhost --preset web --banner
portscan 10.0.0.5 --preset db --timeout 0.5
portscan 127.0.0.1 --preset top --workers 100
```

You can also combine `--preset` with extra positional or `-p` ports — they are merged and deduplicated before scanning.

### Structured output (`--json` and `--csv`)

Switch to `--json` or `--csv` for scripting, CI checks, or piping into `jq`:

```text
$ python3 portscan.py 127.0.0.1 41791,54855 --banner --json
{
  "host": "127.0.0.1",
  "ip": "127.0.0.1",
  "scanned": 2,
  "elapsed_ms": 301.56,
  "open_ports": [
    {
      "port": 41791,
      "protocol": "tcp",
      "state": "open",
      "service": "",
      "latency_ms": 0.1,
      "banner": "HTTP/1.1 200 OK | Server: nginx/1.26.1"
    },
    {
      "port": 54855,
      "protocol": "tcp",
      "state": "open",
      "service": "",
      "latency_ms": 0.04,
      "banner": "SSH-2.0-OpenSSH_9.6"
    }
  ]
}
```

```text
$ python3 portscan.py 127.0.0.1 41791,54855 --banner --csv
port,protocol,state,service,latency_ms,banner
41791,tcp,open,,0.11,HTTP/1.1 200 OK | Server: nginx/1.26.1
54855,tcp,open,,0.04,SSH-2.0-OpenSSH_9.6
```

## Options & reference

### CLI flags

| Flag | Default | What it does |
|---|---|---|
| `host` | *(required)* | Target hostname or IPv4/IPv6 address |
| `ports` | `1-1024` | Positional port list/ranges (e.g. `22,80,443,8000-8010`) |
| `-p`, `--ports` | — | Port specification (alternative or additive to positional `ports`) |
| `--preset` | — | Built-in preset: `web`, `db`, `common`, or `top` |
| `--banner` | `false` | Grab initial service banner (or send minimal HTTP `HEAD`) |
| `--timeout` | `1.0` | Per-port socket timeout in seconds (`> 0`) |
| `--workers` | `200` | Concurrent worker threads (`>= 1`) |
| `--json` | `false` | Emit scan results as JSON (mutually exclusive with `--csv`) |
| `--csv` | `false` | Emit scan results as CSV (mutually exclusive with `--json`) |
| `--no-color` | `false` | Disable ANSI colors (also honored via `NO_COLOR` env var) |
| `-V`, `--version` | — | Print `portscan 0.2.0` and exit |
| `-h`, `--help` | — | Print usage summary and exit |

### Presets

| Preset | Count | Ports included |
|---|---:|---|
| `web` | 12 | `80, 443, 3000, 4000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000` |
| `db` | 13 | `1433, 1521, 3306, 5432, 5984, 6379, 7474, 8529, 9042, 9200, 11211, 27017, 28017` |
| `common` | 29 | `21–25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 27017` |
| `top` | 100 | Top 100 frequently exposed TCP ports (from `7` through `27017`) |

### Exit codes

- `0` — Scan completed (whether open ports were found or not)
- `1` — Hostname resolution failed
- `2` — Invalid CLI options (`--timeout <= 0`, `--workers < 1`, or malformed port specification)

### Python module API

`portscan.py` can also be imported directly:

```python
from portscan import parse_ports, scan, scan_detailed, scan_port

ports = parse_ports("22,80,8000-8010")
open_nums = scan("127.0.0.1", ports, timeout=0.5, workers=50)
details = scan_detailed("127.0.0.1", ports, timeout=0.5, grab_banner=True)
```

## What portscan doesn't do

Some of this is by design to keep the tool small, unprivileged, and dependency-free:

- **No raw SYN / stealth scans or UDP scans.** `portscan` uses standard TCP `connect()` (`socket.connect_ex`), so targets see completed handshakes in application/connection logs.
- **No CIDR subnet sweeps or multi-host targets.** Each invocation resolves and scans a single host.
- **No OS fingerprinting or deep version detection.** `--banner` reads the server's initial greeting or sends a single `HEAD / HTTP/1.0` probe — it does not run protocol-specific TLS/SSH/binary handshakes.
- **Only scan hosts you own or have explicit permission to test.**

## How it compares

| Feature | `portscan` | `nmap` | `nc -zv` | `rustscan` |
|---|---|---|---|---|
| Dependencies | **Python 3.10+ stdlib only** | C/C++ + Lua/libpcap | OpenBSD/GNU netcat | Rust binary + nmap |
| Root required | No | For SYN / UDP / OS scan | No | No |
| Banner grabbing | Built-in (`--banner`) | `-sV` / NSE scripts | Manual | Delegates to nmap |
| Structured output | `--json`, `--csv` | XML / grepable | Plain text | Greppable / nmap |
| Port presets | `web`, `db`, `common`, `top` | `--top-ports` | Range only | `--range` / ulimit |
| Footprint | **1 file (~566 lines)** | Full security suite | Minimal utility | Compiled binary |

## Under the hood

Everything lives in [`portscan.py`](portscan.py) with tests in [`test_portscan.py`](test_portscan.py):

- **Host resolution:** `resolve_host()` calls `socket.getaddrinfo(..., type=socket.SOCK_STREAM)`, preferring `AF_INET` when available and falling back to the first returned address family (so IPv6 targets work too).
- **Concurrent probing:** `scan_detailed()` caps worker count to `min(workers, len(port_list))` and dispatches `scan_port_detailed()` across a `ThreadPoolExecutor`, measuring per-port connect latency with `time.perf_counter()`.
- **Safe banner grabbing & sanitization:** For known HTTP ports (`HTTP_HINT_PORTS`), `_grab_banner()` sends a minimal `HEAD / HTTP/1.0` probe immediately; otherwise it waits up to `min(timeout, 0.3)`s for a passive greeting and falls back to `HEAD` on timeout. `_sanitize_banner()` strips ANSI escape sequences and non-printable control bytes, joins non-empty lines with ` | `, and truncates at 120 characters so remote payloads cannot corrupt your terminal.
- **Color & `NO_COLOR` handling:** ANSI styling is enabled only when `sys.stdout.isatty()` is true, `--no-color` is unset, and `NO_COLOR` is empty or unset.
- **Real-socket test suite:** `python3 -m unittest discover -v` runs 14 tests against ephemeral `127.0.0.1` TCP listeners (mocking SSH, HTTP, Redis, and silent services) plus CLI subprocess, `--json`, `--csv`, preset, and `NO_COLOR` checks.

## License

MIT License — see [`LICENSE`](LICENSE).
