"""Unit tests for portscan using real ephemeral localhost TCP listeners."""

from __future__ import annotations

import contextlib
import csv
import io
import json
import os
import socket
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch

import portscan
from portscan import (
    PRESETS,
    PortResult,
    _sanitize_banner,
    main,
    parse_ports,
    scan,
    scan_detailed,
    scan_port,
)


def _start_ephemeral_server(handler):
    """Bind an ephemeral localhost TCP socket and handle connections in a daemon thread."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    stop_event = threading.Event()

    def serve():
        srv.settimeout(0.1)
        while not stop_event.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                handler(conn)
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return srv, port, stop_event, thread


def _find_closed_port() -> int:
    """Allocate and immediately close an ephemeral socket to get an unused port."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    closed_port = sock.getsockname()[1]
    sock.close()
    return closed_port


class TestPortSpecParsing(unittest.TestCase):
    def test_single_range_and_mixed_specs(self):
        self.assertEqual(parse_ports("22"), [22])
        self.assertEqual(parse_ports("1-5"), [1, 2, 3, 4, 5])
        self.assertEqual(parse_ports("22,80,443"), [22, 80, 443])
        self.assertEqual(
            parse_ports("22, 80, 443, 8000-8003"),
            [22, 80, 443, 8000, 8001, 8002, 8003],
        )

    def test_overlapping_and_unsorted_specs_deduplicated(self):
        self.assertEqual(parse_ports("443,80,80,1-3,2-4"), [1, 2, 3, 4, 80, 443])

    def test_invalid_port_specs_raise_value_error(self):
        bad_specs = ["", "   ", "0", "65536", "100-50", "abc", "1-2-3", "80-", "-80", ",,"]
        for spec in bad_specs:
            with self.subTest(spec=spec):
                with self.assertRaises(ValueError):
                    parse_ports(spec)


class TestPresets(unittest.TestCase):
    def test_preset_definitions(self):
        self.assertEqual(set(PRESETS.keys()), {"web", "db", "common", "top"})
        self.assertIn(80, PRESETS["web"])
        self.assertIn(443, PRESETS["web"])
        self.assertIn(5432, PRESETS["db"])
        self.assertIn(6379, PRESETS["db"])
        self.assertIn(22, PRESETS["common"])
        self.assertEqual(len(PRESETS["top"]), 100)
        for name, ports in PRESETS.items():
            with self.subTest(preset=name):
                self.assertEqual(ports, sorted(set(ports)))
                self.assertTrue(all(1 <= p <= 65535 for p in ports))


class TestSanitizeBanner(unittest.TestCase):
    def test_strips_ansi_and_control_characters(self):
        raw = b"\x1b[31mSSH-2.0-OpenSSH_9.6\x1b[0m\r\nExtra\x00Line\r\n"
        self.assertEqual(_sanitize_banner(raw), "SSH-2.0-OpenSSH_9.6 | Extra Line")

    def test_truncates_long_banners(self):
        raw = b"A" * 200
        cleaned = _sanitize_banner(raw, max_len=50)
        self.assertIsNotNone(cleaned)
        self.assertEqual(len(cleaned), 50)
        self.assertTrue(cleaned.endswith("..."))


class TestRealSocketScanning(unittest.TestCase):
    def test_backward_compatible_scan_and_scan_port(self):
        srv, open_port, stop_ev, thread = _start_ephemeral_server(lambda c: None)
        closed_port = _find_closed_port()
        try:
            self.assertEqual(scan_port("127.0.0.1", open_port, timeout=0.5), (open_port, True))
            self.assertEqual(scan_port("127.0.0.1", closed_port, timeout=0.5), (closed_port, False))
            found = scan("127.0.0.1", [closed_port, open_port], timeout=0.5, workers=4)
            self.assertEqual(found, [open_port])
        finally:
            stop_ev.set()
            srv.close()
            thread.join(timeout=1.0)

    def test_scan_detailed_latency_and_banners(self):
        def ssh_handler(conn: socket.socket):
            conn.sendall(b"SSH-2.0-MockSSH_9.6\r\n")

        def http_handler(conn: socket.socket):
            conn.settimeout(0.5)
            req = conn.recv(1024)
            if req.startswith(b"HEAD"):
                conn.sendall(b"HTTP/1.1 200 OK\r\nServer: mock-httpd/1.0\r\n\r\n")

        def silent_handler(conn: socket.socket):
            conn.settimeout(0.2)
            try:
                conn.recv(1024)
            except socket.timeout:
                pass

        s_ssh, p_ssh, stop_ssh, t_ssh = _start_ephemeral_server(ssh_handler)
        s_http, p_http, stop_http, t_http = _start_ephemeral_server(http_handler)
        s_silent, p_silent, stop_silent, t_silent = _start_ephemeral_server(silent_handler)
        closed_port = _find_closed_port()

        try:
            results = scan_detailed(
                "127.0.0.1",
                [p_ssh, p_http, p_silent, closed_port],
                timeout=0.5,
                workers=4,
                grab_banner=True,
            )
            by_port = {r.port: r for r in results}
            self.assertEqual(set(by_port.keys()), {p_ssh, p_http, p_silent})

            for res in results:
                self.assertIsInstance(res, PortResult)
                self.assertTrue(res.open)
                self.assertEqual(res.protocol, "tcp")
                self.assertGreaterEqual(res.latency_ms, 0.0)
                self.assertLess(res.latency_ms, 1000.0)

            self.assertIn("SSH-2.0-MockSSH_9.6", by_port[p_ssh].banner or "")
            self.assertIn("HTTP/1.1 200 OK", by_port[p_http].banner or "")
            self.assertIn("Server: mock-httpd/1.0", by_port[p_http].banner or "")
            self.assertIsNone(by_port[p_silent].banner)
        finally:
            stop_ssh.set()
            stop_http.set()
            stop_silent.set()
            s_ssh.close()
            s_http.close()
            s_silent.close()
            t_ssh.join(timeout=1.0)
            t_http.join(timeout=1.0)
            t_silent.join(timeout=1.0)


class TestCLIAndOutputs(unittest.TestCase):
    def _run_main(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_json_and_csv_output_against_real_socket(self):
        srv, open_port, stop_ev, thread = _start_ephemeral_server(
            lambda c: c.sendall(b"+PONG\r\n")
        )
        closed_port = _find_closed_port()
        port_spec = f"{open_port},{closed_port}"

        try:
            code, out, err = self._run_main(
                ["127.0.0.1", port_spec, "--banner", "--timeout", "0.5", "--json"]
            )
            self.assertEqual(code, 0, err)
            data = json.loads(out)
            self.assertEqual(data["host"], "127.0.0.1")
            self.assertEqual(data["ip"], "127.0.0.1")
            self.assertEqual(data["scanned"], 2)
            self.assertEqual(len(data["open_ports"]), 1)
            entry = data["open_ports"][0]
            self.assertEqual(entry["port"], open_port)
            self.assertEqual(entry["protocol"], "tcp")
            self.assertEqual(entry["state"], "open")
            self.assertGreaterEqual(entry["latency_ms"], 0.0)
            self.assertEqual(entry["banner"], "+PONG")

            code, out_csv, err_csv = self._run_main(
                ["127.0.0.1", port_spec, "--banner", "--timeout", "0.5", "--csv"]
            )
            self.assertEqual(code, 0, err_csv)
            rows = list(csv.DictReader(io.StringIO(out_csv)))
            self.assertEqual(len(rows), 1)
            self.assertEqual(int(rows[0]["port"]), open_port)
            self.assertEqual(rows[0]["state"], "open")
            self.assertEqual(rows[0]["banner"], "+PONG")
            self.assertGreaterEqual(float(rows[0]["latency_ms"]), 0.0)
        finally:
            stop_ev.set()
            srv.close()
            thread.join(timeout=1.0)

    def test_human_output_no_color_and_no_color_env(self):
        srv, open_port, stop_ev, thread = _start_ephemeral_server(
            lambda c: c.sendall(b"220 mock-ftp\r\n")
        )
        try:
            code, out, _ = self._run_main(
                ["127.0.0.1", str(open_port), "--banner", "--no-color", "--timeout", "0.5"]
            )
            self.assertEqual(code, 0)
            self.assertNotIn("\x1b[", out)
            self.assertIn(f"{open_port}/tcp", out)
            self.assertIn("open", out)
            self.assertIn("ms", out)
            self.assertIn("220 mock-ftp", out)

            with patch.dict(os.environ, {"NO_COLOR": "1"}):
                code2, out2, _ = self._run_main(
                    ["127.0.0.1", str(open_port), "--timeout", "0.5"]
                )
                self.assertEqual(code2, 0)
                self.assertNotIn("\x1b[", out2)
        finally:
            stop_ev.set()
            srv.close()
            thread.join(timeout=1.0)

    def test_preset_cli_and_error_codes(self):
        closed_port = _find_closed_port()
        code, out, _ = self._run_main(["127.0.0.1", str(closed_port), "--timeout", "0.2"])
        self.assertEqual(code, 0)
        self.assertIn("no open ports found", out)

        code_preset, out_preset, err_preset = self._run_main(
            ["127.0.0.1", "--preset", "web", "--timeout", "0.05", "--workers", "32", "--json"]
        )
        self.assertEqual(code_preset, 0, err_preset)
        preset_payload = json.loads(out_preset)
        self.assertEqual(preset_payload["scanned"], len(PRESETS["web"]))

        code_flag, out_flag, err_flag = self._run_main(
            ["127.0.0.1", "-p", str(closed_port), "--timeout", "0.1", "--json"]
        )
        self.assertEqual(code_flag, 0, err_flag)
        self.assertEqual(json.loads(out_flag)["scanned"], 1)

        code_bad_port, _, err_port = self._run_main(["127.0.0.1", "99999"])
        self.assertEqual(code_bad_port, 2)
        self.assertIn("error:", err_port)

        code_bad_timeout, _, err_to = self._run_main(["127.0.0.1", "80", "--timeout", "0"])
        self.assertEqual(code_bad_timeout, 2)
        self.assertIn("error:", err_to)

        code_bad_workers, _, err_wk = self._run_main(["127.0.0.1", "80", "--workers", "0"])
        self.assertEqual(code_bad_workers, 2)
        self.assertIn("error:", err_wk)

    def test_tty_color_and_no_color_precedence(self):
        class _TtyStringIO(io.StringIO):
            def isatty(self) -> bool:
                return True

        srv, open_port, stop_ev, thread = _start_ephemeral_server(lambda c: None)
        try:
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("NO_COLOR", None)
                buf = _TtyStringIO()
                with contextlib.redirect_stdout(buf):
                    code = main(["127.0.0.1", str(open_port), "--timeout", "0.5"])
                self.assertEqual(code, 0)
                self.assertIn("\x1b[", buf.getvalue())

                buf_nc = _TtyStringIO()
                with contextlib.redirect_stdout(buf_nc):
                    code_nc = main(["127.0.0.1", str(open_port), "--no-color", "--timeout", "0.5"])
                self.assertEqual(code_nc, 0)
                self.assertNotIn("\x1b[", buf_nc.getvalue())

            with patch.dict(os.environ, {"NO_COLOR": "1"}):
                buf_env = _TtyStringIO()
                with contextlib.redirect_stdout(buf_env):
                    code_env = main(["127.0.0.1", str(open_port), "--timeout", "0.5"])
                self.assertEqual(code_env, 0)
                self.assertNotIn("\x1b[", buf_env.getvalue())
        finally:
            stop_ev.set()
            srv.close()
            thread.join(timeout=1.0)

    def test_version_and_help_flags(self):
        for flag in ("--version", "--help"):
            with self.subTest(flag=flag):
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    with self.assertRaises(SystemExit) as cm:
                        main([flag])
                self.assertEqual(cm.exception.code, 0)
                if flag == "--version":
                    self.assertIn(portscan.__version__, stdout.getvalue())
                else:
                    self.assertIn("--preset", stdout.getvalue())
                    self.assertIn("--banner", stdout.getvalue())

    def test_direct_script_invocation(self):
        srv, open_port, stop_ev, thread = _start_ephemeral_server(
            lambda c: c.sendall(b"HELLO\r\n")
        )
        script_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "portscan.py")
        try:
            proc = subprocess.run(
                [sys.executable, script_path, "127.0.0.1", str(open_port), "--banner", "--json"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["open_ports"][0]["port"], open_port)
            self.assertEqual(payload["open_ports"][0]["banner"], "HELLO")
        finally:
            stop_ev.set()
            srv.close()
            thread.join(timeout=1.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
