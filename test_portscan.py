"""Run with: python3 test_portscan.py -- opens a real local listening socket."""

import socket
import threading

from portscan import parse_ports, scan


def test_parse_ports_ranges_and_lists():
    assert parse_ports("22") == [22]
    assert parse_ports("1-5") == [1, 2, 3, 4, 5]
    assert parse_ports("22,80,443") == [22, 80, 443]
    assert parse_ports("1-3,10") == [1, 2, 3, 10]


def test_scan_finds_a_real_open_port_and_skips_a_closed_one():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def accept_loop():
        try:
            conn, _ = server.accept()
            conn.close()
        except OSError:
            pass

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()
    try:
        # port 1 is essentially guaranteed closed/filtered on localhost in a test sandbox
        open_ports = scan("127.0.0.1", [port, 1], timeout=0.5, workers=4)
        assert port in open_ports, f"expected {port} to be detected open"
        assert 1 not in open_ports
    finally:
        server.close()


if __name__ == "__main__":
    test_parse_ports_ranges_and_lists()
    test_scan_finds_a_real_open_port_and_skips_a_closed_one()
    print("ok")
