"""Unit and integration tests for portwatch."""

from __future__ import annotations

import json
import os
import socket
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from portwatch.cli import format_csv, format_json, format_table
from portwatch.dashboard import create_server
from portwatch.scanner import (
    PortEntry,
    filter_entries,
    parse_linux_ss,
    parse_macos_lsof,
    parse_port_spec,
    parse_windows_netstat,
    scan_ports,
)

SAMPLE_WINDOWS_NETSTAT = """
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1120
  TCP    127.0.0.1:8080         0.0.0.0:0              LISTENING       4321
  TCP    127.0.0.1:8080         127.0.0.1:54321        ESTABLISHED     4321
  TCP    [::]:443               [::]:0                 LISTENING       8888
  UDP    0.0.0.0:5353           *:*                                    2200
"""

SAMPLE_WINDOWS_TASKLIST = """"svchost.exe","1120","Services","0","12,340 K"
"python.exe","4321","Console","1","28,100 K"
"nginx.exe","8888","Services","0","9,200 K"
"mDNSResponder.exe","2200","Services","0","6,400 K"
"""

SAMPLE_LINUX_SS = """Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
tcp   LISTEN 0      128    127.0.0.1:5432      0.0.0.0:*         users:(("postgres",pid=912,fd=6))
tcp   LISTEN 0      511    [::]:80             [::]:*            users:(("nginx",pid=1044,fd=8))
tcp   ESTAB  0      0      127.0.0.1:5432      127.0.0.1:49100   users:(("postgres",pid=912,fd=9))
udp   UNCONN 0      0      0.0.0.0:53          0.0.0.0:*         users:(("systemd-resolve",pid=412,fd=12))
"""

SAMPLE_MACOS_LSOF = """COMMAND     PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
node      24510   ansh   22u  IPv6 0x1234567890abcdef      0t0  TCP *:3000 (LISTEN)
postgres   1102   ansh    7u  IPv4 0xabcdef1234567890      0t0  TCP 127.0.0.1:5432 (LISTEN)
curl      30112   ansh    5u  IPv4 0x9999999999999999      0t0  TCP 192.168.1.5:51234->140.82.113.4:443 (ESTABLISHED)
mDNSRespo   320   root    8u  IPv4 0x8888888888888888      0t0  UDP *:5353
"""


class TestParsers(unittest.TestCase):
    def test_windows_netstat_and_tasklist(self) -> None:
        entries = parse_windows_netstat(SAMPLE_WINDOWS_NETSTAT, SAMPLE_WINDOWS_TASKLIST)
        self.assertEqual(len(entries), 5)
        by_port = {(e.port, e.state): e for e in entries}
        self.assertEqual(by_port[(8080, "LISTENING")].process_name, "python.exe")
        self.assertEqual(by_port[(443, "LISTENING")].local_address, "::")
        self.assertEqual(by_port[(5353, "LISTEN")].protocol, "UDP")
        self.assertEqual(by_port[(5353, "LISTEN")].process_name, "mDNSResponder.exe")

    def test_linux_ss(self) -> None:
        entries = parse_linux_ss(SAMPLE_LINUX_SS)
        self.assertEqual(len(entries), 4)
        listening = filter_entries(entries, include_all=False)
        self.assertEqual([e.port for e in listening], [53, 80, 5432])
        pg = [e for e in listening if e.port == 5432][0]
        self.assertEqual(pg.process_name, "postgres")
        self.assertEqual(pg.pid, 912)

    def test_macos_lsof(self) -> None:
        entries = parse_macos_lsof(SAMPLE_MACOS_LSOF)
        self.assertEqual(len(entries), 4)
        listening = filter_entries(entries, include_all=False)
        self.assertEqual([e.port for e in listening], [3000, 5353, 5432])
        node = [e for e in listening if e.port == 3000][0]
        self.assertEqual(node.process_name, "node")
        self.assertEqual(node.pid, 24510)

    def test_filter_and_port_spec(self) -> None:
        entries = parse_windows_netstat(SAMPLE_WINDOWS_NETSTAT, SAMPLE_WINDOWS_TASKLIST)
        self.assertEqual(parse_port_spec("8080"), (8080, 8080))
        self.assertEqual(parse_port_spec("3000-9000"), (3000, 9000))
        with self.assertRaises(ValueError):
            parse_port_spec("9000-3000")
        with self.assertRaises(ValueError):
            parse_port_spec("70000")

        filtered = filter_entries(entries, include_all=False, protocol="tcp", port_range=(400, 9000), search="python")
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0].port, 8080)

    def test_formatters(self) -> None:
        sample = [
            PortEntry("TCP", "127.0.0.1", 8080, "LISTEN", 1234, "python"),
        ]
        table = format_table(sample)
        self.assertIn("PORT", table)
        self.assertIn("8080", table)
        self.assertIn("python", table)

        parsed_json = json.loads(format_json(sample))
        self.assertEqual(parsed_json[0]["port"], 8080)

        csv_text = format_csv(sample)
        self.assertIn("port,protocol,local_address,state,pid,process_name", csv_text)
        self.assertIn("8080,TCP,127.0.0.1,LISTEN,1234,python", csv_text)


class TestLiveSocketAndDashboard(unittest.TestCase):
    def test_live_ephemeral_tcp_listener_detected(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", 0))
            sock.listen(1)
            port = sock.getsockname()[1]

            entries = scan_ports(include_all=False, protocol="tcp", port_range=(port, port))
            self.assertTrue(
                any(e.port == port for e in entries),
                f"Expected to detect live ephemeral port {port}, got: {entries}",
            )
            my_pid = os.getpid()
            # When running unprivileged on some containers PID may be 0, otherwise matches our PID.
            pids = {e.pid for e in entries if e.port == port}
            self.assertTrue(my_pid in pids or 0 in pids, f"Unexpected PIDs {pids} (expected {my_pid})")
        finally:
            sock.close()

    def test_dashboard_http_endpoints(self) -> None:
        server = create_server("127.0.0.1", 0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                html = resp.read().decode("utf-8")
                self.assertIn("portwatch", html)

            with urlopen(f"http://127.0.0.1:{port}/api/ports?port={port}", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                payload = json.loads(resp.read().decode("utf-8"))
                self.assertGreaterEqual(payload["count"], 1)
                self.assertTrue(any(p["port"] == port for p in payload["ports"]))

            # Verify CSRF guard on POST /api/kill rejects missing header
            req = Request(
                f"http://127.0.0.1:{port}/api/kill",
                data=json.dumps({"pid": 999999}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                urlopen(req, timeout=5)
                self.fail("Expected HTTP 403 when X-Portwatch-Action header is missing")
            except HTTPError as exc:
                self.assertEqual(exc.code, 403)
                exc.close()
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
