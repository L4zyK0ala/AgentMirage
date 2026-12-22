import json
import socket
import threading
import time
import unittest
from unittest import mock

from agentmirage.syslog_out import SyslogConfig, SyslogSender, format_message


SAMPLE_EV = {
    "site": "shop.example",
    "ip": "203.0.113.42",
    "t": 1700000000.0,
    "method": "POST",
    "path": "/login\r\n<1>forged",
    "status": 403,
    "ua": "HexStrike-HTTP|Framework=1.0",
    "family": "scanner",
    "country": "DE",
}
SAMPLE_RES = {
    "points": 100.0,
    "level": "block",
    "category": "ai_framework",
    "frameworks": ["hexstrike"],
    "hits": ["hexstrike.http_ua"],
    "scored": ["hexstrike.http_ua"],
}


class SyslogTests(unittest.TestCase):
    def test_cef_format_escapes_delimiters_and_newlines(self):
        cfg = SyslogConfig(host="127.0.0.1", port=514, proto="udp", fmt="cef")
        msg = format_message(SAMPLE_EV, SAMPLE_RES, cfg, hostname="waf01").decode("utf-8")
        self.assertTrue(msg.startswith("<131>1 2023-11-14T22:13:20.000Z waf01 agentmirage - - - CEF:0|AgentMirage|"))
        self.assertNotIn("\n", msg)
        self.assertNotIn("\r", msg)
        self.assertIn("src=203.0.113.42", msg)
        self.assertIn("act=blocked", msg)
        self.assertIn(r"HexStrike-HTTP|Framework\=1.0", msg)
        self.assertIn("cs4=hexstrike", msg)

    def test_rfc5424_and_json_formats(self):
        rfc = format_message(SAMPLE_EV, SAMPLE_RES, SyslogConfig(host="127.0.0.1", fmt="rfc5424"), hostname="waf01").decode()
        self.assertIn('[agentmirage@55555 site="shop.example" ip="203.0.113.42"', rfc)
        self.assertIn('action="blocked"', rfc)

        raw = format_message(SAMPLE_EV, SAMPLE_RES, SyslogConfig(host="127.0.0.1", fmt="json"), hostname="waf01").decode()
        _, _, payload = raw.partition(" - - - ")
        doc = json.loads(payload)
        self.assertEqual(doc["ip"], "203.0.113.42")
        self.assertEqual(doc["action"], "blocked")
        self.assertEqual(doc["frameworks"], ["hexstrike"])

    def test_udp_delivery_and_min_level(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.settimeout(2.0)
            port = srv.getsockname()[1]
            sender = SyslogSender(SyslogConfig(host="127.0.0.1", port=port, proto="udp", fmt="cef", min_level="suspect"))
            try:
                self.assertFalse(sender.emit(SAMPLE_EV, {**SAMPLE_RES, "level": "watch"}))
                self.assertTrue(sender.emit(SAMPLE_EV, SAMPLE_RES))
                data, _ = srv.recvfrom(4096)
                self.assertIn(b"CEF:0|AgentMirage|", data)
            finally:
                sender.close()

    def test_tcp_delivery_and_send_test(self):
        received: list[bytes] = []
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(2)
            srv.settimeout(2.0)
            port = srv.getsockname()[1]

            def accept_once():
                conn, _ = srv.accept()
                with conn:
                    conn.settimeout(2.0)
                    received.append(conn.recv(4096))

            th = threading.Thread(target=accept_once, daemon=True)
            th.start()
            cfg = SyslogConfig(host="127.0.0.1", port=port, proto="tcp", fmt="json")
            sender = SyslogSender(cfg)
            try:
                ok, _ = sender.send_test(cfg)
                self.assertTrue(ok)
                th.join(timeout=2.0)
                self.assertEqual(len(received), 1)
                self.assertTrue(received[0].endswith(b"\n"))
                self.assertIn(b'"syslog.test"', received[0])
            finally:
                sender.close()


    def test_emit_never_waits_on_a_dead_collector(self):
        # TEST-NET-1 is unroutable: a connect there hangs until its timeout, but only in the worker thread
        sender = SyslogSender(SyslogConfig(host="192.0.2.1", port=514, proto="tcp", fmt="json"))
        try:
            started = time.monotonic()
            for _ in range(50):
                sender.emit(SAMPLE_EV, SAMPLE_RES)
            self.assertLess(time.monotonic() - started, 0.5)
        finally:
            sender.close()

    def test_failed_send_backs_off(self):
        sender = SyslogSender(SyslogConfig(host="127.0.0.1", port=9, proto="tcp", fmt="json"))
        with mock.patch("agentmirage.syslog_out.socket.create_connection", side_effect=OSError("refused")):
            self.assertTrue(sender.emit(SAMPLE_EV, SAMPLE_RES))
            deadline = time.monotonic() + 2.0
            while sender._down_until == 0.0 and time.monotonic() < deadline:
                time.sleep(0.01)
        try:
            self.assertGreater(sender._down_until, time.time())
            self.assertFalse(sender.emit(SAMPLE_EV, SAMPLE_RES))   # dropped while backing off, not queued
        finally:
            sender.close()

if __name__ == "__main__":
    unittest.main()
