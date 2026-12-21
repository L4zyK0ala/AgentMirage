import http.server
import json
import threading
import time
import unittest

from agentmirage.webhook import WebhookConfig, WebhookSender, sign


class WebhookTests(unittest.TestCase):
    def setUp(self):
        self.received: list[tuple[dict[str, str], bytes]] = []
        self.evt = threading.Event()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                outer.received.append(({k.lower(): v for k, v in self.headers.items()}, body))
                outer.evt.set()
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *_args):
                pass

        self.srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def test_signed_block_dedupe_unblock_and_test_delivery(self):
        cfg = WebhookConfig(url=f"http://127.0.0.1:{self.port}/hook", secret="top-secret")
        sender = WebhookSender(cfg)
        try:
            until = time.time() + 3600
            self.assertTrue(sender.notify_blocked("203.0.113.50", until, site="shop", category="ai_framework",
                                                  frameworks=["hexstrike"], rules=["hexstrike.http_ua"], points=100))
            # Same block window is deduplicated
            self.assertFalse(sender.notify_blocked("203.0.113.50", until, site="shop"))
            self.assertTrue(self.evt.wait(timeout=3.0))
            hdrs, body = self.received[0]
            self.assertEqual(hdrs["x-agentmirage-event"], "ip.blocked")
            self.assertEqual(hdrs["x-agentmirage-signature"], sign(body, "top-secret"))
            doc = json.loads(body.decode("utf-8"))
            self.assertEqual(doc["ip"], "203.0.113.50")
            self.assertEqual(doc["category"], "ai_framework")

            self.evt.clear()
            self.assertTrue(sender.notify_unblocked("203.0.113.50"))
            self.assertTrue(self.evt.wait(timeout=3.0))
            self.assertEqual(self.received[1][0]["x-agentmirage-event"], "ip.unblocked")

            ok, _ = WebhookSender.send_test(cfg)
            self.assertTrue(ok)
        finally:
            sender.close()


if __name__ == "__main__":
    unittest.main()
