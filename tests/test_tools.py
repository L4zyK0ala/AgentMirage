"""Log replay, rule export and the setup wizard."""

import gzip
import json
import re
import tempfile
import unittest
from pathlib import Path

import yaml

from agentmirage import catalog, export, wizard
from agentmirage.i18n import set_lang
from agentmirage.proxy import Config
from agentmirage.replay import format_report, replay, report_json

BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"


def combined(ip, sec, req, status, ua, xff=None):
    tail = f' "{xff}"' if xff is not None else ""
    return f'{ip} - - [02/Dec/2026:10:{sec // 60:02d}:{sec % 60:02d} +0300] "{req}" {status} 123 "-" "{ua}"{tail}\n'


class ReplayTests(unittest.TestCase):
    def setUp(self):
        set_lang("en")
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_combined_log(self):
        lines = [combined("198.51.100.1", i, f"GET /blog/{i} HTTP/1.1", 200, BROWSER) for i in range(0, 50, 5)]
        lines.append(combined("203.0.113.20", 1, "GET /login HTTP/1.1", 404,
                              "HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)"))
        for i, q in enumerate(["q=1%27%20or%201%3D1", "q=%3Cscript%3Ealert(1)%3C/script%3E",
                               "f=../../../etc/passwd", "n=%7B%7B7*7%7D%7D"]):
            lines.append(combined("203.0.113.40", 10 + i, f"GET /s?{q} HTTP/1.1", 404, "python-requests/2.32"))
        lines.append("\\x16\\x03\\x01 garbage line\n")
        p = self.dir / "access.log.gz"
        with gzip.open(p, "wt") as fh:
            fh.writelines(lines)
        rep = replay([p], db=str(self.dir / "r.sqlite3"))
        self.assertEqual(rep.skipped, 1)
        self.assertEqual(rep.clients["203.0.113.20"]["max_level"], "block")
        self.assertEqual(rep.clients["203.0.113.20"]["frameworks"], {"hexstrike"})
        self.assertEqual(rep.clients["203.0.113.40"]["max_level"], "block")
        self.assertNotIn("198.51.100.1", rep.clients)
        text = format_report(rep)
        self.assertIn("hexstrike (1 IP)", text)
        json.dumps(report_json(rep), default=str)

    def test_combined_with_xff_behind_balancer(self):
        lines = [combined("10.0.0.5", 1, "GET / HTTP/1.1", 200, "HexStrike-BrowserAgent/1.0", xff="1.2.3.4, 203.0.113.9")]
        p = self.dir / "a.log"
        p.write_text("".join(lines))
        rep = replay([p], ip_from="x_forwarded_for", trusted=["10.0.0.0/8"])
        self.assertIn("203.0.113.9", rep.clients)       # not the balancer, not the planted 1.2.3.4

    def test_json_lines(self):
        rows = [
            {"time_iso8601": "2026-12-02T10:00:01+03:00", "remote_addr": "10.0.0.5", "request_method": "GET",
             "request_uri": "/x?u=http://a.oast.fun", "status": 404, "http_user_agent": "curl/8.5",
             "http_x_forwarded_for": "198.51.100.77"},
            {"msec": 1796100000.5, "remote_addr": "198.51.100.8", "request": "GET /.env HTTP/1.1", "status": "404",
             "http_user_agent": BROWSER},
            "not json",
        ]
        p = self.dir / "a.jsonl"
        p.write_text("\n".join(r if isinstance(r, str) else json.dumps(r) for r in rows))
        rep = replay([p], fmt="auto", ip_from="x_forwarded_for", trusted=["10.0.0.0/8"])
        self.assertEqual(rep.parsed, 2)
        self.assertEqual(rep.rules["payload.oast_callback"], 1)
        self.assertEqual(rep.rules["probe.secrets_files"], 1)
        self.assertIn("198.51.100.77", rep.clients)


    def test_kibana_csv_and_one_pace(self):
        rows = []
        for i in range(90):                    # a collector: a preflight and a call every 13 seconds from each address
            for k in range(4):
                t = i * 20 + k * 13
                rows += [(t, f"198.51.100.{i}", 204, "X11; Linux"), (t + 1, f"198.51.100.{i}", 200, "X11; Linux")]
        for i in range(30):                    # people
            rows += [(i * 30 + k * (40 + 9 * i), f"203.0.113.{i}", 200, "Windows NT 10.0") for k in range(2)]
        log = Path(self.tmp.name) / "export.csv"
        with log.open("w") as fh:
            fh.write('"@timestamp","http_status","uri","user_agent","server_name","xff"\n')
            for t, ip, status, system in sorted(rows, reverse=True):          # newest first, like Kibana
                fh.write(f'"Dec 22, 2026 @ 10:{t // 60:02}:{t % 60:02}.000",{status},"/api/offer","Mozilla/5.0 ({system}) Chrome/142.0 Safari/537.36",'
                         f'"shop.example","{ip}:53932, 10.0.0.1"\n')
        r = replay([log])
        self.assertEqual((r.parsed, r.skipped), (len(rows), 0))
        c, = r.paces
        self.assertEqual((c["site"], c["endpoint"], round(c["pace"]), c["calls"]), ("shop.example", "/api/offer", 13, 360))
        self.assertGreater(c["marked"], 50)
        self.assertIn("client.same_pace", format_report(r))
        self.assertEqual(json.loads(json.dumps(report_json(r)))["paces"][0]["ips"], 90)
        r = replay([log], ip_from="x_forwarded_for", trusted=["10.0.0.0/8"])
        self.assertEqual(r.paces[0]["ips"], 90)


class ExportTests(unittest.TestCase):
    def test_modsecurity(self):
        sigs = export.select("high")
        self.assertTrue(all(s["confidence"] == "high" for s in sigs))
        text = export.modsecurity(sigs, action="deny")
        rules = [ln for ln in text.splitlines() if ln.startswith("SecRule")]
        self.assertEqual(len(rules), len(sigs))
        ids = re.findall(r"id:(\d+)", text)
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn("deny,status:403", text)
        with self.assertRaises(ValueError):
            export.modsecurity(sigs, action="drop")

    def test_patterns_still_match_their_values(self):
        for sig in export.select("low"):
            p = export.pcre(sig)
            flags = re.I if p.startswith("(?i)") else 0
            body = p[4:] if flags else p
            if sig["op"] != "regex":
                self.assertTrue(re.search(body, sig["value"], flags), sig["id"])

    def test_nginx_map_and_regex(self):
        sigs = export.select("medium")
        m = export.nginx_map(sigs)
        self.assertIn("map $http_user_agent $agentmirage_ua {", m)
        self.assertIn('"hexstrike.http_ua";', m)
        self.assertNotIn('"payload.sqli"', m)              # only UA signatures fit a UA map
        tsv = export.regex_list(sigs).splitlines()
        self.assertEqual(tsv[0].split("\t")[0], "id")
        self.assertEqual(len(tsv) - 1, len([x for x in sigs if export.single_regex(x)]))
        self.assertNotIn("client.spoofed_browser", "\n".join(tsv))      # two conditions: not one regex
        self.assertIn("A05:2025", next(ln for ln in tsv if ln.startswith("payload.sqli\t")))

    def test_owasp_doc_is_current(self):
        doc = (Path(catalog.ROOT) / "docs" / "OWASP.md").read_text(encoding="utf-8")
        self.assertEqual(doc, export.owasp_markdown(), "run: agentmirage export owasp > docs/OWASP.md")
        self.assertIn("`payload.sqli`", doc)
        self.assertIn("A04:2025 Cryptographic Failures | not covered", doc)

    def test_haproxy(self):
        text = export.haproxy(export.select("medium"))
        self.assertIn("req.hdr(user-agent) -m reg -i -f", text)
        patterns = [ln for ln in text.splitlines() if not ln.startswith("#")]
        self.assertIn("sqlmap/", patterns)
        self.assertFalse(any(p.startswith("(?i)") for p in patterns))
        self.assertFalse(any("union" in p for p in patterns))           # payloads are not User-Agents

    def test_crs_anomaly_scoring(self):
        sigs = export.select("low")
        text = export.modsecurity(sigs, action="crs")
        starts = [ln for ln in text.splitlines() if ln.startswith("SecRule")]
        self.assertEqual(len(starts), len(sigs))
        self.assertEqual(text.count("setvar:'tx.inbound_anomaly_score_pl1=+%{tx."), len(sigs))
        self.assertNotIn("deny", text)
        self.assertIn("tx.critical_anomaly_score", next(ln for ln in starts if "hexstrike.http_ua" in ln))
        self.assertIn("tag:'OWASP/A05:2025'", text)
        spoof = text[text.index("client.spoofed_browser"):].splitlines()[:3]
        self.assertIn('"!@rx (?i)', spoof[1])
        self.assertIn('SecRule &REQUEST_HEADERS:Accept-Language "@eq 0"', spoof[2])
        self.assertIn("setvar", spoof[2])


class WizardTests(unittest.TestCase):
    def setUp(self):
        set_lang("en")
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name) / "deploy"
        self.compiled = catalog.compiled(catalog.load())
        self.static = Path(self.tmp.name) / "site"
        self.static.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def _check_docker(self, files):
        cfg_path = self.out / "agentmirage.yaml"
        wizard.write(files, force=False)
        cfg = Config.load(cfg_path, self.compiled)
        compose = yaml.safe_load((self.out / "docker-compose.yml").read_text())
        self.assertEqual(set(compose["services"]), {"proxy", "admin"})
        self.assertTrue(compose["services"]["proxy"]["read_only"])        # anchor merged
        env = (self.out / ".env").read_text()
        self.assertRegex(env, r"AGENTMIRAGE_TRAP_SEED=[0-9a-f]{48}")
        self.assertEqual((self.out / ".env").stat().st_mode & 0o777, 0o600)
        return cfg, compose

    def test_tunnel(self):
        ans = {"scenario": "tunnel", "lang": "en", "mode": "observe", "network": "edge_tunnel",
               "trusted": ["10.250.0.2/32"], "client_ip_header": "cf-connecting-ip", "proxy_ip": "10.250.0.9",
               "alias": "agentmirage", "allow": [], "admin_bind": "127.0.0.1:8140",
               "sites": [{"name": "example.com", "hosts": ["example.com"], "upstream": "http://web:3000"},
                         {"name": "docs.example.com", "hosts": ["docs.example.com"], "static": str(self.static)}]}
        cfg, compose = self._check_docker(wizard.build(ans, self.out, catalog.ROOT))
        self.assertEqual(cfg.client_ip_header, "cf-connecting-ip")
        self.assertEqual(compose["networks"]["tunnel"], {"external": True, "name": "edge_tunnel"})
        self.assertEqual(compose["services"]["proxy"]["networks"]["tunnel"]["ipv4_address"], "10.250.0.9")
        self.assertTrue(any(v.endswith(":/srv/sites/docs.example.com:ro") for v in compose["services"]["proxy"]["volumes"]))
        self.assertEqual(compose["services"]["admin"]["ports"], ["127.0.0.1:8140:8140"])

    def test_reverse_proxy_and_no_overwrite(self):
        ans = {"scenario": "reverse-proxy", "lang": "tr", "mode": "block", "listen": "127.0.0.1:8080",
               "client_ip_header": "x-forwarded-for", "trusted": ["172.16.0.0/12"], "allow": ["192.0.2.0/24"],
               "admin_bind": "127.0.0.1:8140",
               "sites": [{"name": "shop.example", "hosts": ["shop.example"], "upstream": "http://10.1.2.3:8000",
                          "inject_comment": False}]}
        files = wizard.build(ans, self.out, catalog.ROOT)
        cfg, compose = self._check_docker(files)
        self.assertEqual(cfg.mode, "block")
        self.assertEqual(cfg.client_ip_header, "x-forwarded-for")
        self.assertFalse(cfg.sites[0].inject_comment)
        self.assertEqual(compose["services"]["proxy"]["ports"], ["127.0.0.1:8080:8080"])
        self.assertIn("proxy_pass http://127.0.0.1:8080;", (self.out / "nginx-agentmirage.conf").read_text())
        with self.assertRaises(FileExistsError):
            wizard.write(wizard.build(ans, self.out, catalog.ROOT), force=False)

    def test_forward_auth(self):
        base = {"scenario": "forward-auth", "lang": "en", "mode": "observe", "client_ip_header": "x-forwarded-for",
                "trusted": ["172.16.0.0/12"], "allow": [], "admin_bind": "127.0.0.1:8140",
                "sites": [{"name": "app.example", "hosts": ["app.example", "www.app.example"]}]}
        files = wizard.build({**base, "front": "nginx", "listen": "127.0.0.1:8081"}, self.out, catalog.ROOT)
        cfg, compose = self._check_docker(files)
        site = cfg.sites[0]
        self.assertEqual((site.upstream, site.static), (None, None))     # judged, not served
        proxy = compose["services"]["proxy"]
        self.assertEqual(proxy["command"][-2:], ["--verdict-port", "8081"])
        self.assertEqual(proxy["ports"], ["127.0.0.1:8081:8081"])
        self.assertIn("8081/healthz", " ".join(proxy["healthcheck"]["test"]))
        conf = (self.out / "nginx-agentmirage-verdict.conf").read_text()
        for line in ("proxy_pass http://127.0.0.1:8081/verdict;", "X-Forwarded-Uri $request_uri", "auth_request /_agentmirage_verdict;"):
            self.assertIn(line, conf)
        self.assertIn("nginx-agentmirage-verdict.conf", files[self.out / "NEXT-STEPS.md"])

        out2 = self.out.parent / "traefik"
        t = wizard.build({**base, "front": "traefik", "network": "web"}, out2, catalog.ROOT)
        rules = yaml.safe_load(t[out2 / "traefik-agentmirage.yml"])
        self.assertEqual(rules["http"]["middlewares"]["agentmirage"]["forwardAuth"]["address"], "http://agentmirage:8081/verdict")
        compose = yaml.safe_load(t[out2 / "docker-compose.yml"])
        self.assertEqual(compose["networks"]["front"], {"external": True, "name": "web"})
        self.assertNotIn("ports", compose["services"]["proxy"])

        out3 = self.out.parent / "caddy"
        c = wizard.build({**base, "front": "caddy", "listen": "0.0.0.0:9000"}, out3, catalog.ROOT)
        self.assertIn("forward_auth 127.0.0.1:9000 {\n        uri /verdict", c[out3 / "Caddyfile-agentmirage"])

    def test_workers_replay_export(self):
        w = wizard.build({"scenario": "workers", "lang": "en",
                          "sites": [{"name": "example.com.tr", "hosts": ["example.com.tr", "www.example.com.tr"]}]},
                         self.out, catalog.ROOT)
        gw = json.loads(w[self.out / "workers" / "wrangler.example-com-tr.json"])
        self.assertEqual(gw["routes"][1], {"pattern": "www.example.com.tr/*", "zone_name": "example.com.tr"})
        self.assertTrue(json.loads(w[self.out / "workers" / "wrangler.core.json"])["main"].endswith("edge/src/core.js"))

        r = wizard.build({"scenario": "replay", "logs": ["/var/log/nginx/access.log"], "format": "combined",
                          "ip_from": "x_forwarded_for", "trusted": ["10.0.0.0/8"], "db": True}, self.out, catalog.ROOT)
        script = r[self.out / "replay.sh"]
        self.assertIn("agentmirage replay --format combined --ip-from x_forwarded_for --trusted 10.0.0.0/8", script)

        e = wizard.build({"scenario": "waf-export", "formats": ["modsecurity", "regex"], "min_confidence": "high",
                          "action": "pass"}, self.out, catalog.ROOT)
        self.assertEqual({p.name for p in e}, {"agentmirage-modsecurity.conf", "agentmirage-signatures.tsv", "NEXT-STEPS.md"})

    def test_interactive_reverse_proxy(self):
        answers = iter([
            "2",                       # scenario: reverse-proxy
            "shop.example", "", "1", "http://app:8000", "y",   # site 1: name, hosts default, upstream, url, html
            "",                        # done with sites
            "1",                       # observe
            "",                        # listen default
            "1",                       # x-forwarded-for
            "nonsense", "10.0.0.0/8",  # invalid CIDR is asked again
            "-",                       # allow list none
            "",                        # admin bind default
            "n",                       # telegram
        ])
        said = []
        a = wizard.Asker(inp=lambda q: next(answers), out=said.append)
        ans = wizard.collect(a)
        self.assertEqual(ans["scenario"], "reverse-proxy")
        self.assertEqual(ans["sites"][0]["hosts"], ["shop.example", "www.shop.example"])
        self.assertEqual(ans["trusted"], ["10.0.0.0/8"])
        self.assertEqual(ans["allow"], [])
        self.assertTrue(any("not an address" in s for s in said))
        self._check_docker(wizard.build(ans, self.out, catalog.ROOT))


class Python311Syntax(unittest.TestCase):
    """The package supports 3.11, CI runs 3.13: an f-string that reuses its own quote only fails on 3.11."""

    def test_no_f_string_reuses_its_quote(self):
        import tokenize
        start, end = getattr(tokenize, "FSTRING_START", None), getattr(tokenize, "FSTRING_END", None)
        if start is None:
            self.skipTest("3.11 finds these itself")
        bad = []
        for path in sorted((Path(__file__).parent.parent / "agentmirage").glob("*.py")):
            with path.open("rb") as f:
                open_quotes: list[str] = []
                for tok in tokenize.tokenize(f.readline):
                    if tok.type == end:
                        open_quotes.pop()
                    elif tok.type in (start, tokenize.STRING):
                        text = tok.string.lstrip("rRbBfFuU")
                        inside = [q for q in open_quotes if (q in text if len(q) == 1 else text.startswith(q) or q in text)]
                        if inside or (open_quotes and "\\" in text):
                            bad.append(f"{path.name}:{tok.start[0]}")
                        if tok.type == start:
                            open_quotes.append(text)
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
