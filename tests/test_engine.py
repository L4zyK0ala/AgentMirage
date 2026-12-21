import copy
import unittest

from agentmirage import catalog
from agentmirage.engine import Request, Rules, pct_decode, ua_family
from agentmirage.vectors import check


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.cat = catalog.load()

    def test_vectors_pass(self):
        rules = Rules(catalog.compiled(self.cat))
        self.assertEqual(check(rules, catalog.load_vectors()), [])

    def test_generated_files_current(self):
        self.assertTrue(catalog.generated_is_current(self.cat, catalog.load_vectors()),
                        "run `python -m agentmirage compile`")

    def _bad(self, mutate):
        raw = copy.deepcopy(self.cat.raw)
        mutate(raw)
        with self.assertRaises(catalog.CatalogError):
            catalog.validate(raw)

    def test_rejects_non_portable_regex(self):
        for pat in ["(?<=a)b", "(?P<x>a)", "(?i)abc", r"(a)\1", r"\Aabc", "(a+)+", "((a+)|b)+", "(a{1,5})+"]:
            with self.subTest(pat=pat):
                def m(raw, pat=pat):
                    raw["signatures"][0].update(op="regex", value=pat)
                self._bad(m)

    def test_rejects_duplicate_id(self):
        self._bad(lambda raw: raw["signatures"].append(copy.deepcopy(raw["signatures"][0])))

    def test_rejects_unknown_mark(self):
        def m(raw):
            next(b for b in raw["behaviors"] if b["kind"] == "mark_then_distinct_paths")["params"]["mark"] = "nope"
        self._bad(m)

    def test_framework_rules_name_framework(self):
        def m(raw):
            raw["signatures"][0].pop("framework")
        self._bad(m)

    def test_disabled_rules_do_not_match(self):
        rules = Rules(catalog.compiled(self.cat), disabled=["probe.secrets_files"])
        self.assertEqual(rules.match(Request(path="/.env"))[0], [])


class BlockWindowTests(unittest.TestCase):
    def test_block_sticks_while_points_decay(self):
        from agentmirage.engine import Event, IpState
        rules = Rules(catalog.compiled(catalog.load()))
        st = IpState()
        st.observe(rules, Event(t=0, path="/", status=200, family="scanner", hits=["hexstrike.http_ua"]))
        self.assertTrue(st.is_blocked(rules, 1))            # 99.99 points, still blocked
        self.assertTrue(st.is_blocked(rules, 86399))
        self.assertFalse(st.is_blocked(rules, 86401))       # window over, points long decayed


class EnvTests(unittest.TestCase):
    def test_new_name_wins_old_name_still_works(self):
        import os
        from unittest import mock
        from agentmirage import env
        with mock.patch.dict(os.environ, {"AIDOME_MODE": "block"}, clear=False):
            os.environ.pop("AGENTMIRAGE_MODE", None)
            self.assertEqual(env("MODE"), "block")
            os.environ["AGENTMIRAGE_MODE"] = "observe"
            self.assertEqual(env("MODE"), "observe")
        self.assertEqual(env("SURELY_UNSET_X", "d"), "d")


class SchemaTests(unittest.TestCase):
    def test_sqlite_and_d1_schemas_match(self):
        a = (catalog.PACKAGE / "schema.sql").read_text()
        b = (catalog.ROOT / "edge" / "migrations" / "0001_init.sql").read_text()
        self.assertEqual(a, b)


class HelperTests(unittest.TestCase):
    def test_pct_decode_double_and_invalid(self):
        self.assertEqual(pct_decode("%252e%252e%252f"), "../")
        self.assertEqual(pct_decode("%zz%41"), "%zzA")
        self.assertEqual(pct_decode("%C3%BC"), "ü")

    def test_ua_families(self):
        cases = {
            "": "empty", "curl/8.5.0": "curl", "python-requests/2.32": "python",
            "Go-http-client/1.1": "go", "aws-cli/2.17 Python/3.11 botocore/2": "aws",
            "sqlmap/1.8": "scanner", "norma/0.4": "other",
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)": "bot",
        }
        for ua, fam in cases.items():
            with self.subTest(ua=ua):
                self.assertEqual(ua_family(ua), fam)


if __name__ == "__main__":
    unittest.main()
