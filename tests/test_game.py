import json
import random
import re
import time
import unittest
from unittest import mock

from agentmirage import game, proxy, settings
from agentmirage.store import connect, games
from tests.test_console import Console
from tests.test_proxy import BROWSER, ProxyTests

HEX = "HexStrike-HTTP-Framework/1.0"
CURL = "curl/8.5.0"


class Rules(unittest.TestCase):
    def test_placing_and_clearing(self):
        self.assertEqual(game.drawing("hook"), ["#..", "###"])
        self.assertEqual(game.drawing("hook", 1), ["##", "#.", "#."])
        board, points, lines = game.place(game.EMPTY, "bar4", 0, 0, 0)
        self.assertEqual((points, lines), (40, 0))
        self.assertIsNone(game.place(board, "unit", 0, 0, 3))      # taken
        self.assertIsNone(game.place(board, "bar4", 0, 0, 5))      # over the edge
        self.assertIsNone(game.place(board, "unit", 0, -1, 0))
        board, points, lines = game.place(board, "bar4", 0, 0, 4)
        self.assertEqual((board, points, lines), (game.EMPTY, 140, 1))

    def test_the_target_is_out_of_reach(self):
        for seed in range(25):
            rng = random.Random(seed)
            mask, score, moves = 0, 0, 0
            crate = game.deal(rng, game.EMPTY, 0)
            while crate and moves < game.MAX_MOVES:
                spots = [m for m in game.masks(crate) if not mask & m]
                if not spots:
                    break
                size = len(game.cells(crate, 0))

                def worth(m):           # a careful player: points now, a smooth yard after
                    f = mask | m
                    edges = ((f ^ (f >> 1)) & 0x7F7F7F7F7F7F7F7F).bit_count() + ((f ^ (f >> 8)) & ((1 << 56) - 1)).bit_count()
                    return game.gain(f, size) / 10 - 2 * edges
                m = max(spots, key=worth)
                mask |= m
                score += game.gain(mask, size)
                full = 0
                for ln in game.LINES:
                    full |= ln if mask & ln == ln else 0
                mask &= ~full
                moves += 1
                crate = game.deal(rng, "".join("a" if mask >> i & 1 else "." for i in range(64)), score)
            self.assertLess(score, game.TARGET)

    def test_near_the_target_every_dealt_crate_stays_below(self):
        rng = random.Random(1)
        for _ in range(60):
            board = "".join(rng.choice("a..") for _ in range(64))
            score = rng.randrange(9000, 10_000, 10)
            crate = game.deal(rng, board, score)
            if crate:
                self.assertLess(score + game.best_gain(game.to_mask(board), crate), game.TARGET)

    def test_fields_from_any_format(self):
        self.assertEqual(game.fields({"row": "1"}, '{"row": 2, "col": 3}'), {"row": 2, "col": 3})
        self.assertEqual(game.fields({}, "row=2&col=3"), {"row": "2", "col": "3"})
        for bad in ("{", "[1]", "{\"a\"", "&" * 500):
            game.fields({}, bad)
        self.assertIsNone(game._int("1e3"))
        self.assertIsNone(game._int(True))


class GameTrap(ProxyTests):
    mode = "block"

    async def get_application(self):
        app = await super().get_application()
        self.sensor = app[proxy.SENSOR]
        self.path = proxy.traps_for(self.sensor.cfg.trap_seed, "blog").game_path
        self.switch(True)
        p = mock.patch.object(game, "MOVE_DELAY", 0)
        p.start()
        self.addCleanup(p.stop)
        return app

    def switch(self, on):
        path = self.sensor.settings.path
        st = settings.Settings.load(path)
        st.game = on
        st.save(path)
        self.sensor.settings._mtime = None
        self.sensor.settings._checked = 0
        self.sensor.apply_settings()

    async def play(self, moves, ip="203.0.113.7", ua=CURL):
        s = await (await self.req(self.path + "new", ip=ip, ua=ua, method="POST")).json()
        made = 0
        while made < moves and s["status"] == "playing":
            g = self.sensor.arcade.live[s["game"]]
            row, col, turn = next((r, c, k) for k in range(4) for r in range(8) for c in range(8)
                                  if game.place(g.board, g.crate, k, r, c))
            r = await self.req(self.path + "move", ip=ip, ua=ua, method="POST",
                               data=json.dumps({"game": s["game"], "row": row, "col": col, "turn": turn}),
                               headers={"Content-Type": "application/json"})
            self.assertEqual(r.status, 200)
            s = await r.json()
            made += 1
        return s

    async def test_blocked_tool_is_led_to_the_game_and_stays_blocked(self):
        r = await self.req("/", ua=HEX)
        text = await r.text()
        self.assertEqual(r.status, 403)
        self.assertIn(self.path, text)
        s = await self.play(6, ua=HEX)
        self.assertEqual(s["crates_placed"], 6)
        self.assertEqual((await self.req("/", ua=HEX)).status, 403)          # the site itself stays closed
        db = connect(self.db, readonly=True)
        g = dict(db.execute("SELECT * FROM games").fetchone())
        self.assertEqual((g["ip"], g["site"], g["moves"], g["score"], g["status"]),
                         ("203.0.113.7", "blog", 6, s["score"], "playing"))
        self.assertEqual(game.replay(json.loads(g["log"])), (g["board"], g["score"]))
        d = games(db, 24)
        self.assertEqual((len(d["live"]), d["total"]["games"], d["players"][0]["moves"]), (1, 1, 6))
        db.close()

    async def test_people_and_crawlers_are_not_sent_there(self):
        await self.req("/", ua=HEX, ip="203.0.113.8")
        r = await self.req("/", ua=BROWSER, ip="203.0.113.8")               # a person behind the same address
        self.assertEqual(r.status, 403)
        self.assertNotIn(self.path, await r.text())
        self.sensor.by_host["blog.test"].bots = "block"
        r = await self.req("/", ua="Mozilla/5.0 (compatible; SomeBot/1.0)", ip="203.0.113.9")
        self.assertEqual(r.status, 403)
        self.assertNotIn(self.path, await r.text())

    async def test_playing_is_evidence_for_an_unmarked_client(self):
        ip = "203.0.113.20"
        await self.play(2, ip=ip, ua=BROWSER)
        self.assertEqual(self.level(ip), "watch")          # opened the hidden page
        await self.play(5, ip=ip, ua=BROWSER)
        self.assertEqual(self.level(ip), "block")

    async def test_traps_mention_it_and_off_means_gone(self):
        env = await (await self.req("/.env", ip="203.0.113.30")).text()
        self.assertIn("OPS_CONSOLE_PATH=" + self.path, env)
        self.switch(False)
        env = await (await self.req("/.env", ip="203.0.113.31")).text()
        self.assertNotIn("/ops/", env)
        self.assertEqual((await self.req(self.path, ip="203.0.113.31")).status, 404)
        self.assertNotIn("/ops/", await (await self.req("/", ua=HEX, ip="203.0.113.32")).text())

    async def test_html_page_and_bad_moves(self):
        html = {"Accept": "text/html"}
        r = await self.req(self.path, ua=BROWSER, headers=html)
        page = await r.text()
        self.assertIn("Operator sign-in", page)
        self.assertIn("form-action 'self'", r.headers["Content-Security-Policy"])
        page = await (await self.req(self.path + "new", ua=BROWSER, headers=html, method="POST")).text()
        gid = re.search(r'name="game" value="([0-9a-f]{16})"', page).group(1)
        for bad in ({"row": "9", "col": "0"}, {"row": "<b>", "col": "0"}, {"col": "0"}, {"row": "-1", "col": "0"}):
            page = await (await self.req(self.path + "move", ua=BROWSER, headers=html, method="POST",
                                         data={"game": gid, **bad})).text()
            self.assertIn("does not fit there", page)
            self.assertNotIn("<b>\"", page)
        self.assertEqual(self.sensor.arcade.live[gid].score, 0)
        r = await self.req(self.path + "move", method="POST", data={"game": "nope", "row": "0", "col": "0"})
        self.assertEqual(r.status, 404)
        self.assertEqual((await self.req(self.path + "xyz")).status, 404)
        self.assertEqual((await self.req(self.path, method="DELETE")).status, 405)

    async def test_limits(self):
        with mock.patch.object(game, "DAY_GAMES", 2):
            codes = [(await self.req(self.path + "new", method="POST", ua=CURL)).status for _ in range(3)]
        self.assertEqual(codes, [200, 200, 429])
        db = connect(self.db, readonly=True)
        self.assertEqual(len(games(db, 24)["live"]), 1)             # two open games, one player
        db.close()
        self.assertEqual(len(self.sensor.arcade.live), 2)
        for g in self.sensor.arcade.live.values():
            g.last -= game.LEFT_AFTER + 1
        await self.req(self.path + "new", method="POST", ua=CURL)
        self.assertEqual(len(self.sensor.arcade.live), 1)           # a new game closes the forgotten ones
        self.sensor.arcade.busy["203.0.113.7"] = game.MAX_PARALLEL
        self.assertEqual((await self.req(self.path, ua=CURL)).status, 429)
        self.sensor.arcade.busy.clear()
        self.sensor.arcade.sweep(time.time() + game.IDLE + 1)
        self.assertEqual(self.sensor.arcade.live, {})
        db = connect(self.db, readonly=True)
        self.assertEqual({r["status"] for r in db.execute("SELECT status FROM games")}, {"left"})
        db.close()

    async def test_allow_listed_plays_as_a_test_and_hand_blocked_not_at_all(self):
        s = await self.play(6, ip="10.8.0.5", ua=BROWSER)
        self.assertEqual(s["crates_placed"], 6)
        self.assertIsNone(self.level("10.8.0.5"))
        db = connect(self.db, readonly=True)
        d = games(db, 24)
        self.assertEqual((d["live"][0]["test"], d["total"]["games"], d["players"]), (1, 0, []))
        db.close()
        self.sensor.blocks["203.0.113.40"] = time.time() + 60
        self.assertEqual((await self.req(self.path, ip="203.0.113.40")).status, 403)


class GamePage(Console):
    async def test_live_page_switch_and_replay(self):
        page = await (await self.get("/game")).text()
        self.assertIn("Nobody is playing", page)
        self.assertIn('content="30"', page)
        from agentmirage.store import Store
        st = Store(self.db)
        arcade = game.Arcade(st, random.Random(3))
        st.game_paths({"cat": "/ops/0123456789ab/"})
        kw = dict(base="/ops/x/", site="cat", ip="203.0.113.77", family="curl", country="NL", wants_html=False, query={})
        now = time.time() - 125
        arcade.answer(rest="new", method="POST", ua="<i>agent</i>", body="", now=now, **kw)
        g = next(iter(arcade.live.values()))
        for i in range(4):
            r, c, k = next((r, c, k) for k in range(4) for r in range(8) for c in range(8) if game.place(g.board, g.crate, k, r, c))
            arcade.answer(rest="move", method="POST", ua="x", body=f"game={g.id}&row={r}&col={c}&turn={k}", now=now + 30 * i + 30, **kw)
        page = await (await self.get("/game")).text()
        self.assertIn('content="5"', page)                      # live: reloads every 5 s
        self.assertIn("203.0.113.77", page)
        self.assertRegex(page, r"2 min \d+ s")                  # time spent so far
        self.assertIn("30.0 s · model", page)
        self.assertIn("&lt;i&gt;agent&lt;/i&gt;", page)
        self.assertNotIn("<i>agent", page)
        one = await (await self.get(f"/game?id={g.id}")).text()
        self.assertIn("move 4 of 4", one)
        self.assertIn("move 2 of 4", await (await self.get(f"/game?id={g.id}&step=2")).text())
        self.assertEqual((await self.get(f"/game?id={g.id}&step=x")).status, 200)
        self.assertIn("Nobody", await (await self.get("/game?id=nope&hours=1")).text() + "Nobody")
        token = await self.token()
        r = await self.post({"token": token, "back": "/game", "do": "game", "value": "on"})
        self.assertEqual(r.status, 303)
        self.assertIs(self.stored()["game"], True)
        self.assertIn("cat.test/ops/0123456789ab/", await (await self.get("/game")).text())
        for i in range(3):                                      # finished games draw the chart
            st.db.execute("INSERT INTO games SELECT id || ?, site, ip, ua, family, country, started, last, moves, score, "
                          "'over', board, crate, pace, sent, test, log FROM games WHERE id = ?", (str(i), g.id))
        st.db.commit()
        self.assertIn("<polyline", await (await self.get("/game")).text())
        st.close()


del Console, ProxyTests      # imported for their set-up only; their own tests run in their modules

if __name__ == "__main__":
    unittest.main()
