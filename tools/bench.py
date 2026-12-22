"""How many requests per second does AgentMirage take on this machine?

    python tools/bench.py                 # reverse proxy and verdict mode, about half a minute
    python tools/bench.py --rate 300      # the answer times at a fixed load instead of the maximum

Starts a sensor of its own with a throwaway database, a small upstream and a load generator, all on 127.0.0.1, and sends made-up
traffic: ordinary browsers from many addresses (198.18.0.0/15, reserved for benchmarks) and a few scanners. "CPU per request" is
the sensor's own processor time, so it holds even when the load generator competes for the same cores.
"""

from __future__ import annotations

import argparse
import asyncio
import multiprocessing as mp
import os
import random
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE = b"<!doctype html><title>Bench</title><p>" + b"lorem ipsum dolor sit amet " * 450      # about 12 KB
BROWSERS = [
    f"Mozilla/5.0 ({system}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0.0.0 {mobile}Safari/537.36"
    for system, mobile in (("Windows NT 10.0; Win64; x64", ""), ("Macintosh; Intel Mac OS X 10_15_7", ""), ("Linux; Android 10; K", "Mobile "))
    for v in range(150, 160)
]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Upstream(asyncio.Protocol):
    """Answers every request with the same page; requests with a body do not occur."""
    ANSWER = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n%s" % (len(PAGE), PAGE)

    def connection_made(self, transport):
        self.transport, self.buf = transport, b""

    def data_received(self, data):
        self.buf += data
        while (end := self.buf.find(b"\r\n\r\n")) >= 0:
            self.buf = self.buf[end + 4:]
            self.transport.write(self.ANSWER)


def upstream(port: int) -> None:
    async def run():
        server = await asyncio.get_running_loop().create_server(Upstream, "127.0.0.1", port)
        await server.serve_forever()
    asyncio.run(run())


def make_requests(n: int, clients: int, verdict: bool, seed: int, bad: float) -> list[bytes]:
    rnd = random.Random(seed)
    out = []
    for _ in range(n):
        c = rnd.randrange(clients)
        ip = f"198.{18 + (c >> 16)}.{(c >> 8) & 255}.{c & 255}"
        kind = rnd.random()
        if kind < bad:
            path, ua = rnd.choice(["/.env", "/wp-login.php", "/.git/config", "/?id=1%27%20OR%201=1--"]), "sqlmap/1.8"
        else:
            ua = BROWSERS[c % len(BROWSERS)]
            path = (f"/static/app-{rnd.randrange(40)}.js" if kind < 0.5 else f"/api/v1/items/{rnd.randrange(5000)}" if kind < 0.75
                    else f"/products/page-{rnd.randrange(800)}")
        head = (f"Host: bench.example\r\nUser-Agent: {ua}\r\nAccept: text/html,*/*;q=0.8\r\nAccept-Language: en-GB,en;q=0.9\r\n"
                f"Accept-Encoding: gzip, deflate, br\r\nCookie: session={c:032x}\r\nX-Forwarded-For: {ip}\r\n")
        if verdict:
            head += f"X-Forwarded-Uri: {path}\r\nX-Forwarded-Method: GET\r\nX-Forwarded-Host: bench.example\r\n"
        out.append(f"GET {'/verdict' if verdict else path} HTTP/1.1\r\n{head}\r\n".encode())
    return out


def load(port: int, requests: list[bytes], conns: int, seconds: float, rate: float, out: mp.Queue) -> None:
    async def one(times: list[float], i: int, until: float, start: float):
        r, w = await asyncio.open_connection("127.0.0.1", port)
        k = i
        while True:
            if rate:                                  # an even schedule; a late answer counts from when it was due
                due = start + k / rate
                if due > until:
                    break
                if (wait := due - time.perf_counter()) > 0:
                    await asyncio.sleep(wait)
            else:
                due = time.perf_counter()
                if due > until:
                    break
            w.write(requests[k % len(requests)])
            k += conns
            head = await r.readuntil(b"\r\n\r\n")
            low = head.lower()
            if b"content-length:" in low:
                await r.readexactly(int(low.split(b"content-length:")[1].split(b"\r\n")[0]))
            elif b"chunked" in low:
                while (size := int(await r.readline(), 16)):
                    await r.readexactly(size + 2)
                await r.readline()
            times.append(time.perf_counter() - due)
        w.close()

    async def run():
        times: list[float] = []
        start = time.perf_counter()
        await asyncio.gather(*(one(times, i, start + seconds, start) for i in range(conns)))
        out.put((times, time.perf_counter() - start))
    asyncio.run(run())


def cpu_and_memory(pid: int) -> tuple[float, float]:
    """(processor seconds, resident MB) of a process; Linux only."""
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    pages = int(Path(f"/proc/{pid}/statm").read_text().split()[1])
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK"), pages * os.sysconf("SC_PAGE_SIZE") / 1e6


def measure(name: str, port: int, pid: int, verdict: bool, a: argparse.Namespace) -> None:
    ctx = mp.get_context("spawn")
    q = ctx.Queue()
    jobs = [ctx.Process(target=load, args=(port, make_requests(20_000, a.clients, verdict, n, a.bad), a.connections // a.workers,
                                          a.seconds, a.rate / a.workers, q)) for n in range(a.workers)]
    before, _ = cpu_and_memory(pid)
    for j in jobs:
        j.start()
    got = [q.get(timeout=a.seconds + 60) for _ in jobs]
    for j in jobs:
        j.join()
    after, mb = cpu_and_memory(pid)
    times = sorted(t for ts, _ in got for t in ts)
    n = len(times)
    p = lambda share: times[min(n - 1, int(n * share))] * 1000      # noqa: E731
    print(f"{name:<14}{n / max(s for _, s in got):>9.0f}{(after - before) / n * 1000:>13.2f}{p(.5):>9.1f}{p(.95):>9.1f}{p(.99):>9.1f}"
          f"{times[-1] * 1000:>9.0f}{mb:>9.0f}", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seconds", type=float, default=10, help="length of each measurement")
    ap.add_argument("--rate", type=float, default=0, help="requests per second to send; 0: as many as it takes")
    ap.add_argument("--clients", type=int, default=50_000, help="number of different addresses")
    ap.add_argument("--connections", type=int, default=64)
    ap.add_argument("--workers", type=int, default=2, help="load generator processes")
    ap.add_argument("--bad", type=float, default=0.01, help="share of requests from scanners")
    a = ap.parse_args()
    up, port, vport = free_port(), free_port(), free_port()
    with tempfile.TemporaryDirectory() as tmp:
        cfg = Path(tmp) / "bench.yaml"
        cfg.write_text(f"mode: block\nclient_ip:\n  header: x-forwarded-for\n  trusted_proxies: [127.0.0.1/32]\ndb_path: {tmp}/bench.sqlite3\n"
                       f"sites:\n  bench:\n    hosts: [bench.example]\n    upstream: http://127.0.0.1:{up}\n    bots: hostile\n")
        server = mp.get_context("spawn").Process(target=upstream, args=(up,), daemon=True)
        server.start()
        sensor = subprocess.Popen(
            [sys.executable, "-m", "agentmirage", "serve", "--config", str(cfg), "--host", "127.0.0.1", "--port", str(port),
             "--verdict-port", str(vport)], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env={**os.environ, "AGENTMIRAGE_TRAP_SEED": "bench-" + "0" * 32, "AGENTMIRAGE_DB": f"{tmp}/bench.sqlite3"})
        try:
            for _ in range(100):
                try:
                    socket.create_connection(("127.0.0.1", vport), 0.2).close()
                    break
                except OSError:
                    time.sleep(0.1)
            print(f"{'':<14}{'req/s':>9}{'CPU ms/req':>13}{'p50 ms':>9}{'p95 ms':>9}{'p99 ms':>9}{'max ms':>9}{'RAM MB':>9}")
            measure("reverse proxy", port, sensor.pid, False, a)
            measure("verdict", vport, sensor.pid, True, a)
        finally:
            sensor.terminate()
            sensor.wait(15)
            server.terminate()


if __name__ == "__main__":
    main()
