"""Speed through the server. Run: python3 client/bench.py"""
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

from sandboxinn import Client
from test_server import start_server


def measure(run, clients, total=400):
    def once(_):
        start = time.perf_counter()
        assert run().ok
        return (time.perf_counter() - start) * 1000

    start = time.perf_counter()
    with ThreadPoolExecutor(clients) as threads:
        times = sorted(threads.map(once, range(total)))
    rate = total / (time.perf_counter() - start)
    p50, p95, p99 = (times[(total - 1) * p // 100] for p in (50, 95, 99))
    return f"{p50:8.1f} {p95:8.1f} {p99:8.1f} {rate:10.0f}"


with tempfile.TemporaryDirectory() as folder:
    server = start_server(folder + "/s.sock", "--release")
    box = Client(folder + "/s.sock")
    print(f"{'':<24} {'p50':>8} {'p95':>8} {'p99':>8} {'per second':>10}   (ms)")
    for clients in (1, 2, 4, 8, 16):
        print(f"exec, {clients:>2} clients        ", measure(lambda: box.run("true"), clients))
    with box.session() as s:
        print("session,  1 client       ", measure(lambda: s.run("true"), 1))
    server.terminate()
    server.wait()
    server.stderr.close()