"""Hostile commands, hang-ups and crashes, all at once. Run: python3 client/chaos.py [seconds] [seed]"""
import glob
import os
import random
import socket
import sys
import tempfile
import threading
import time
from collections import Counter

from sandboxinn import Client, SandboxError
from test_server import start_server

SECONDS = int(sys.argv[1]) if len(sys.argv) > 1 else 30
SEED = int(sys.argv[2]) if len(sys.argv) > 2 else random.randrange(10**6)
CLIENTS = 12
CRASHES = 5

# command -> the reasons we accept
HOSTILE = {
    "fork bomb": (["sh", "-c", "b() { b | b & }; b; while :; do :; done"], {"pids_max", "timeout", "oom"}),
    "memory bomb": (["python3", "-c", "import os; [os.fork() for _ in range(3)]; x = bytearray(90 << 20); "
                     "import time; time.sleep(1)"], {"oom"}),
    "disk bomb": (["sh", "-c", "for i in 1 2 3 4 5 6; do head -c 15000000 /dev/zero > f$i || exit 1; done"], {"exited"}),
    "output flood": (["yes"], {"signaled", "timeout"}),
    "sleeper": (["sh", "-c", "trap '' TERM INT; sleep 99"], {"timeout"}),
    "orphans": (["sh", "-c", "for i in 1 2 3 4 5; do setsid sleep 99 & done"], {"exited"}),
    "bad syscall": (["unshare", "--user", "id"], {"seccomp"}),
    "attack init": (["sh", "-c", "kill -9 1; echo x > /proc/1/mem; exit 0"], {"exited"}),
}


class Chaos:
    def __init__(self, path):
        self.path = path
        self.count = Counter()
        self.problems = []
        self.stopping = threading.Event()

    def good(self, box, rng):
        token = str(rng.random())
        r = box.run("sh", "-c", f"cat hello.txt; echo {token} > hello.txt; cat hello.txt")
        if r.stdout.decode() != f"from the base\n{token}\n":
            self.problems.append(f"good command: {r}")

    def session(self, box, rng):
        token = str(rng.random())
        with box.session() as s:
            s.run("sh", "-c", f"echo {token} > mine")
            name = rng.choice(list(HOSTILE))
            s.run(*HOSTILE[name][0])  # wreck our own session...
            r = s.run("cat", "mine")  # ...our file must survive, and be ours
            if r.stdout.decode().strip() != token:
                self.problems.append(f"session after {name}: {r}")

    def hostile(self, box, rng):
        name = rng.choice(list(HOSTILE))
        argv, accepted = HOSTILE[name]
        r = box.run(*argv)
        self.count[f"{name}: {r.reason}"] += 1
        if r.reason not in accepted:
            self.problems.append(f"{name}: {r.reason} {r.code} {r.stderr[:200]}")

    def hang_up(self, box, rng):
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(self.path)
            body = b'{"argv":["sleep","1"]}'
            request = (b"POST /exec HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                       b"Content-Length: %d\r\n\r\n" % len(body) + body)
            s.sendall(request[:rng.randrange(1, len(request) + 1)])  # sometimes cut in half

    def client(self, seed, crashing):
        rng = random.Random(seed)
        box = Client(self.path)
        while not self.stopping.is_set():
            action = rng.choices([self.good, self.hostile, self.session, self.hang_up], [5, 4, 1, 2])[0]
            try:
                action(box, rng)
                self.count[action.__name__] += 1
            except SandboxError as e:
                self.count[f"refused {e.status}"] += 1
                if e.status != 503 and not crashing:
                    self.problems.append(f"{action.__name__}: {e}")
            except Exception as e:
                if not crashing:
                    self.problems.append(f"{action.__name__}: {e!r}")
                time.sleep(0.05)

    def start(self, seed, crashing=False):
        self.stopping.clear()
        threads = [threading.Thread(target=self.client, args=(f"{seed}-{i}", crashing)) for i in range(CLIENTS)]
        for t in threads:
            t.start()
        return threads


def scope_of(pid):
    own = open(f"/proc/{pid}/cgroup").read().strip().removeprefix("0::")
    return "/sys/fs/cgroup" + os.path.dirname(own)  # the server sits in .../supervisor


def processes(scope):
    count = 0
    for path in glob.glob(scope + "/**/cgroup.procs", recursive=True):
        try:
            count += len(open(path).read().split())
        except OSError:
            pass  # this cgroup was just removed
    return count


def snapshot(pid):
    """Everything a server could leak."""
    root = scope_of(pid)
    status = dict(line.split(":", 1) for line in open(f"/proc/{pid}/status"))
    return {
        "open files": len(os.listdir(f"/proc/{pid}/fd")),
        "mounts": len(open(f"/proc/{pid}/mountinfo").readlines()),
        "cgroups": len(glob.glob(root + "/box-*")),
        "processes": processes(root),
        "workspaces": len(glob.glob(f"/tmp/sandboxinn-{pid}-*")),
    }, int(status["VmRSS"].split()[0]) // 1024


def settle(pid, expected):
    """Give background cleanup a few seconds, then compare."""
    for _ in range(100):
        now, memory = snapshot(pid)
        if now == expected:
            break
        time.sleep(0.1)
    return now, memory


def main():
    print(f"seed {SEED}")
    with tempfile.TemporaryDirectory() as folder:
        path = folder + "/s.sock"
        server = start_server(path)
        chaos = Chaos(path)
        Client(path).run("true")
        time.sleep(1)  # let the pool fill
        before, memory_before = snapshot(server.pid)

        # Part 1: a storm. Afterwards nothing may be left over.
        threads = chaos.start(SEED)
        time.sleep(SECONDS)
        chaos.stopping.set()
        for t in threads:
            t.join()
        after, memory_after = settle(server.pid, before)
        for name, n in sorted(chaos.count.items()):
            print(f"  {n:5}  {name}")
        print(f"before: {before}, {memory_before} MB\nafter:  {after}, {memory_after} MB")
        if after != before:
            chaos.problems.append("the server leaked something")

        # Part 2: kill the server in the middle of the work, again and again.
        for n in range(CRASHES):
            threads = chaos.start(f"{SEED}-crash-{n}", crashing=True)
            time.sleep(1.5)
            pid = server.pid
            scope = scope_of(pid)
            server.kill()
            server.wait()
            server.stderr.close()
            chaos.stopping.set()
            for t in threads:
                t.join()
            for _ in range(50):  # dying takes a moment, too
                alive = processes(scope)
                if not alive:
                    break
                time.sleep(0.1)
            if alive:
                chaos.problems.append(f"crash {n}: {alive} processes survived")
            server = start_server(path)
            if glob.glob(f"/tmp/sandboxinn-{pid}-*"):
                chaos.problems.append(f"crash {n}: old workspaces are still there")
            if Client(path).run("cat", "hello.txt").stdout != b"from the base\n":
                chaos.problems.append(f"crash {n}: broken after restart")
        print(f"{CRASHES} crashes")

        server.terminate()
        server.wait(15)
        server.stderr.close()
    for p in chaos.problems[:20]:
        print("PROBLEM:", p)
    print("FAILED" if chaos.problems else "OK")
    sys.exit(bool(chaos.problems))


main()