"""Run with: python3 client/test_server.py"""
import glob
import os
import signal
import socket
import stat
import subprocess
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from sandboxinn import Client, SandboxError

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def start_server(path, *cargo_args):
    # cargo replaces itself with the server, so server.pid is the real server
    server = subprocess.Popen(
        ["cargo", "run", "-q", *cargo_args, "--", "serve", path], cwd=PROJECT,
        stderr=subprocess.PIPE, text=True, start_new_session=True)
    for line in server.stderr:
        if line == "ready\n":
            return server
    server.stderr.close()
    server.wait()
    raise RuntimeError("server did not start")


class ServerTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = os.path.join(self.dir.name, "s.sock")
        self.server = start_server(self.path)
        self.addCleanup(self.stop)
        self.box = Client(self.path)

    def stop(self):
        if self.server.poll() is None:
            self.server.terminate()
        self.server.wait(15)
        self.server.stderr.close()

    def test_run(self):
        r = self.box.run("sh", "-c", r"printf '\377\000ok'; echo oops >&2; exit 3")
        self.assertEqual((r.reason, r.code), ("exited", 3))
        self.assertEqual((r.stdout, r.stderr), (b"\xff\x00ok", b"oops\n"))  # exact bytes
        self.assertEqual(self.box.run("sh", "-c", "kill -9 $$").reason, "signaled")
        self.assertEqual(self.box.run("unshare", "--user", "id").reason, "seccomp")

    def test_sessions_keep_files_and_stay_apart(self):
        with self.box.session() as a, self.box.session() as b:
            a.run("sh", "-c", "echo secret > note")
            self.assertEqual(a.run("cat", "note").stdout, b"secret\n")
            self.assertFalse(b.run("cat", "note").ok)
        with self.assertRaises(SandboxError) as e:
            a.run("true")
        self.assertEqual(e.exception.status, 404)

    def test_bad_requests(self):
        for argv in [[], ["a\0b"], ["x" * 200_000]]:
            with self.assertRaises(SandboxError) as e:
                self.box.run(*argv)
            self.assertEqual(e.exception.status, 400, str(e.exception))
        with self.assertRaises(SandboxError) as e:
            self.box._call("POST", "/exec", {"argv": ["true"], "memory": "lots"})
        self.assertEqual(e.exception.status, 422)

    def test_limits(self):
        # 4 run at once, so 8 one-second commands take about two seconds
        with ThreadPoolExecutor(50) as threads:
            start = time.time()
            results = list(threads.map(lambda _: self.box.run("sleep", "1"), range(8)))
            took = time.time() - start
            self.assertTrue(all(r.ok for r in results))
            self.assertTrue(1.9 < took < 3.5, took)

            # 4 running + 32 waiting = 36 accepted, the rest refused
            def status(_):
                try:
                    return 200 if self.box.run("sleep", "1").ok else 0
                except SandboxError as e:
                    return e.status
            results = list(threads.map(status, range(50)))
            self.assertEqual((results.count(200), results.count(503)), (36, 14))

        sessions = [self.box.session() for _ in range(16)]
        with self.assertRaises(SandboxError):
            self.box.session()
        sessions[0].close()
        self.box.session()

    def test_hanging_up_does_not_free_the_slot(self):
        body = b'{"argv":["sleep","2"]}'
        for _ in range(4):
            s = socket.socket(socket.AF_UNIX)
            s.connect(self.path)
            s.sendall(b"POST /exec HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                      b"Content-Length: %d\r\n\r\n" % len(body) + body)
            time.sleep(0.1)
            s.close()
        start = time.time()
        self.assertTrue(self.box.run("true").ok)
        self.assertGreater(time.time() - start, 1)

    def test_socket_is_private(self):
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_ctrl_c_finishes_running_work(self):
        self.box.session()
        with ThreadPoolExecutor() as threads:
            result = threads.submit(self.box.run, "sh", "-c", "sleep 1; echo done")
            time.sleep(0.5)
            os.killpg(self.server.pid, signal.SIGINT)  # what Ctrl-C does
            self.assertEqual(result.result().stdout, b"done\n")
        self.assertEqual(self.server.wait(10), 0)
        self.assertFalse(os.path.exists(self.path))
        self.assertEqual(glob.glob(f"/tmp/sandboxinn-{self.server.pid}-*"), [])

    def test_restart_after_crash(self):
        with self.assertRaises(RuntimeError):
            start_server(self.path)  # one is already running here
        self.server.kill()
        self.server.wait()
        self.assertTrue(os.path.exists(self.path))  # left behind
        self.server.stderr.close()
        self.server = start_server(self.path)
        self.assertTrue(self.box.run("true").ok)


if __name__ == "__main__":
    unittest.main()