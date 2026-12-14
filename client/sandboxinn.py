"""Client for the sandboxinn server. Standard library only."""
import base64
import http.client
import json
import os
import socket
from dataclasses import dataclass


def default_socket():
    return os.path.join(os.environ["XDG_RUNTIME_DIR"], "sandboxinn.sock")


class SandboxError(Exception):
    """The sandbox itself failed. A failing command is a normal Receipt."""

    def __init__(self, status, message):
        super().__init__(f"{status}: {message}")
        self.status = status


@dataclass
class Receipt:
    reason: str  # exited, signaled, timeout, oom, pids_max or seccomp
    code: int | None  # exit code or signal number
    stdout: bytes
    stderr: bytes
    stdout_total: int
    stderr_total: int
    duration_ms: float
    cpu_ms: float
    memory_peak: int

    @property
    def ok(self):
        return self.reason == "exited" and self.code == 0


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


class Client:
    def __init__(self, path=None, timeout=90):
        self.path = path or default_socket()
        self.timeout = timeout

    def _call(self, method, url, body=None):
        conn = _UnixConnection(self.path, self.timeout)
        try:
            data = None if body is None else json.dumps(body)
            conn.request(method, url, data, {"Content-Type": "application/json"})
            response = conn.getresponse()
            text = response.read().decode()
        finally:
            conn.close()
        if response.status >= 400:
            try:
                text = json.loads(text)["error"]
            except (ValueError, KeyError):
                pass  # axum's own errors are plain text
            raise SandboxError(response.status, text)
        return json.loads(text) if text else None

    def _exec(self, url, argv):
        reply = self._call("POST", url, {"argv": list(argv)})
        reason = reply.pop("reason")
        for name in ("stdout", "stderr"):
            reply[name] = base64.b64decode(reply[name])
        return Receipt(reason=reason["kind"], code=reason.get("code"), **reply)

    def run(self, *argv):
        """Run one command in a fresh, throwaway workspace."""
        return self._exec("/exec", argv)

    def session(self):
        """A workspace that keeps its files between commands."""
        return Session(self, self._call("POST", "/sessions")["id"])


class Session:
    def __init__(self, client, id):
        self.client = client
        self.id = id

    def run(self, *argv):
        return self.client._exec(f"/sessions/{self.id}/exec", argv)

    def close(self):
        self.client._call("DELETE", f"/sessions/{self.id}")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()