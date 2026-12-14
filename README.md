# sandboxinn

A Linux sandbox engine written from scratch in Rust. It runs untrusted commands with strict limits and tells you exactly how each one ended.

There is no Docker and no bubblewrap underneath: sandboxinn sets up the namespaces, mounts, cgroups and system call filter itself.

```python
from sandboxinn import Client

box = Client()
print(box.run("python3", "-c", "print(6 * 7)").stdout)        # b'42\n'
print(box.run("python3", "-c", "while True: pass").reason)    # signaled (out of CPU time)

with box.session() as s:                                      # files are kept between commands
    s.run("sh", "-c", "echo hello > note")
    print(s.run("cat", "note").stdout)                        # b'hello\n'
```

> **Status:** a learning project. It has not had an outside security review. Every sandbox shares the host's kernel, so a kernel bug could let code escape. Don't use it as your only protection against hostile users.

## Requirements

- Linux on x86_64, kernel 5.19 or newer, with cgroup v2 and unprivileged user namespaces
- A systemd user session (`systemd-run --user` must work)
- Rust 1.88 or newer
- Python 3.10 or newer for the client, which uses only the standard library

Developed on Ubuntu under WSL 2.

## Quick start

Run one command:

```bash
cargo run -- sh -c 'echo hi; exit 3'
```

Or start the server, and use it from another terminal:

```bash
cargo run --release -- serve
```

```bash
cd client
python3 -c 'from sandboxinn import Client; print(Client().run("id"))'
```

Start it through `cargo run`. The runner in `.cargo/config.toml` creates the cgroup scope and namespaces that the engine needs. Run it from the project folder, because it looks for `base/` there. Every workspace starts as a copy of the files in `base/`.

## What a sandbox gets

| | |
|---|---|
| Files | read-only `/usr`, a private `/work` (64 MB) and `/tmp` (32 MB), nothing else from the host |
| Network | loopback only |
| Processes | its own PID namespace, at most 64 processes and threads |
| Memory | 256 MB for the whole sandbox, no swap |
| CPU | one core, and 2 seconds of CPU time per process |
| Time | 5 seconds |
| Output | the first 1 MB each of stdout and stderr is kept |
| Privileges | no capabilities, `no_new_privs`, an allowlist of system calls |

The limits are constants in `src/jail.rs`, `src/cgroup.rs`, `src/shim.rs` and `src/snapshot.rs`.

## How it works

```
client ── Unix socket ──> server ──> engine ──> shim ──> PID 1 ──> your command
```

1. The **pool** keeps overlayfs workspaces ready, each a private writable layer over `base/`.
2. The **engine** creates a cgroup, sets the limits and starts the shim, which is the same binary started with `--shim`.
3. The **shim** creates the namespaces and starts **PID 1**, which builds a new root, removes the old one and drops all privileges.
4. The command starts with a **seccomp** filter loaded.
5. PID 1 sends the exact exit status back through a private pipe. When it exits, the kernel kills everything left inside.

| File | Job |
|---|---|
| `src/jail.rs` | runs one command: limits, output, timeout, receipt |
| `src/shim.rs` | namespaces, root filesystem, PID 1 |
| `src/security.rs` | the seccomp filter |
| `src/cgroup.rs` | memory, CPU and process limits, usage, cleanup after a crash |
| `src/snapshot.rs`, `src/pool.rs` | workspaces, and keeping some ready |
| `src/server.rs` | the HTTP API |
| `client/sandboxinn.py` | the Python client |

## HTTP API

The server listens on `$XDG_RUNTIME_DIR/sandboxinn.sock`, or on a path you give: `serve /path/to.sock`. Only your user can connect.

| Request | What it does |
|---|---|
| `POST /exec` | run one command in a fresh workspace |
| `POST /sessions` | create a workspace that keeps its files |
| `POST /sessions/{id}/exec` | run a command in it |
| `DELETE /sessions/{id}` | delete it (also happens after 10 idle minutes) |
| `GET /health` | returns `ok` |

```bash
curl --unix-socket $XDG_RUNTIME_DIR/sandboxinn.sock http://localhost/exec \
     --json '{"argv": ["sh", "-c", "echo hi; exit 3"]}'
```

```json
{"reason": {"kind": "exited", "code": 3}, "stdout": "aGkK", "stderr": "",
 "stdout_total": 3, "stderr_total": 0, "duration_ms": 12.1, "cpu_ms": 9.8, "memory_peak": 1527808}
```

`stdout` and `stderr` are base64, because output can be any bytes. `kind` is one of `exited`, `signaled`, `timeout`, `oom`, `pids_max` or `seccomp`.

A command that fails is still a `200`. `400` and `422` mean a bad request, `404` an unknown session, `500` that the sandbox itself failed, and `503` that the server is full. It runs 4 commands at once, lets 32 wait, and keeps up to 16 sessions.

## Tests

```bash
cargo test                       # attacks on a single sandbox
python3 client/test_server.py    # the server and the client
python3 client/chaos.py          # random attacks, hang-ups and server crashes, then a check for leaks
```

`chaos.py` prints its seed. Run `python3 client/chaos.py 30 <seed>` to repeat the same choices.

## Speed

Typical (median) times on the author's laptop, under WSL 2:

| | |
|---|---|
| `true` without a sandbox | about 1.5 ms |
| `true` in a sandbox | about 10 ms |
| `python3 -c pass` in a sandbox | about 35 ms |
| through the server, 4 clients | about 200 commands per second |

Measure your own:

```bash
cargo build --release && cargo run --release --example bench
python3 client/bench.py
```

## Known limits

- If a *helper* process is killed by the system call filter and its parent carries on, the receipt doesn't say so.
- The command can see the workspace's path on the host, but not what is there.
- There is no file upload, no stdin and no per-request limits yet.
