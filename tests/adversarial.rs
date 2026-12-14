use std::fs::File;
use std::os::fd::AsRawFd;
use std::time::Duration;
use std::path::Path; 
use sandboxinn::snapshot::Workspace;
use sandboxinn::jail;
use sandboxinn::types::{ExecReceipt, ExecRequest, ExitReason};

fn run(argv: &[&str]) -> ExecReceipt {
    let argv = argv.iter().map(|s| s.to_string()).collect();
    jail::run(&ExecRequest { argv }, &workspace().path()).expect("sandbox failed to start")
}

fn sh(script: &str) -> ExecReceipt {
    run(&["sh", "-c", script])
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

// ---- Normal use still works ----

#[test]
fn normal_command_works() {
    let r = sh("echo hello; echo oops >&2; exit 3");
    assert_eq!(r.reason, ExitReason::Exited(3));
    assert_eq!(text(&r.stdout), "hello\n");
    assert_eq!(text(&r.stderr), "oops\n");
}

#[test]
fn empty_argv_is_an_error() {
    assert!(jail::run(&ExecRequest { argv: vec![] }, &workspace().path()).is_err());
}

// ---- Step 2: isolation ----

#[test]
fn host_files_are_invisible() {
    let r = sh("ls /");
    assert_eq!(text(&r.stdout), "bin\ndev\nlib\nlib64\nproc\ntmp\nusr\nwork\n");
}

#[test]
fn usr_is_read_only() {
    let r = sh("touch /usr/pwned");
    assert_ne!(r.reason, ExitReason::Exited(0));
    assert!(text(&r.stderr).contains("Read-only file system"));
}

#[test]
fn host_processes_are_invisible() {
    let r = sh("ls -d /proc/[0-9]* | wc -l");
    let count: u32 = text(&r.stdout).trim().parse().unwrap();
    assert!(count <= 5, "sandbox sees {count} processes");
}

#[test]
fn environment_is_clean() {
    let r = sh("env"); // cargo sets many CARGO_* variables for us
    assert!(!text(&r.stdout).contains("CARGO"), "{}", text(&r.stdout));
}

#[test]
fn network_is_unreachable() {
    let r = run(&["python3", "-c",
        "import socket; socket.create_connection(('1.1.1.1', 53), 2)"]);
    assert_eq!(r.reason, ExitReason::Exited(1));
    assert!(text(&r.stderr).contains("Network is unreachable"));
}

// ---- Step 3: rlimits ----

#[test]
fn memory_bomb_is_refused() {
    let r = run(&["python3", "-c", "bytearray(500 * 1024 * 1024)"]);
    assert_eq!(r.reason, ExitReason::Exited(1));
    assert!(text(&r.stderr).contains("MemoryError"));
}

#[test]
fn cpu_spin_is_killed() {
    let r = sh("while :; do :; done");
    // On a busy machine the wall clock can win the race
    assert!(
        matches!(r.reason, ExitReason::Signaled(libc::SIGXCPU) | ExitReason::Timeout),
        "{:?}", r.reason
    );
}

#[test]
fn big_file_is_stopped() {
    let r = sh("head -c 20000000 /dev/zero > /tmp/big");
    assert_eq!(r.reason, ExitReason::Exited(153));
}

// ---- Step 4: output and time ----

#[test]
fn stdout_flood_is_bounded() {
    let r = run(&["yes"]);
    assert_ne!(r.reason, ExitReason::Exited(0));
    assert_eq!(r.stdout.len(), 1024 * 1024);
    assert!(r.stdout_total > r.stdout.len() as u64);
}

#[test]
fn sleeper_times_out() {
    let r = sh("trap '' TERM INT HUP; echo before; sleep 9999");
    assert_eq!(r.reason, ExitReason::Timeout);
    assert_eq!(text(&r.stdout), "before\n");
    assert!(r.duration < Duration::from_secs(7), "{:?}", r.duration);
}

#[test]
fn background_process_does_not_delay_us() {
    let r = sh("sleep 9999 & echo done");
    assert_eq!(r.reason, ExitReason::Exited(0));
    assert!(r.duration < Duration::from_secs(4), "{:?}", r.duration);
}

// ---- Step 5: the new hole ----

#[test]
fn open_fds_do_not_leak() {
    let file = File::open("/etc/passwd").unwrap();
    // dup() returns a copy WITHOUT close-on-exec, like a careless C library
    let fd = unsafe { libc::dup(file.as_raw_fd()) };
    assert!(fd >= 0);

    let r = sh(&format!("cat /proc/self/fd/{fd}"));

    unsafe { libc::close(fd) };
    assert!(!text(&r.stdout).contains("root:"), "host file leaked into the sandbox");
}


#[test]
fn memory_is_capped_for_the_whole_sandbox() {
    let r = run(&["python3", "-c", "\
import subprocess, sys
child = 'x = bytearray(100 * 1024 * 1024); import time; time.sleep(1)'
ps = [subprocess.Popen([sys.executable, '-c', child]) for _ in range(4)]
sys.exit(any([p.wait() for p in ps]))"]);
    assert_eq!(r.reason, ExitReason::Oom, "400 MB was allowed");
}

fn workspace() -> Workspace {
    let base = concat!(env!("CARGO_MANIFEST_DIR"), "/base");
    Workspace::create(Path::new(base)).expect("workspace")
}

fn sh_in(ws: &Workspace, script: &str) -> ExecReceipt {
    let argv = ["sh", "-c", script].map(String::from).to_vec();
    jail::run(&ExecRequest { argv }, &ws.path()).expect("sandbox failed to start")
}

#[test]
fn writes_never_reach_the_base() {
    let ws = workspace();
    let r = sh_in(&ws, "echo hacked > hello.txt; cat hello.txt");
    assert_eq!(text(&r.stdout), "hacked\n");
    let base = concat!(env!("CARGO_MANIFEST_DIR"), "/base/hello.txt");
    assert_eq!(std::fs::read_to_string(base).unwrap(), "from the base\n");
}

#[test]
fn state_stays_in_its_own_workspace() {
    let (a, b) = (workspace(), workspace());
    sh_in(&a, "echo secret > note");
    assert_eq!(text(&sh_in(&a, "cat note").stdout), "secret\n");
    assert_ne!(sh_in(&b, "cat note").reason, ExitReason::Exited(0));
}

#[test]
fn disk_bomb_hits_the_cap() {
    let r = sh("for i in 1 2 3 4 5 6; do head -c 15000000 /dev/zero > f$i || exit 1; done");
    assert_eq!(r.reason, ExitReason::Exited(1));
    assert!(text(&r.stderr).contains("No space left on device"), "{}", text(&r.stderr));
}

#[test]
fn dropped_workspace_leaves_nothing() {
    let ws = workspace();
    let path = ws.path();
    assert!(path.exists());
    drop(ws);
    assert!(!path.parent().unwrap().exists());
}

#[test]
fn hidden_oom_is_still_reported() {
    // The script ends with "exit 0", but the receipt tells the truth
    let r = sh("python3 -c 'import os; [os.fork() for _ in range(2)]; x = bytearray(100 * 1024 * 1024); import time; time.sleep(1)'; exit 0");
    assert_eq!(r.reason, ExitReason::Oom);
    assert!(r.usage.memory_peak <= 256 * 1024 * 1024);
}

#[test]
fn process_count_is_capped() {
    let r = run(&["python3", "-c", "\
import os, time
for _ in range(200):
    if os.fork() == 0:
        time.sleep(60)"]);
    assert_eq!(r.reason, ExitReason::PidsMax);
    assert!(text(&r.stderr).contains("BlockingIOError"), "{}", text(&r.stderr));
}

#[test]
fn fork_bomb_is_contained() {
    let r = sh("b() { b | b & }; b; while :; do :; done");
    assert!(r.usage.forks_denied > 0, "{:?}", r.usage);
    assert!(r.duration < Duration::from_secs(7), "{:?}", r.duration);
}

// ---- M4: system calls ----

fn raw_syscall(number: i64, arg: u64) -> ExecReceipt {
    let code = format!("import ctypes; print(ctypes.CDLL(None).syscall({number}, {arg}, 0, 0, 0, 0))");
    run(&["python3", "-c", &code])
}

#[test]
fn new_namespaces_are_blocked() {
    assert_eq!(run(&["unshare", "--user", "id"]).reason, ExitReason::Seccomp);
    let flags = (libc::CLONE_NEWUSER | libc::SIGCHLD) as u64;
    assert_eq!(raw_syscall(libc::SYS_clone, flags).reason, ExitReason::Seccomp);
}

#[test]
fn dangerous_syscalls_are_blocked() {
    for call in [libc::SYS_mount, libc::SYS_ptrace, libc::SYS_bpf, libc::SYS_keyctl,
                 libc::SYS_io_uring_setup, libc::SYS_perf_event_open, libc::SYS_userfaultfd] {
        assert_eq!(raw_syscall(call, 0).reason, ExitReason::Seccomp, "syscall {call}");
    }
}

#[test]
fn unusual_sockets_are_refused() {
    for family in [libc::AF_VSOCK, libc::AF_ALG, libc::AF_NETLINK, libc::AF_PACKET] {
        let r = run(&["python3", "-c", &format!("import socket; socket.socket({family}, socket.SOCK_RAW)")]);
        assert!(text(&r.stderr).contains("Address family not supported"), "{family}: {}", text(&r.stderr));
    }
}

#[test]
fn normal_programs_still_work() {
    let r = run(&["python3", "-c", "\
import asyncio, subprocess, tempfile, threading
t = threading.Thread(target=lambda: print('thread')); t.start(); t.join()
print(subprocess.run(['sort'], input=b'b\\na\\n', capture_output=True).stdout)
asyncio.run(asyncio.sleep(0.01))
tempfile.TemporaryFile().write(b'x')"]);
    assert_eq!(r.reason, ExitReason::Exited(0), "{}", text(&r.stderr));
    let r = sh("ls -l / | sort | head -3 && cp hello.txt b && mv b c && rm c && date");
    assert_eq!(r.reason, ExitReason::Exited(0), "{}", text(&r.stderr));
}

// ---- M4: our own shim ----

#[test]
fn signals_are_reported_exactly() {
    assert_eq!(sh("kill -9 $$").reason, ExitReason::Signaled(9));
    assert_eq!(sh("kill -SEGV $$").reason, ExitReason::Signaled(11));
    assert_eq!(sh("exit 137").reason, ExitReason::Exited(137));
    assert_eq!(sh("exit 159").reason, ExitReason::Exited(159)); // not Seccomp
}

#[test]
fn broken_setup_is_an_error_not_an_exit_code() {
    let argv = vec!["true".to_string()];
    let e = jail::run(&ExecRequest { argv }, Path::new("/does/not/exist")).unwrap_err();
    assert!(e.to_string().contains("mount /does/not/exist"), "{e}");
}

#[test]
fn missing_command_is_127() {
    let r = run(&["no-such-command"]);
    assert_eq!(r.reason, ExitReason::Exited(127));
    assert!(text(&r.stderr).contains("No such file"), "{}", text(&r.stderr));
}

#[test]
fn pid_1_is_protected() {
    for attack in ["echo x > /proc/1/mem", "echo x > /proc/1/fd/1", "cat /proc/1/environ"] {
        let r = sh(attack);
        assert!(text(&r.stderr).contains("Permission denied"), "{attack}: {}", text(&r.stderr));
    }
    let r = sh("kill -9 1; echo alive");
    assert_eq!(text(&r.stdout), "alive\n");
}

#[test]
fn no_privileges_are_left() {
    let r = sh("grep -E '^(Cap|NoNewPrivs|Seccomp:)' /proc/self/status");
    let status = text(&r.stdout);
    for line in status.lines().filter(|l| l.starts_with("Cap")) {
        assert!(line.ends_with("0000000000000000"), "{line}");
    }
    assert!(status.contains("NoNewPrivs:\t1"), "{status}");
    assert!(status.contains("Seccomp:\t2"), "{status}");
}

#[test]
fn root_is_read_only_and_old_root_is_gone() {
    let r = sh("touch /pwned");
    assert!(text(&r.stderr).contains("Read-only file system"), "{}", text(&r.stderr));
    let r = sh("cut -d' ' -f5 /proc/self/mountinfo | grep -E '^/(home|mnt|etc)'");
    assert_eq!(text(&r.stdout), "");
}

#[test]
fn loopback_and_shared_memory_work() {
    let r = run(&["python3", "-c", "\
import socket, multiprocessing
s = socket.create_server(('127.0.0.1', 0)); socket.create_connection(s.getsockname())
multiprocessing.Lock()
open('/dev/null', 'w').write('x'); assert len(open('/dev/urandom', 'rb').read(4)) == 4"]);
    assert_eq!(r.reason, ExitReason::Exited(0), "{}", text(&r.stderr));
}