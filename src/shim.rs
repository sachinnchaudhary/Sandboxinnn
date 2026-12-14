use std::convert::Infallible;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Error, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::symlink;
use std::os::unix::process::CommandExt;
use std::process::{Command, exit};

use crate::security;

// First byte of the report sent to the engine
pub const FINISHED: u8 = b'F'; // followed by the 4-byte wait status
pub const FAILED: u8 = b'E'; // followed by an error message

const NEW_ROOT: &str = "/mnt"; // we cover it with our own tmpfs, in our mount namespace only

// Turns a C return value into a Result that says which step failed.
fn check(step: &str, rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        let e = Error::last_os_error();
        return Err(Error::new(e.kind(), format!("{step}: {e}")));
    }
    Ok(rc)
}

fn cstr(s: &str) -> io::Result<CString> {
    Ok(CString::new(s)?)
}

// args: <report fd> <workspace> <command...>
pub fn main(args: &[String]) -> ! {
    let fd = args[0].parse().expect("report fd");
    // SAFETY: the engine opened this fd for us and nothing else here owns it.
    let mut report = unsafe { File::from_raw_fd(fd) };
    // SAFETY: plain fcntl. The sandboxed command must never get this fd.
    unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };

    let Err(e) = outside(&mut report, &args[1], &args[2..]);
    fail(&mut report, e)
}

fn fail(report: &mut File, e: Error) -> ! {
    let _ = report.write_all(&[&[FAILED], e.to_string().as_bytes()].concat());
    exit(1)
}

// Process 1 of 3: makes the namespaces, then waits.
// Infallible = "never returns Ok"
fn outside(report: &mut File, workspace: &str, argv: &[String]) -> io::Result<Infallible> {
    // SAFETY: plain syscalls; this process has a single thread.
    unsafe {
        let (uid, gid) = (libc::geteuid(), libc::getegid());
        let flags = libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID
            | libc::CLONE_NEWNET | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS | libc::CLONE_NEWCGROUP;
        check("unshare", libc::unshare(flags))?;
        die_with_engine(report)?;

        // Inside we are user 1000; outside still the same user as before
        fs::write("/proc/self/setgroups", "deny")?;
        fs::write("/proc/self/uid_map", format!("1000 {uid} 1"))?;
        fs::write("/proc/self/gid_map", format!("1000 {gid} 1"))?;

        // unshare(NEWPID) only affects children: the next one is PID 1
        let init = check("fork init", libc::fork())?;
        if init == 0 {
            let Err(e) = init_process(report, workspace, argv);
            fail(report, e)
        }
        let mut status = 0;
        check("wait for init", libc::waitpid(init, &mut status, 0))?;
        exit(0)
    }
}

// Process 2 of 3: PID 1. Builds the jail, starts the command, reports how it ended.
fn init_process(report: &mut File, workspace: &str, argv: &[String]) -> io::Result<Infallible> {
    die_with_engine(report)?;
    loopback_up()?;
    let name = "sandbox";
    // SAFETY: pointer and length belong to the same string.
    check("sethostname", unsafe { libc::sethostname(name.as_ptr().cast(), name.len()) })?;
    build_root(workspace)?;
    drop_privileges()?;

    // SAFETY: plain syscalls; this process has a single thread.
    unsafe {
        let command = check("fork command", libc::fork())?;
        if command == 0 {
            run_command(argv)
        }
        loop {
            // As PID 1 we also inherit orphans, so wait for anyone
            let mut status: libc::c_int = 0;
            let pid = check("wait", libc::waitpid(-1, &mut status, 0))?;
            if pid == command {
                report.write_all(&[FINISHED])?;
                report.write_all(&status.to_ne_bytes())?;
                exit(0) // PID 1 exits, so the kernel kills everything left inside
            }
        }
    }
}

// Process 3 of 3: becomes the untrusted command.
fn run_command(argv: &[String]) -> ! {
    // SAFETY: plain syscall. Detaches from the terminal.
    unsafe { libc::setsid() };
    let error = match security::install_filter() {
        Ok(()) => Command::new(&argv[0])
            .args(&argv[1..])
            .env_clear()
            .env("PATH", "/usr/bin")
            .env("PWD", "/work")
            .exec(), // only returns if it failed
        Err(e) => e,
    };
    eprintln!("sandbox: cannot run {}: {error}", argv[0]);
    exit(127)
}

fn die_with_engine(report: &File) -> io::Result<()> {
    // SAFETY: plain syscalls; `pipe` is one valid pollfd.
    unsafe {
        check("pdeathsig", libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL))?;
        // It only fires for deaths from now on. Already dead? Then nobody reads the report pipe.
        let mut pipe = libc::pollfd { fd: report.as_raw_fd(), events: 0, revents: 0 };
        check("poll", libc::poll(&mut pipe, 1, 0))?;
        if pipe.revents & libc::POLLERR != 0 {
            exit(1)
        }
    }
    Ok(())
}

// ---- Files ----

fn mount(source: &str, target: &str, fstype: &str, flags: libc::c_ulong, data: &str) -> io::Result<()> {
    let (s, t, f, d) = (cstr(source)?, cstr(target)?, cstr(fstype)?, cstr(data)?);
    // SAFETY: all pointers are valid C strings.
    let rc = unsafe { libc::mount(s.as_ptr(), t.as_ptr(), f.as_ptr(), flags, d.as_ptr().cast()) };
    check(&format!("mount {source} on {target}"), rc)?;
    Ok(())
}

fn bind(source: &str, target: &str) -> io::Result<()> {
    mount(source, target, "", libc::MS_BIND | libc::MS_REC, "")
}

// Add restrictions to a mount; with AT_RECURSIVE also to the mounts below it.
fn restrict(target: &str, attributes: u64, flags: libc::c_int) -> io::Result<()> {
    let path = cstr(target)?;
    // SAFETY: mount_attr is plain numbers, so all zeroes is valid.
    let mut attr: libc::mount_attr = unsafe { std::mem::zeroed() };
    attr.attr_set = attributes;
    // SAFETY: path and attr are valid, and the size matches.
    let rc = unsafe {
        libc::syscall(libc::SYS_mount_setattr, libc::AT_FDCWD, path.as_ptr(), flags,
            &attr, size_of::<libc::mount_attr>())
    };
    check(&format!("restrict {target}"), rc as libc::c_int)?;
    Ok(())
}

fn build_root(workspace: &str) -> io::Result<()> {
    const SAFE: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV;
    const SAFE_ATTR: u64 = libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NODEV;

    // Nothing we mount may travel back to the host
    mount("", "/", "", libc::MS_REC | libc::MS_PRIVATE, "")?;
    mount("tmpfs", NEW_ROOT, "tmpfs", SAFE, "size=1m,mode=755")?;
    std::env::set_current_dir(NEW_ROOT)?;
    for dir in ["usr", "proc", "dev", "tmp", "work"] {
        fs::create_dir(dir)?;
    }

    bind("/usr", "usr")?;
    restrict("usr", SAFE_ATTR | libc::MOUNT_ATTR_RDONLY, libc::AT_RECURSIVE)?;
    for dir in ["bin", "lib", "lib64"] {
        symlink(format!("usr/{dir}"), dir)?;
    }

    bind(workspace, "work")?;
    restrict("work", SAFE_ATTR, libc::AT_RECURSIVE)?;
    mount("tmpfs", "tmp", "tmpfs", SAFE, "size=32m,mode=1777")?;
    mount("proc", "proc", "proc", SAFE | libc::MS_NOEXEC, "")?;

    mount("tmpfs", "dev", "tmpfs", SAFE | libc::MS_NOEXEC, "size=8m,mode=755")?;
    for name in ["null", "zero", "full", "random", "urandom"] {
        File::create(format!("dev/{name}"))?; // a bind mount needs an existing target
        bind(&format!("/dev/{name}"), &format!("dev/{name}"))?;
    }
    fs::create_dir("dev/shm")?;
    for (link, target) in [("fd", ""), ("stdin", "/0"), ("stdout", "/1"), ("stderr", "/2")] {
        symlink(format!("/proc/self/fd{target}"), format!("dev/{link}"))?;
    }

    // Swap roots: the old one ends up on top of the new one, then we remove it
    // SAFETY: plain syscalls with valid C strings.
    unsafe {
        let dot = c".".as_ptr();
        check("pivot_root", libc::syscall(libc::SYS_pivot_root, dot, dot) as libc::c_int)?;
        check("unmount old root", libc::umount2(dot, libc::MNT_DETACH))?;
    }
    std::env::set_current_dir("/")?;
    restrict("/", libc::MOUNT_ATTR_RDONLY, 0)?;
    std::env::set_current_dir("/work")
}

// ---- Network and privileges ----

// A new network namespace has only loopback, switched off.
fn loopback_up() -> io::Result<()> {
    // SAFETY: ifreq is plain data; the ioctl gets a valid pointer to it.
    unsafe {
        let fd = check("socket", libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0))?;
        let mut req: libc::ifreq = std::mem::zeroed();
        req.ifr_name[0] = b'l' as libc::c_char;
        req.ifr_name[1] = b'o' as libc::c_char;
        req.ifr_ifru.ifru_flags = libc::IFF_UP as libc::c_short;
        let rc = check("loopback", libc::ioctl(fd, libc::SIOCSIFFLAGS, &req));
        libc::close(fd);
        rc?;
    }
    Ok(())
}

fn drop_privileges() -> io::Result<()> {
    #[repr(C)]
    struct Header { version: u32, pid: i32 }

    // SAFETY: plain syscalls; the capset structs match the kernel's version 3 layout.
    unsafe {
        // The bounding set: capabilities no later exec can regain. Fails past the last one.
        let mut cap = 0;
        while libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) == 0 {
            cap += 1;
        }
        let last = Error::last_os_error();
        if last.raw_os_error() != Some(libc::EINVAL) {
            return Err(last);
        }
        let header = Header { version: 0x2008_0522, pid: 0 };
        let none = [0u32; 6]; // effective, permitted, inheritable; twice
        check("capset", libc::syscall(libc::SYS_capset, &header, &none) as libc::c_int)?;
        check("no_new_privs", libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
        // The command runs as our user: without this it could write to /proc/1/mem
        check("dumpable", libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0))?;
    }
    Ok(())
}