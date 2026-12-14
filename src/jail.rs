use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};    
use std::os::unix::process::{CommandExt, ExitStatusExt};  
use std::process::{Child, Command, Stdio};  
use std::time::{Duration, Instant};  
use std::path::Path;  
use std::fs::File; 

use crate::security;  
use crate::types::*;  
use crate::cgroup::Cgroup;  

const MB: u64 = 1024 * 1024;

//resource cap of soft and hard.  
const LIMITS: [(libc::__rlimit_resource_t, u64, u64); 5] = [  
    (libc::RLIMIT_CPU, 2, 3),  
    (libc::RLIMIT_AS, 256 * MB, 256 * MB),  
    (libc::RLIMIT_FSIZE, 16 * MB, 16 * MB),  
    (libc::RLIMIT_NOFILE, 64, 64),  
    (libc::RLIMIT_CORE, 0, 0)
];

fn apply_rlimits() -> io::Result<()> {  
    for (resource, soft, hard) in LIMITS {  
        let lim = libc::rlimit { rlim_cur: soft, rlim_max: hard};  
        if unsafe {libc::setrlimit(resource, &lim) } != 0 {  
            return Err(io::Error::last_os_error());  
        }
    }
    Ok(())
}

fn join_cgroup(procs: &File) -> io::Result<()> {  
   let rc = unsafe { libc::write(procs.as_raw_fd(), b"0".as_ptr().cast(), 1) };
    if rc != 1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn hide_inherited_fds() -> io::Result<()> {  
    let rc = unsafe {  
        libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, libc::CLOSE_RANGE_CLOEXEC)
    };  
    if rc != 0 {  
        return Err(io::Error::last_os_error());  
    }
    Ok(())
}

fn keep_fd(file: &File) -> io::Result<()> {  
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) }!= 0 { 
        return Err(io::Error::last_os_error());  
    }
    Ok(())
 }

fn bwrap_command(argv: &[String], workspace: &Path, filter: &File) -> Command {  
    let mut cmd = Command::new("/usr/bin/bwrap");  
    cmd  
        .arg("--seccomp").arg(filter.as_raw_fd().to_string())
        .args(["--unshare-user", "--unshare-pid", "--unshare-net"])
        .args(["--unshare-ipc", "--unshare-uts", "--unshare-cgroup"])
        .args(["--ro-bind", "/usr", "/usr"])
        .args(["--symlink", "usr/bin", "/bin"])     // Ubuntu's /bin is a link into /usr
        .args(["--symlink", "usr/lib", "/lib"])
        .args(["--symlink", "usr/lib64", "/lib64"]) // the dynamic loader lives here
        .args(["--proc", "/proc"])                  // fresh /proc for the new PID namespace
        .args(["--dev", "/dev"])                    // minimal: null, zero, urandom...
        .args(["--size", "33554432", "--tmpfs", "/tmp"])          // /tmp capped at 32 MB
        .arg("--bind").arg(workspace).arg("/work")
        .args(["--chdir", "/work"])
        .args(["--uid", "1000", "--gid", "1000", "--cap-drop", "ALL"])
        // Don't leak host environment variables (API keys!)
        .args(["--clearenv", "--setenv", "PATH", "/usr/bin"])
        .args(["--hostname", "sandbox"])
        .args(["--new-session"])                    // detach from your terminal
        .args(["--die-with-parent"])                // no orphans if we get killed
        .arg("--")                                  // the rest is the command, not flags
        .args(argv);
    cmd  
}

const MAX_OUTPUT: usize = 1024 * 1024;  
const WALL_LIMITS: Duration = Duration::from_secs(5);  

struct Capture<R> { 
    pipe: R,  
    kept: Vec<u8>,  
    total: u64,  
    open: bool,  
}

impl <R: Read + AsRawFd> Capture<R> {  
    fn new(pipe: R) -> Self {  
        Capture {pipe, kept: Vec::new(), total: 0, open: true }
    }

    fn poll_fd(&self) -> RawFd {  
        if self.open {self.pipe.as_raw_fd() } else { -1} 
    }
    
    fn read_some(&mut self, buf: &mut [u8]) -> io::Result<()> {  
        let n = match self.pipe.read(buf) {  
            Ok(n) => n,  
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(()),  
            Err(e) => return Err(e),  
        };  
        if n == 0 { 
            self.open = false;  
            return Ok(());
        }
        self.total += n as u64;  
        let room = MAX_OUTPUT - self.kept.len();  
        self.kept.extend_from_slice(&buf[..n.min(room)]);  
        Ok(()) 
    }

}

fn pidfd_open(child: &Child) -> io::Result<OwnedFd> {  
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id() as libc::pid_t, 0) }; 
    if fd < 0 {  
        return Err(io::Error::last_os_error()); 
    }
    Ok(unsafe {OwnedFd::from_raw_fd(fd as RawFd) })
} 

fn supervise<A: Read + AsRawFd, B: Read + AsRawFd>(  
child: &Child,  
out: &mut Capture<A>,  
err: &mut Capture<B>,  
deadline: Instant, 
) -> io::Result<bool> {  
    let pidfd = pidfd_open(child) ?; 
    let mut running = true;  
    let mut buf = [0u8; 64 * 1024];  

    while running || out.open || err.open { 
        let left = deadline.saturating_duration_since(Instant::now());  
        if left.is_zero() {  
            return Ok(true);  
        }

        let watch = |fd| libc::pollfd {fd, events: libc::POLLIN, revents: 0 }; 
        let mut fds = [  
            watch(out.poll_fd()),  
            watch(err.poll_fd()),  
            watch(if running {pidfd.as_raw_fd() } else { -1 }),
        ]; 

        let ms = left.as_millis() as i32 + 1;  
        if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted { continue; }
            return Err(e);
        }

        // != 0 also covers POLLHUP (the other end closed)
        if fds[0].revents != 0 { out.read_some(&mut buf)?; }
        if fds[1].revents != 0 { err.read_some(&mut buf)?; }
        if fds[2].revents != 0 { running = false; }
    }
    Ok(false)
}



pub fn run(req: &ExecRequest, workspace: &Path) -> io::Result<ExecReceipt> {  
    if req.argv.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "argv is empty"));  
    }
    let start = Instant::now();  
    
    let filter = security::filter_file()?;  
    let mut cmd = bwrap_command(&req.argv, workspace, &filter);  

    let cgroup = Cgroup::create()?;  
    let procs = cgroup.procs()?;  
    unsafe { 
        cmd.pre_exec(move || join_cgroup(&procs)); 
        cmd.pre_exec(apply_rlimits); 
        cmd.pre_exec(hide_inherited_fds); 
        cmd.pre_exec(move || keep_fd(&filter));  
    }

    let mut child = cmd
    .stdin(Stdio::null()) 
    .stdout(Stdio::piped())  
    .stderr(Stdio::piped()) 
    .spawn()?;  

    let mut out = Capture::new(child.stdout.take().expect("stdout is piped"));  
    let mut err = Capture::new(child.stderr.take().expect("stderr is piped"));  

    let result = supervise(&child, &mut out, &mut err, start + WALL_LIMITS);  

    if !matches!(result, Ok(false)) {  
        cgroup.kill()?;  
    }
    let status = child.wait()?;
    let timed_out = result?;
    let usage = cgroup.usage()?;  

    let reason = if timed_out {  
        ExitReason::Timeout
    } else if usage.oom_kills > 0 {  
        ExitReason::Oom
    } else if usage.forks_denied > 0 {  
        ExitReason::PidsMax
    } else {  
        match (status.code(), status.signal()) {  
            (Some(159), _ ) => ExitReason::Seccomp,  
            (Some(c), _) => ExitReason::Exited(c),  
            (None, Some(s)) => ExitReason::Signaled(s),  
            _ => unreachable!(),  
        }
    };
  
    Ok(ExecReceipt {reason, stdout: out.kept, stderr: err.kept, stdout_total: out.total, stderr_total: err.total, duration: start.elapsed(), usage }) 
}
