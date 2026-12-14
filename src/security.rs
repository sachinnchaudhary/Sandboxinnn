use std::fs::File;
use std::io::{self, Seek, Write};
use std::mem::offset_of;
use std::os::fd::FromRawFd;

// System call numbers differ per CPU type
#[cfg(not(target_arch = "x86_64"))]
compile_error!("the seccomp allowlist is for x86_64 only");

const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
// Every CLONE_NEW* flag that clone() accepts, combined
const NEW_NAMESPACE_FLAGS: u32 = 0x7E02_0000;

const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;
const KILL: u32 = libc::SECCOMP_RET_KILL_PROCESS;
const fn errno(e: i32) -> u32 {
    libc::SECCOMP_RET_ERRNO | e as u32
}

#[rustfmt::skip]
const ALLOWED: &[libc::c_long] = &[
    // files
    libc::SYS_read, libc::SYS_write, libc::SYS_open, libc::SYS_openat, libc::SYS_close,
    libc::SYS_stat, libc::SYS_fstat, libc::SYS_lstat, libc::SYS_newfstatat, libc::SYS_statx,
    libc::SYS_lseek, libc::SYS_pread64, libc::SYS_pwrite64, libc::SYS_readv, libc::SYS_writev,
    libc::SYS_access, libc::SYS_faccessat, libc::SYS_faccessat2, libc::SYS_getdents64,
    libc::SYS_getcwd, libc::SYS_chdir, libc::SYS_fchdir, libc::SYS_rename, libc::SYS_renameat,
    libc::SYS_renameat2, libc::SYS_mkdir, libc::SYS_mkdirat, libc::SYS_rmdir, libc::SYS_creat,
    libc::SYS_link, libc::SYS_linkat, libc::SYS_unlink, libc::SYS_unlinkat, libc::SYS_symlink,
    libc::SYS_symlinkat, libc::SYS_readlink, libc::SYS_readlinkat, libc::SYS_chmod,
    libc::SYS_fchmod, libc::SYS_fchmodat, libc::SYS_fchmodat2, libc::SYS_chown, libc::SYS_fchown,
    libc::SYS_lchown, libc::SYS_fchownat, libc::SYS_umask, libc::SYS_truncate,
    libc::SYS_ftruncate, libc::SYS_fallocate, libc::SYS_fsync, libc::SYS_fdatasync,
    libc::SYS_flock, libc::SYS_utimensat, libc::SYS_statfs, libc::SYS_fstatfs,
    libc::SYS_fadvise64, libc::SYS_copy_file_range, libc::SYS_sendfile, libc::SYS_splice,
    libc::SYS_getxattr, libc::SYS_lgetxattr, libc::SYS_fgetxattr, libc::SYS_listxattr,
    libc::SYS_llistxattr, libc::SYS_flistxattr,
    // fds, pipes and waiting
    libc::SYS_dup, libc::SYS_dup2, libc::SYS_dup3, libc::SYS_fcntl, libc::SYS_ioctl,
    libc::SYS_pipe, libc::SYS_pipe2, libc::SYS_close_range, libc::SYS_poll, libc::SYS_ppoll,
    libc::SYS_select, libc::SYS_pselect6, libc::SYS_epoll_create1, libc::SYS_epoll_ctl,
    libc::SYS_epoll_wait, libc::SYS_epoll_pwait, libc::SYS_eventfd2, libc::SYS_memfd_create,
    // memory
    libc::SYS_brk, libc::SYS_mmap, libc::SYS_munmap, libc::SYS_mprotect, libc::SYS_mremap,
    libc::SYS_madvise, libc::SYS_msync, libc::SYS_mincore,
    // processes and threads (clone has its own rule below)
    libc::SYS_fork, libc::SYS_vfork, libc::SYS_execve, libc::SYS_execveat, libc::SYS_exit,
    libc::SYS_exit_group, libc::SYS_wait4, libc::SYS_waitid, libc::SYS_futex,
    libc::SYS_set_tid_address, libc::SYS_set_robust_list, libc::SYS_get_robust_list,
    libc::SYS_rseq, libc::SYS_arch_prctl, libc::SYS_prctl, libc::SYS_getpid, libc::SYS_getppid,
    libc::SYS_gettid, libc::SYS_getpgrp, libc::SYS_getpgid, libc::SYS_setpgid, libc::SYS_getsid,
    libc::SYS_setsid, libc::SYS_getuid, libc::SYS_geteuid, libc::SYS_getgid, libc::SYS_getegid,
    libc::SYS_getresuid, libc::SYS_getresgid, libc::SYS_getgroups, libc::SYS_prlimit64,
    libc::SYS_getrlimit, libc::SYS_setrlimit, libc::SYS_getrusage, libc::SYS_times,
    libc::SYS_sched_yield, libc::SYS_sched_getaffinity, libc::SYS_sched_setaffinity,
    libc::SYS_sched_getparam, libc::SYS_sched_getscheduler, libc::SYS_getpriority,
    libc::SYS_pidfd_open, libc::SYS_pidfd_send_signal,
    // signals
    libc::SYS_rt_sigaction, libc::SYS_rt_sigprocmask, libc::SYS_rt_sigreturn,
    libc::SYS_rt_sigsuspend, libc::SYS_rt_sigtimedwait, libc::SYS_rt_sigpending,
    libc::SYS_sigaltstack, libc::SYS_kill, libc::SYS_tkill, libc::SYS_tgkill, libc::SYS_pause,
    // time and system info
    libc::SYS_clock_gettime, libc::SYS_clock_getres, libc::SYS_clock_nanosleep,
    libc::SYS_nanosleep, libc::SYS_gettimeofday, libc::SYS_time, libc::SYS_alarm,
    libc::SYS_setitimer, libc::SYS_getitimer, libc::SYS_restart_syscall,
    libc::SYS_uname, libc::SYS_sysinfo, libc::SYS_getrandom, libc::SYS_getcpu,
    // sockets (socket and socketpair have their own rule below)
    libc::SYS_connect, libc::SYS_bind, libc::SYS_listen, libc::SYS_accept, libc::SYS_accept4,
    libc::SYS_sendto, libc::SYS_recvfrom, libc::SYS_sendmsg, libc::SYS_recvmsg,
    libc::SYS_sendmmsg, libc::SYS_recvmmsg, libc::SYS_shutdown, libc::SYS_getsockname,
    libc::SYS_getpeername, libc::SYS_setsockopt, libc::SYS_getsockopt,
];

// One BPF instruction. jt/jf = how many instructions to skip if true/false.
struct Insn { code: u32, jt: u8, jf: u8, k: u32 }

const LOAD: u32 = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
const IF_EQ: u32 = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
const IF_BITS: u32 = libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K;
const RETURN: u32 = libc::BPF_RET | libc::BPF_K;

fn load(offset: usize) -> Insn {
    Insn { code: LOAD, jt: 0, jf: 0, k: offset as u32 }
}
fn jump(code: u32, k: u32, jt: u8, jf: u8) -> Insn {
    Insn { code, jt, jf, k }
}
fn ret(action: u32) -> Insn {
    Insn { code: RETURN, jt: 0, jf: 0, k: action }
}

fn build_filter() -> Vec<Insn> {
    let nr = offset_of!(libc::seccomp_data, nr);
    let arch = offset_of!(libc::seccomp_data, arch);
    let arg0 = offset_of!(libc::seccomp_data, args); // low 32 bits of argument 0

    let mut p = vec![
        // Call numbers only mean something for one architecture
        load(arch),
        jump(IF_EQ, AUDIT_ARCH_X86_64, 1, 0),
        ret(KILL),
        load(nr),
    ];
    for &call in ALLOWED {
        p.push(jump(IF_EQ, call as u32, 0, 1)); // equal: next line. Not equal: skip it.
        p.push(ret(ALLOW));
    }
    p.extend([
        // Optional calls: "not supported" makes programs use an older way
        jump(IF_EQ, libc::SYS_clone3 as u32, 2, 0),
        jump(IF_EQ, libc::SYS_vmsplice as u32, 1, 0),
        jump(IF_EQ, libc::SYS_tee as u32, 0, 1),
        ret(errno(libc::ENOSYS)),
        // clone: fine for processes and threads, not for new namespaces
        jump(IF_EQ, libc::SYS_clone as u32, 0, 4),
        load(arg0),
        jump(IF_BITS, NEW_NAMESPACE_FLAGS, 0, 1),
        ret(KILL),
        ret(ALLOW),
        // socket, socketpair: only unix, IPv4 and IPv6
        jump(IF_EQ, libc::SYS_socket as u32, 1, 0),
        jump(IF_EQ, libc::SYS_socketpair as u32, 0, 6),
        load(arg0),
        jump(IF_EQ, libc::AF_UNIX as u32, 3, 0),
        jump(IF_EQ, libc::AF_INET as u32, 2, 0),
        jump(IF_EQ, libc::AF_INET6 as u32, 1, 0),
        ret(errno(libc::EAFNOSUPPORT)),
        ret(ALLOW),
        // Everything else
        ret(KILL),
    ]);
    p
}

// The compiled filter in an in-memory file, for bwrap --seccomp <fd>.
// New for each run: bwrap reads it to the end, which moves the file position.
pub fn filter_file() -> io::Result<File> {
    let mut bytes = Vec::new();
    for i in build_filter() {
        // Same 8-byte layout as the kernel's struct sock_filter
        bytes.extend((i.code as u16).to_ne_bytes());
        bytes.extend([i.jt, i.jf]);
        bytes.extend(i.k.to_ne_bytes());
    }
    // SAFETY: the name is a valid C string.
    let fd = unsafe { libc::memfd_create(c"seccomp".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel just gave us this fd and nobody else owns it.
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(&bytes)?;
    file.rewind()?;
    Ok(file)
}