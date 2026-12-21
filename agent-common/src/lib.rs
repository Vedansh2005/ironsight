//! Types and helpers shared by the kernel (agent-ebpf) and userspace (agent) halves.
//! `no_std` because the eBPF side has no standard library; `#[repr(C)]` so both sides
//! agree on the exact byte layout of what goes through the ring buffer.
#![cfg_attr(not(test), no_std)]

/// Size of the EVENTS ring buffer. shortcut: fixed; Phase 7 sizes it from benchmarks.
pub const RINGBUF_BYTES: u32 = 256 * 1024;

/// Slots of the per-CPU STATS map the kernel side updates.
pub mod stats {
    /// Events lost because the ring buffer was full (summed over CPUs).
    pub const DROPPED: u32 = 0;
    /// Unread bytes in the ring buffer after this CPU's last submit (max over CPUs).
    pub const BACKLOG: u32 = 1;
    pub const COUNT: u32 = 2;
}

/// Kernel's TASK_COMM_LEN: process names are cut to 15 chars + NUL.
pub const COMM_LEN: usize = 16;
/// shortcut: paths longer than 255 bytes are truncated; raise if real paths get cut.
pub const FILENAME_LEN: usize = 256;

/// The event enum: every event starts with a [`Header`] whose `kind` says which struct it is.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    Exec = 1,
    Open = 2,
    Connect = 3,
    Exit = 4,
}

impl EventKind {
    pub fn from_u32(v: u32) -> Option<Self> {
        match v {
            1 => Some(Self::Exec),
            2 => Some(Self::Open),
            3 => Some(Self::Connect),
            4 => Some(Self::Exit),
            _ => None,
        }
    }
}

/// Fields every event carries, describing the process that caused it.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Header {
    /// An [`EventKind`] as u32.
    pub kind: u32,
    /// Process ID (tgid), as seen from the agent's PID namespace (so it matches `/proc`).
    pub pid: u32,
    /// Nanoseconds since boot (CLOCK_BOOTTIME, so it keeps counting during suspend).
    pub ts_ns: u64,
    pub uid: u32,
    /// Parent process ID, or 0 if the parent was forked before the agent started.
    pub ppid: u32,
    /// Process name, NUL-terminated.
    pub comm: [u8; COMM_LEN],
}

/// `execve()` seen by `sched:sched_process_exec`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExecEvent {
    pub header: Header,
    /// Path passed to execve, NUL-terminated.
    pub filename: [u8; FILENAME_LEN],
}

/// A process (not just one of its threads) exited, seen by `sched:sched_process_exit`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExitEvent {
    pub header: Header,
}

/// `openat()` of a sensitive path, seen by `syscalls:sys_enter_openat`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenEvent {
    pub header: Header,
    /// `O_*` flags passed to openat.
    pub flags: u32,
    /// Path as passed by the process (may be relative), NUL-terminated.
    pub filename: [u8; FILENAME_LEN],
    /// Explicit padding so the struct has no hidden padding bytes.
    pub _pad: u32,
}

/// Outbound TCP connection attempt, seen by `sock:inet_sock_set_state`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConnectEvent {
    pub header: Header,
    /// AF_INET or AF_INET6.
    pub family: u16,
    pub sport: u16,
    pub dport: u16,
    /// 1 if the handshake completed, 0 if the attempt failed.
    pub established: u8,
    pub _pad: u8,
    /// IPv4 uses the first 4 bytes; IPv6 all 16.
    pub saddr: [u8; 16],
    pub daddr: [u8; 16],
}

pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;
pub const IPPROTO_TCP: u16 = 6;
pub const TCP_ESTABLISHED: i32 = 1;
pub const TCP_SYN_SENT: i32 = 2;

/// Tracepoint fields the eBPF programs read. Their byte offsets differ between kernels, so
/// userspace looks each one up in tracefs and passes them in as the `OFFSETS` array.
pub mod off {
    pub const FORK_CHILD_PID: usize = 0;
    pub const EXEC_FILENAME: usize = 1;
    pub const OPENAT_FILENAME: usize = 2;
    pub const OPENAT_FLAGS: usize = 3;
    pub const NET_SKADDR: usize = 4;
    pub const NET_OLDSTATE: usize = 5;
    pub const NET_NEWSTATE: usize = 6;
    pub const NET_SPORT: usize = 7;
    pub const NET_DPORT: usize = 8;
    pub const NET_FAMILY: usize = 9;
    pub const NET_PROTOCOL: usize = 10;
    pub const NET_SADDR: usize = 11;
    pub const NET_DADDR: usize = 12;
    pub const NET_SADDR_V6: usize = 13;
    pub const NET_DADDR_V6: usize = 14;
    /// Linux 7.0+ copies the opened path into the record (`__data_loc char[]`). Optional:
    /// its offset is 0 on kernels without it (0 is never a real field offset here).
    pub const OPENAT_FILENAME_VAL: usize = 15;
    pub const COUNT: usize = 16;

    /// Fields that older kernels don't have; their offset is 0 when missing.
    pub const OPTIONAL: [usize; 1] = [OPENAT_FILENAME_VAL];

    /// (category, event, field) for each index above, in the same order.
    pub const FIELDS: [(&str, &str, &str); COUNT] = [
        ("sched", "sched_process_fork", "child_pid"),
        ("sched", "sched_process_exec", "filename"),
        ("syscalls", "sys_enter_openat", "filename"),
        ("syscalls", "sys_enter_openat", "flags"),
        ("sock", "inet_sock_set_state", "skaddr"),
        ("sock", "inet_sock_set_state", "oldstate"),
        ("sock", "inet_sock_set_state", "newstate"),
        ("sock", "inet_sock_set_state", "sport"),
        ("sock", "inet_sock_set_state", "dport"),
        ("sock", "inet_sock_set_state", "family"),
        ("sock", "inet_sock_set_state", "protocol"),
        ("sock", "inet_sock_set_state", "saddr"),
        ("sock", "inet_sock_set_state", "daddr"),
        ("sock", "inet_sock_set_state", "saddr_v6"),
        ("sock", "inet_sock_set_state", "daddr_v6"),
        ("syscalls", "sys_enter_openat", "__filename_val"),
    ];
}

/// Paths whose opens are reported. Prefix match, so `/etc/sudoers` also covers `/etc/sudoers.d/`.
pub const SENSITIVE_PREFIXES: [&[u8]; 4] = [
    b"/etc/shadow",
    b"/etc/gshadow",
    b"/etc/passwd",
    b"/etc/sudoers",
];
/// Any path containing this is an SSH key directory (`~/.ssh/`, `/root/.ssh/`).
pub const SSH_DIR: &[u8] = b"/.ssh/";
/// How far into a path we search for [`SSH_DIR`]. shortcut: deeper paths are missed.
const SSH_SCAN: usize = 128;

/// Whether the first `len` bytes of `path` are a sensitive path. Runs inside the kernel, so
/// every loop has a constant bound and every index is provably in range (verifier rules).
#[inline(always)]
pub fn is_sensitive_path(path: &[u8; FILENAME_LEN], len: usize) -> bool {
    let mut p = 0;
    while p < SENSITIVE_PREFIXES.len() {
        if starts_with(path, len, SENSITIVE_PREFIXES[p]) {
            return true;
        }
        p += 1;
    }
    contains_ssh_dir(path, len)
}

#[inline(always)]
fn starts_with(path: &[u8; FILENAME_LEN], len: usize, prefix: &[u8]) -> bool {
    if prefix.len() > len {
        return false;
    }
    let mut i = 0;
    while i < prefix.len() && i < FILENAME_LEN {
        if path[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    true
}

#[inline(always)]
fn contains_ssh_dir(path: &[u8; FILENAME_LEN], len: usize) -> bool {
    let mut i = 0;
    while i < SSH_SCAN - SSH_DIR.len() {
        if i + SSH_DIR.len() > len {
            return false;
        }
        let mut j = 0;
        while j < SSH_DIR.len() && path[i + j] == SSH_DIR[j] {
            j += 1;
        }
        if j == SSH_DIR.len() {
            return true;
        }
        i += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(s: &str) -> bool {
        let mut buf = [0u8; FILENAME_LEN];
        buf[..s.len()].copy_from_slice(s.as_bytes());
        is_sensitive_path(&buf, s.len())
    }

    #[test]
    fn sensitive_paths() {
        for p in [
            "/etc/shadow",
            "/etc/passwd",
            "/etc/passwd-",
            "/etc/sudoers.d/x",
        ] {
            assert!(check(p), "{p}");
        }
        for p in ["/root/.ssh/id_rsa", "/home/alice/.ssh/authorized_keys"] {
            assert!(check(p), "{p}");
        }
        for p in [
            "/etc/hostname",
            "/etc/shado",
            "",
            "/home/alice/ssh/x",
            "/tmp/.sshx/",
        ] {
            assert!(!check(p), "{p}");
        }
    }

    #[test]
    fn ignores_bytes_after_len() {
        // Stale bytes past the string end must not cause a match.
        let mut buf = [0u8; FILENAME_LEN];
        buf[..17].copy_from_slice(b"/x/.ssh/abcdefgh\0");
        assert!(!is_sensitive_path(&buf, 2));
    }
}
