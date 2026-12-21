//! Types shared by the kernel (agent-ebpf) and userspace (agent) halves.
//! `no_std` because the eBPF side has no standard library; `#[repr(C)]` so both
//! sides agree on the exact byte layout of what goes through the ring buffer.
#![no_std]

/// Kernel's TASK_COMM_LEN: process names are cut to 15 chars + NUL.
pub const COMM_LEN: usize = 16;
/// shortcut: paths longer than 255 bytes are truncated; raise if real paths get cut.
pub const FILENAME_LEN: usize = 256;

/// One `execve()` seen by the `sched_process_exec` tracepoint.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExecEvent {
    /// Nanoseconds since boot (bpf_ktime_get_ns, CLOCK_MONOTONIC).
    pub ts_ns: u64,
    /// Process ID (tgid) after the exec.
    pub pid: u32,
    /// Parent process ID, or 0 if the parent was forked before the agent started.
    pub ppid: u32,
    pub uid: u32,
    /// New process name, NUL-terminated.
    pub comm: [u8; COMM_LEN],
    /// Path passed to execve, NUL-terminated.
    pub filename: [u8; FILENAME_LEN],
}
