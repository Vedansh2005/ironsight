//! Kernel side: tracepoint programs that turn kernel activity into events.
//! - sched_process_fork: remembers child pid -> parent pid in PARENTS.
//! - sched_process_exec: every program execution.
//! - sched_process_exit: process exits, so userspace can forget them.
//! - sys_enter_openat:   opens of sensitive paths (filtered here, in the kernel).
//! - inet_sock_set_state: outbound TCP connections.
#![no_std]
#![no_main]

use core::{
    mem::MaybeUninit,
    ptr::{addr_of_mut, read_volatile},
};

use agent_common::{
    AF_INET6, COMM_LEN, ConnectEvent, EventKind, ExecEvent, ExitEvent, FILENAME_LEN, Header,
    IPPROTO_TCP, OpenEvent, RINGBUF_BYTES, TCP_ESTABLISHED, TCP_SYN_SENT, is_sensitive_path, off,
    stats,
};
use aya_ebpf::{
    EbpfContext,
    bindings::{BPF_RB_AVAIL_DATA, BPF_RB_FORCE_WAKEUP, BPF_RB_NO_WAKEUP, bpf_pidns_info},
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        generated::{
            bpf_get_ns_current_pid_tgid, bpf_ktime_get_boot_ns, bpf_probe_read_kernel,
            bpf_probe_read_kernel_str, bpf_probe_read_user_str,
        },
    },
    macros::{map, tracepoint},
    maps::{LruHashMap, PerCpuArray, RingBuf, ring_buf::RingBufEntry},
    programs::TracePointContext,
};

// Constants patched in by userspace before loading (read with read_volatile so the compiler
// can't constant-fold the placeholder values).
/// Tracepoint field offsets, indexed by `agent_common::off`; they differ between kernels.
#[unsafe(no_mangle)]
static OFFSETS: [u32; off::COUNT] = [0; off::COUNT];
/// Device and inode of the agent's PID namespace (`stat /proc/self/ns/pid`).
#[unsafe(no_mangle)]
static PIDNS_DEV: u64 = 0;
#[unsafe(no_mangle)]
static PIDNS_INO: u64 = 0;
/// The agent's own PID: its own file reads must not become events about itself.
#[unsafe(no_mangle)]
static AGENT_PID: u32 = 0;
/// 1: drop non-sensitive opens in the kernel. 0: send every open to userspace (for benchmarks).
#[unsafe(no_mangle)]
static FILTER_OPENS: u32 = 1;

/// Kernel -> userspace event stream.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(RINGBUF_BYTES, 0);

/// Counters userspace exports as metrics (slots in `agent_common::stats`). Per-CPU, so
/// updating them needs no atomics or locks.
#[map]
static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(stats::COUNT, 0);

/// child pid -> parent pid. LRU so it can never fill up: the oldest entries are evicted.
#[map]
static PARENTS: LruHashMap<u32, u32> = LruHashMap::with_max_entries(65536, 0);

/// Socket address -> who called connect(). The handshake finishes later, usually in softirq
/// context where "current" is an unrelated task, so we remember the process at SYN_SENT.
#[map]
static CONNECTING: LruHashMap<u64, Header> = LruHashMap::with_max_entries(16384, 0);

/// Per-CPU scratch for a path: 256 bytes is too much for the 512-byte eBPF stack.
#[map]
static SCRATCH: PerCpuArray<[u8; FILENAME_LEN]> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
fn offset(i: usize) -> usize {
    // SAFETY: reading our own read-only global. Volatile so the compiler can't constant-fold
    // the placeholder 0 that userspace replaces at load time.
    unsafe { read_volatile(&OFFSETS[i]) as usize }
}

/// Reserves an event slot directly in the ring buffer (no copy, and the event stays off the
/// 512-byte stack). `None` means the buffer is full: the event is dropped and counted.
#[inline(always)]
fn reserve<T: 'static>() -> Option<RingBufEntry<T>> {
    let entry = EVENTS.reserve::<T>(0);
    if entry.is_none()
        && let Some(n) = STATS.get_ptr_mut(stats::DROPPED)
    {
        // SAFETY: our own per-CPU slot; nothing else on this CPU runs concurrently.
        unsafe { *n += 1 };
    }
    entry
}

/// Wake the agent only once this much data is waiting. Waking it for every event costs an
/// interrupt plus a context switch per event; the agent also drains the buffer every 20 ms,
/// so a lone event never waits longer than that.
const WAKEUP_BYTES: u64 = 64 * 1024;

/// Sends a filled event and records how much data is waiting for userspace.
#[inline(always)]
fn submit<T>(entry: RingBufEntry<T>) {
    let backlog = EVENTS.query(BPF_RB_AVAIL_DATA as u64);
    let wake = if backlog >= WAKEUP_BYTES {
        BPF_RB_FORCE_WAKEUP
    } else {
        BPF_RB_NO_WAKEUP
    };
    entry.submit(wake as u64);
    if let Some(b) = STATS.get_ptr_mut(stats::BACKLOG) {
        // SAFETY: our own per-CPU slot.
        unsafe { *b = backlog };
    }
}

/// The current process: its PID in the kernel's global numbering (what tracepoints and
/// PARENTS use) and in the agent's PID namespace (what `/proc` shows the agent).
#[derive(Clone, Copy)]
struct Task {
    global: u32,
    pid: u32,
}

/// `None` if the current process is the agent itself or isn't visible from its namespace.
#[inline(always)]
fn current() -> Option<Task> {
    let mut ns = bpf_pidns_info { pid: 0, tgid: 0 };
    // SAFETY: the helper writes at most size_of::<bpf_pidns_info>() bytes into `ns`.
    let ret = unsafe {
        bpf_get_ns_current_pid_tgid(
            read_volatile(&PIDNS_DEV),
            read_volatile(&PIDNS_INO),
            &mut ns,
            size_of::<bpf_pidns_info>() as u32,
        )
    };
    // SAFETY: reading our own read-only global.
    if ret != 0 || ns.tgid == unsafe { read_volatile(&AGENT_PID) } {
        return None;
    }
    let global = (bpf_get_current_pid_tgid() >> 32) as u32;
    Some(Task {
        global,
        pid: ns.tgid,
    })
}

/// Fills the process fields of an event from the current task.
///
/// # Safety
/// `h` must point at writable memory for a `Header`.
#[inline(always)]
unsafe fn fill_header(h: *mut Header, kind: EventKind, task: Task) {
    // Every field is plain integers/bytes, so writing through the raw pointer never drops anything.
    unsafe {
        (*h).kind = kind as u32;
        (*h).pid = task.pid;
        (*h).ts_ns = bpf_ktime_get_boot_ns();
        (*h).uid = bpf_get_current_uid_gid() as u32;
        (*h).ppid = PARENTS.get(task.global).copied().unwrap_or(0);
        (*h).comm = bpf_get_current_comm().unwrap_or([0; COMM_LEN]);
    }
}

#[tracepoint]
pub fn sched_process_fork(ctx: TracePointContext) -> u32 {
    // The fork tracepoint runs in the parent, so "current" is the parent process.
    let Some(parent) = current() else {
        return 0;
    };
    // Key: the child's global PID (what the tracepoint reports); value: parent's namespaced PID.
    // SAFETY: read_at uses bpf_probe_read_kernel, which fails safely on a bad address.
    if let Ok(child) = unsafe { ctx.read_at::<u32>(offset(off::FORK_CHILD_PID)) } {
        let _ = PARENTS.insert(child, parent.pid, 0);
    }
    0
}

#[tracepoint]
pub fn sched_process_exit(_ctx: TracePointContext) -> u32 {
    let pid_tgid = bpf_get_current_pid_tgid();
    let (tid, tgid) = (pid_tgid as u32, (pid_tgid >> 32) as u32);
    // Threads also pass through fork/exit; only the main thread's exit ends the process.
    if tid == tgid
        && let Some(task) = current()
        && let Some(mut entry) = reserve::<ExitEvent>()
    {
        // SAFETY: `entry` is our reserved slot.
        unsafe {
            fill_header(
                addr_of_mut!((*entry.as_mut_ptr()).header),
                EventKind::Exit,
                task,
            )
        };
        submit(entry);
    }
    // Forget this task's parent so PARENTS only holds live tasks.
    let _ = PARENTS.remove(tid);
    0
}

#[tracepoint]
pub fn sched_process_exec(ctx: TracePointContext) -> u32 {
    let Some(task) = current() else {
        return 0;
    };
    let Some(mut entry) = reserve::<ExecEvent>() else {
        return 0;
    };
    let ev = entry.as_mut_ptr();
    // SAFETY: `ev` points at our reserved, correctly sized and aligned slot.
    unsafe {
        fill_header(addr_of_mut!((*ev).header), EventKind::Exec, task);
        // `filename` is a __data_loc field: the low 16 bits say where the string starts,
        // counted from the start of the tracepoint record.
        let loc = ctx.read_at::<u32>(offset(off::EXEC_FILENAME)).unwrap_or(0);
        let src = ctx.as_ptr().cast::<u8>().add((loc & 0xffff) as usize);
        let dst = addr_of_mut!((*ev).filename);
        if bpf_probe_read_kernel_str(dst.cast(), FILENAME_LEN as u32, src.cast()) < 0 {
            (*ev).filename[0] = 0;
        }
    }
    submit(entry);
    0
}

/// An openat whose path couldn't be read at syscall entry, retried at exit.
#[derive(Clone, Copy)]
struct PendingOpen {
    filename: u64,
    flags: u32,
}

/// Thread (pid_tgid) -> pending openat. Rarely used: see sys_enter_openat.
#[map]
static PENDING_OPENS: LruHashMap<u64, PendingOpen> = LruHashMap::with_max_entries(4096, 0);

#[tracepoint]
pub fn sys_enter_openat(ctx: TracePointContext) -> u32 {
    let Some(task) = current() else {
        return 0;
    };
    // SAFETY: read_at uses bpf_probe_read_kernel, which fails safely.
    let (Ok(filename), Ok(flags)) = (unsafe {
        (
            ctx.read_at::<u64>(offset(off::OPENAT_FILENAME)),
            ctx.read_at::<u32>(offset(off::OPENAT_FLAGS)),
        )
    }) else {
        return 0;
    };
    // The path lives in the process's memory, and eBPF can only read pages that are already
    // mapped in. If this one isn't yet, retry at syscall exit: by then the kernel has copied
    // the path itself, which brings the page in.
    if !check_open(task, filename, flags) {
        let _ = PENDING_OPENS.insert(
            bpf_get_current_pid_tgid(),
            PendingOpen { filename, flags },
            0,
        );
        if let Some(n) = STATS.get_ptr_mut(stats::OPEN_RETRIED) {
            // SAFETY: our own per-CPU slot.
            unsafe { *n += 1 };
        }
    }
    0
}

#[tracepoint]
pub fn sys_exit_openat(_ctx: TracePointContext) -> u32 {
    let id = bpf_get_current_pid_tgid();
    // SAFETY: plain copy of a map value. Almost always None: one lookup per openat.
    let Some(pending) = (unsafe { PENDING_OPENS.get(id) }).copied() else {
        return 0;
    };
    let _ = PENDING_OPENS.remove(id);
    if let Some(task) = current()
        && !check_open(task, pending.filename, pending.flags)
        && let Some(n) = STATS.get_ptr_mut(stats::OPEN_UNREADABLE)
    {
        // SAFETY: our own per-CPU slot.
        unsafe { *n += 1 };
    }
    0
}

/// Reads the opened path, filters it and sends an event if it is sensitive.
/// Returns false only if the path couldn't be read.
#[inline(always)]
fn check_open(task: Task, filename: u64, flags: u32) -> bool {
    let Some(path) = SCRATCH.get_ptr_mut(0) else {
        return true;
    };
    // SAFETY: fails safely on a bad or not-yet-mapped address; `path` is our per-CPU slot.
    let len =
        unsafe { bpf_probe_read_user_str(path.cast(), FILENAME_LEN as u32, filename as *const _) };
    if len <= 0 {
        return false;
    }
    // In-kernel filter: most opens are uninteresting, so they never leave the kernel.
    // SAFETY: `path` is valid for FILENAME_LEN bytes; `len` includes the NUL.
    let filter = unsafe { read_volatile(&FILTER_OPENS) } != 0;
    if filter && !is_sensitive_path(unsafe { &*path }, (len - 1) as usize) {
        return true;
    }
    let Some(mut entry) = reserve::<OpenEvent>() else {
        return true;
    };
    let ev = entry.as_mut_ptr();
    // SAFETY: `ev` is our reserved slot; `path` holds FILENAME_LEN readable bytes.
    unsafe {
        fill_header(addr_of_mut!((*ev).header), EventKind::Open, task);
        (*ev).flags = flags;
        (*ev)._pad = 0;
        let dst = addr_of_mut!((*ev).filename);
        bpf_probe_read_kernel(dst.cast(), FILENAME_LEN as u32, path.cast());
    }
    submit(entry);
    true
}

#[tracepoint]
pub fn inet_sock_set_state(ctx: TracePointContext) -> u32 {
    let _ = on_sock_state(&ctx);
    0
}

fn on_sock_state(ctx: &TracePointContext) -> Result<(), i32> {
    // SAFETY (all read_at calls): they use bpf_probe_read_kernel, which fails safely.
    let read = |i| unsafe { ctx.read_at::<u16>(offset(i)) };
    if read(off::NET_PROTOCOL)? != IPPROTO_TCP {
        return Ok(());
    }
    let (old, new, sk) = unsafe {
        (
            ctx.read_at::<i32>(offset(off::NET_OLDSTATE))?,
            ctx.read_at::<i32>(offset(off::NET_NEWSTATE))?,
            ctx.read_at::<u64>(offset(off::NET_SKADDR))?,
        )
    };

    if new == TCP_SYN_SENT {
        // Still inside connect(), in the calling process: remember who it is.
        let Some(task) = current() else {
            return Ok(());
        };
        let mut h = MaybeUninit::<Header>::uninit();
        // SAFETY: fill_header writes every field, so assume_init is sound.
        let h = unsafe {
            fill_header(h.as_mut_ptr(), EventKind::Connect, task);
            h.assume_init()
        };
        CONNECTING.insert(sk, h, 0)?;
        return Ok(());
    }
    if old != TCP_SYN_SENT {
        return Ok(());
    }

    // Leaving SYN_SENT: handshake done (ESTABLISHED) or failed. Ports and addresses are final now.
    // SAFETY: plain copy of a map value.
    let Some(h) = (unsafe { CONNECTING.get(sk) }).copied() else {
        return Ok(());
    };
    let _ = CONNECTING.remove(sk);
    // Read everything before reserving: a reserved slot must be submitted or discarded on every path.
    let family = read(off::NET_FAMILY)?;
    let (sport, dport) = (read(off::NET_SPORT)?, read(off::NET_DPORT)?);
    let (mut saddr, mut daddr) = ([0u8; 16], [0u8; 16]);
    unsafe {
        if family == AF_INET6 {
            saddr = ctx.read_at(offset(off::NET_SADDR_V6))?;
            daddr = ctx.read_at(offset(off::NET_DADDR_V6))?;
        } else {
            saddr[..4].copy_from_slice(&ctx.read_at::<[u8; 4]>(offset(off::NET_SADDR))?);
            daddr[..4].copy_from_slice(&ctx.read_at::<[u8; 4]>(offset(off::NET_DADDR))?);
        }
    }

    let Some(mut entry) = reserve::<ConnectEvent>() else {
        return Ok(());
    };
    entry.write(ConnectEvent {
        header: h,
        family,
        sport,
        dport,
        established: (new == TCP_ESTABLISHED) as u8,
        _pad: 0,
        saddr,
        daddr,
    });
    submit(entry);
    Ok(())
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

// Many BPF helpers are GPL-only; the kernel refuses to load the program without a GPL-compatible license.
#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
