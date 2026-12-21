//! Kernel side: two tracepoint programs.
//! - sched_process_fork remembers child pid -> parent pid in PARENTS.
//! - sched_process_exec builds an ExecEvent (looking up the parent) and sends it to userspace.
#![no_std]
#![no_main]

use core::ptr::{addr_of_mut, read_volatile};

use agent_common::{COMM_LEN, ExecEvent, FILENAME_LEN};
use aya_ebpf::{
    EbpfContext,
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns,
        generated::bpf_probe_read_kernel_str,
    },
    macros::{map, tracepoint},
    maps::{LruHashMap, RingBuf},
    programs::TracePointContext,
};

// Tracepoint field offsets differ between kernels (e.g. child_pid is at 44 on 5.15, 20 on 6.18),
// so userspace reads them from tracefs and patches these constants in before loading.
#[unsafe(no_mangle)]
static CHILD_PID_OFFSET: u32 = 0;
#[unsafe(no_mangle)]
static FILENAME_OFFSET: u32 = 0;

/// Kernel -> userspace event stream. shortcut: 256 KiB holds ~880 events; Phase 7 sizes it from benchmarks.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// child pid -> parent pid. LRU so it can never fill up: the oldest entries are evicted.
#[map]
static PARENTS: LruHashMap<u32, u32> = LruHashMap::with_max_entries(65536, 0);

#[tracepoint]
pub fn sched_process_fork(ctx: TracePointContext) -> u32 {
    // The fork tracepoint runs in the parent, so "current" is the parent process.
    let parent = (bpf_get_current_pid_tgid() >> 32) as u32;
    // SAFETY: read_at uses bpf_probe_read_kernel, which fails safely on a bad address.
    let offset = unsafe { read_volatile(&CHILD_PID_OFFSET) } as usize;
    if let Ok(child) = unsafe { ctx.read_at::<u32>(offset) } {
        let _ = PARENTS.insert(child, parent, 0);
    }
    0
}

#[tracepoint]
pub fn sched_process_exec(ctx: TracePointContext) -> u32 {
    // Reserve space directly in the ring buffer: no copy, and the 296-byte event stays off the
    // 512-byte eBPF stack. None means the buffer is full and this event is dropped.
    let Some(mut entry) = EVENTS.reserve::<ExecEvent>(0) else {
        return 0;
    };
    let ev = entry.as_mut_ptr();
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;

    // SAFETY: `ev` points at our reserved, correctly sized and aligned slot. Every field is
    // plain integers/bytes, so writing through the raw pointer never drops anything.
    unsafe {
        (*ev).ts_ns = bpf_ktime_get_ns();
        (*ev).pid = pid;
        (*ev).ppid = PARENTS.get(pid).copied().unwrap_or(0);
        (*ev).uid = bpf_get_current_uid_gid() as u32;
        (*ev).comm = bpf_get_current_comm().unwrap_or([0; COMM_LEN]);

        // `filename` is a __data_loc field: a u32 whose low 16 bits give where the string
        // starts, counted from the start of the tracepoint record.
        let loc = ctx
            .read_at::<u32>(read_volatile(&FILENAME_OFFSET) as usize)
            .unwrap_or(0);
        let src = ctx.as_ptr().cast::<u8>().add((loc & 0xffff) as usize);
        let dst = addr_of_mut!((*ev).filename);
        if bpf_probe_read_kernel_str(dst.cast(), FILENAME_LEN as u32, src.cast()) < 0 {
            (*ev).filename[0] = 0;
        }
    }
    entry.submit(0);
    0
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
