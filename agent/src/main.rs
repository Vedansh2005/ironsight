use std::{
    io::Write,
    mem::{offset_of, size_of},
};

use agent_common::{COMM_LEN, ExecEvent, FILENAME_LEN};
use anyhow::Context as _;
use aya::{EbpfLoader, maps::RingBuf, programs::TracePoint};
use log::{debug, info};
use serde::Serialize;
use tokio::{
    io::{Interest, unix::AsyncFd},
    signal,
};

/// What we print: one JSON object per line.
#[derive(Debug, Serialize)]
struct ExecJson {
    r#type: &'static str,
    ts_ns: u64,
    pid: u32,
    ppid: u32,
    uid: u32,
    comm: String,
    filename: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    // Kernels before 5.11 charge BPF maps against RLIMIT_MEMLOCK, which is tiny by default.
    // Newer kernels use memcg accounting, so failure here is harmless.
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: plain syscall wrapper; we pass a valid pointer to a stack value.
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }

    // Tracepoint layouts change between kernels, so ask this kernel where the fields are.
    let child_pid = tracepoint_field_offset("sched_process_fork", "child_pid")?;
    let filename = tracepoint_field_offset("sched_process_exec", "filename")?;
    debug!("offsets: fork.child_pid={child_pid} exec.filename={filename}");

    // The eBPF object is compiled by build.rs and embedded in this binary at compile time.
    let mut ebpf = EbpfLoader::new()
        .override_global("CHILD_PID_OFFSET", &child_pid, true)
        .override_global("FILENAME_OFFSET", &filename, true)
        .load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/ironsight"
        )))?;

    // Fork first, so PARENTS is filling before the first exec event is read.
    for name in ["sched_process_fork", "sched_process_exec"] {
        let program: &mut TracePoint = ebpf.program_mut(name).context(name)?.try_into()?;
        program.load()?;
        program.attach("sched", name)?;
    }

    let ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS map")?)?;
    // SAFETY: tokio needs the fd to stay open and unchanged while registered. The RingBuf owns
    // its fd and the AsyncFd owns the RingBuf, so they are dropped together.
    let mut ring = unsafe { AsyncFd::register_with_interest(ring, Interest::READABLE) }?;
    info!("ironsight running: exec events as JSON lines on stdout, Ctrl-C to stop");

    let ctrl_c = signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let mut out = std::io::stdout();
    loop {
        tokio::select! {
            res = &mut ctrl_c => { res?; break; }
            guard = ring.readable_mut() => {
                let mut guard = guard?;
                while let Some(item) = guard.get_inner_mut().next() {
                    if let Some(event) = parse_exec(&item) {
                        // `?` instead of println! so a closed pipe (`| head`) exits cleanly.
                        writeln!(out, "{}", serde_json::to_string(&event)?)?;
                    }
                }
                guard.clear_ready();
            }
        }
    }
    info!("exiting");
    Ok(())
}

/// Turns the raw ring-buffer bytes back into an event. Safe parsing instead of a pointer
/// cast: we check the length and read each field at its #[repr(C)] offset.
fn parse_exec(bytes: &[u8]) -> Option<ExecJson> {
    let b = bytes.get(..size_of::<ExecEvent>())?;
    let u32_at = |off: usize| u32::from_ne_bytes(b[off..off + 4].try_into().unwrap());
    Some(ExecJson {
        r#type: "exec",
        ts_ns: u64::from_ne_bytes(b[offset_of!(ExecEvent, ts_ns)..][..8].try_into().unwrap()),
        pid: u32_at(offset_of!(ExecEvent, pid)),
        ppid: u32_at(offset_of!(ExecEvent, ppid)),
        uid: u32_at(offset_of!(ExecEvent, uid)),
        comm: cstr(&b[offset_of!(ExecEvent, comm)..][..COMM_LEN]),
        filename: cstr(&b[offset_of!(ExecEvent, filename)..][..FILENAME_LEN]),
    })
}

/// NUL-terminated bytes to a String (invalid UTF-8 becomes U+FFFD).
fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn tracepoint_field_offset(event: &str, field: &str) -> anyhow::Result<u32> {
    let path = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
        .iter()
        .map(|root| format!("{root}/events/sched/{event}/format"))
        .find(|p| std::path::Path::new(p).exists())
        .with_context(|| {
            format!("tracefs format for sched:{event} not found (is tracefs mounted?)")
        })?;
    let text = std::fs::read_to_string(&path).with_context(|| path.clone())?;
    field_offset(&text, field).with_context(|| format!("field {field} not in {path}"))
}

/// Finds `offset:N` on the `field:<type> <name>;` line of a tracefs format file.
fn field_offset(format: &str, field: &str) -> Option<u32> {
    format.lines().find_map(|line| {
        let decl = line.trim().strip_prefix("field:")?.split(';').next()?;
        let name = decl.rsplit(' ').next()?.split('[').next()?;
        if name != field {
            return None;
        }
        line.split("offset:")
            .nth(1)?
            .split(';')
            .next()?
            .parse()
            .ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Ubuntu 22.04 (5.15): comm fields are fixed char[16].
    const FORK_5_15: &str = "\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;
\tfield:char parent_comm[16];\toffset:8;\tsize:16;\tsigned:0;
\tfield:pid_t parent_pid;\toffset:24;\tsize:4;\tsigned:1;
\tfield:char child_comm[16];\toffset:28;\tsize:16;\tsigned:0;
\tfield:pid_t child_pid;\toffset:44;\tsize:4;\tsigned:1;";
    // 6.18 (WSL2): comm fields became __data_loc, so everything after them moved.
    const FORK_6_18: &str = "\tfield:int common_pid;\toffset:4;\tsize:4;\tsigned:1;
\tfield:__data_loc char[] parent_comm;\toffset:8;\tsize:4;\tsigned:0;
\tfield:pid_t parent_pid;\toffset:12;\tsize:4;\tsigned:1;
\tfield:__data_loc char[] child_comm;\toffset:16;\tsize:4;\tsigned:0;
\tfield:pid_t child_pid;\toffset:20;\tsize:4;\tsigned:1;";

    #[test]
    fn finds_offsets_on_old_and_new_kernels() {
        assert_eq!(field_offset(FORK_5_15, "child_pid"), Some(44));
        assert_eq!(field_offset(FORK_6_18, "child_pid"), Some(20));
        assert_eq!(field_offset(FORK_5_15, "parent_comm"), Some(8));
        assert_eq!(field_offset(FORK_6_18, "pid"), None); // no partial match on common_pid/parent_pid
    }

    #[test]
    fn parses_exec_event_layout() {
        // Byte offsets the kernel side writes with #[repr(C)]: pins the shared layout.
        assert_eq!(size_of::<ExecEvent>(), 296);
        let mut b = vec![0u8; size_of::<ExecEvent>()];
        b[0..8].copy_from_slice(&42u64.to_ne_bytes());
        b[8..12].copy_from_slice(&100u32.to_ne_bytes());
        b[12..16].copy_from_slice(&1u32.to_ne_bytes());
        b[16..20].copy_from_slice(&1000u32.to_ne_bytes());
        b[20..22].copy_from_slice(b"ls");
        b[36..47].copy_from_slice(b"/usr/bin/ls");

        let e = parse_exec(&b).unwrap();
        assert_eq!((e.ts_ns, e.pid, e.ppid, e.uid), (42, 100, 1, 1000));
        assert_eq!(
            (e.comm.as_str(), e.filename.as_str()),
            ("ls", "/usr/bin/ls")
        );
        assert!(parse_exec(&b[..100]).is_none());
    }
}
