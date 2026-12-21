mod event;
mod proc_table;
mod rules;

use std::{io::Write, os::unix::fs::MetadataExt, path::Path, time::Duration};

use agent_common::off;
use anyhow::Context as _;
use aya::{EbpfLoader, maps::RingBuf, programs::TracePoint};
use log::{debug, error, info, warn};
use tokio::{
    io::{Interest, unix::AsyncFd},
    signal,
};

use crate::{proc_table::ProcessTable, rules::RuleSet};

const RULES_PATH: &str = "rules/default.yaml";

/// (category, name) of every tracepoint we attach to. Fork first, so PARENTS is filling
/// before the first exec event is read.
const PROGRAMS: [(&str, &str); 5] = [
    ("sched", "sched_process_fork"),
    ("sched", "sched_process_exit"),
    ("sched", "sched_process_exec"),
    ("syscalls", "sys_enter_openat"),
    ("sock", "inet_sock_set_state"),
];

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

    let mut rules = RuleSet::load(Path::new(RULES_PATH))?;
    info!("loaded {} rules from {RULES_PATH}", rules.len());

    // Tracepoint layouts change between kernels, so ask this kernel where each field is.
    let offsets = off::FIELDS
        .iter()
        .map(|(category, event, field)| tracepoint_field_offset(category, event, field))
        .collect::<anyhow::Result<Vec<u32>>>()?;
    debug!("tracepoint field offsets: {offsets:?}");
    // The kernel reports PIDs in this namespace, so they match what we read from /proc
    // (differs from global PIDs inside containers and WSL2).
    let pidns = std::fs::metadata("/proc/self/ns/pid").context("stat /proc/self/ns/pid")?;
    let agent_pid = std::process::id();

    // The eBPF object is compiled by build.rs and embedded in this binary at compile time.
    let mut ebpf = EbpfLoader::new()
        .override_global("OFFSETS", &offsets[..], true)
        .override_global("PIDNS_DEV", &pidns.dev(), true)
        .override_global("PIDNS_INO", &pidns.ino(), true)
        .override_global("AGENT_PID", &agent_pid, true)
        .load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/ironsight"
        )))?;

    for (category, name) in PROGRAMS {
        let program: &mut TracePoint = ebpf.program_mut(name).context(name)?.try_into()?;
        program.load().with_context(|| format!("loading {name}"))?;
        program.attach(category, name)?;
    }

    let ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS map")?)?;
    // SAFETY: tokio needs the fd to stay open and unchanged while registered. The RingBuf owns
    // its fd and the AsyncFd owns the RingBuf, so they are dropped together.
    let mut ring = unsafe { AsyncFd::register_with_interest(ring, Interest::READABLE) }?;

    // Snapshot after attaching: anything started from now on arrives as an event.
    let mut table = ProcessTable::load();
    info!("process table loaded: {} processes", table.len());
    info!("ironsight running: events as JSON lines on stdout, Ctrl-C to stop");

    let ctrl_c = signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let mut sweep = tokio::time::interval(Duration::from_secs(30));
    let mut rules_check = tokio::time::interval(Duration::from_secs(2));
    let mut out = std::io::stdout();
    loop {
        tokio::select! {
            res = &mut ctrl_c => { res?; break; }
            guard = ring.readable_mut() => {
                let mut guard = guard?;
                while let Some(item) = guard.get_inner_mut().next() {
                    let Some(event) = event::parse(&item) else { continue };
                    let record = table.record(event);
                    let alerts = rules.evaluate(&record);
                    // `?` instead of println! so a closed pipe (`| head`) exits cleanly.
                    writeln!(out, "{}", serde_json::to_string(&record)?)?;
                    for alert in alerts {
                        warn!(
                            "ALERT [{:?}] {}: {} (pid {})",
                            alert.severity, alert.rule, alert.event.process.cmdline, alert.event.process.pid
                        );
                        writeln!(out, "{}", serde_json::to_string(&alert)?)?;
                    }
                }
                guard.clear_ready();
            }
            _ = rules_check.tick() => match rules.reload_if_changed() {
                Some(Ok(n)) => info!("reloaded {n} rules from {RULES_PATH}"),
                Some(Err(e)) => error!("keeping previous rules, reload failed: {e:#}"),
                None => {}
            },
            _ = sweep.tick() => {
                let removed = table.sweep();
                debug!("process table: {} processes, {removed} swept", table.len());
            }
        }
    }
    info!("exiting");
    Ok(())
}

fn tracepoint_field_offset(category: &str, event: &str, field: &str) -> anyhow::Result<u32> {
    let path = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
        .iter()
        .map(|root| format!("{root}/events/{category}/{event}/format"))
        .find(|p| std::path::Path::new(p).exists())
        .with_context(|| {
            format!("tracefs format for {category}:{event} not found (is tracefs mounted?)")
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
    const OPENAT: &str = "\tfield:int __syscall_nr;\toffset:8;\tsize:4;\tsigned:1;
\tfield:int dfd;\toffset:16;\tsize:8;\tsigned:0;
\tfield:const char * filename;\toffset:24;\tsize:8;\tsigned:0;
\tfield:int flags;\toffset:32;\tsize:8;\tsigned:0;";

    #[test]
    fn finds_offsets_on_old_and_new_kernels() {
        assert_eq!(field_offset(FORK_5_15, "child_pid"), Some(44));
        assert_eq!(field_offset(FORK_6_18, "child_pid"), Some(20));
        assert_eq!(field_offset(FORK_5_15, "parent_comm"), Some(8));
        assert_eq!(field_offset(FORK_6_18, "pid"), None); // no partial match on common_pid/parent_pid
        assert_eq!(field_offset(OPENAT, "filename"), Some(24)); // pointer type "const char *"
        assert_eq!(field_offset(OPENAT, "flags"), Some(32));
    }
}
