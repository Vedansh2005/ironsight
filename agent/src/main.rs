mod event;
mod metrics;
mod output;
mod proc_table;
mod rules;
mod server;

use std::{
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::PathBuf,
    sync::{Arc, atomic::Ordering::Relaxed},
    time::Duration,
};

use agent_common::{FILENAME_LEN, RINGBUF_BYTES, is_sensitive_path, off, stats};
use anyhow::Context as _;
use aya::{
    EbpfLoader,
    maps::{PerCpuArray, RingBuf},
    programs::TracePoint,
};
use clap::Parser;
use log::{debug, error, info, warn};
use tokio::{
    io::{Interest, unix::AsyncFd},
    net::TcpListener,
    signal,
    sync::broadcast,
};

use crate::{
    event::Detail,
    metrics::Metrics,
    output::{Clock, Output},
    proc_table::ProcessTable,
    rules::RuleSet,
    server::AppState,
};

/// eBPF runtime security agent: watches process, file and network activity in the kernel,
/// enriches it and raises alerts from YAML rules.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Detection rules file (YAML); reloaded automatically when it changes.
    #[arg(long, default_value = "rules/default.yaml")]
    rules: PathBuf,
    /// Also append every event and alert as JSON lines to this file.
    #[arg(long)]
    log_file: Option<PathBuf>,
    /// Address for the dashboard (/), /metrics (Prometheus) and /ws (live event stream).
    #[arg(long, default_value = "127.0.0.1:9090")]
    listen: SocketAddr,
    /// Built dashboard to serve at / (run `npm run build` in dashboard/ first).
    #[arg(long, default_value = "dashboard/dist")]
    dashboard_dir: PathBuf,
    /// Send every file open to userspace and filter there instead of in the kernel
    /// (same output, much more work; used to benchmark in-kernel filtering).
    #[arg(long)]
    no_kernel_filter: bool,
}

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
    let args = Args::parse();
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

    let mut rules = RuleSet::load(&args.rules)?;
    info!("loaded {} rules from {}", rules.len(), args.rules.display());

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
        .override_global("FILTER_OPENS", &u32::from(!args.no_kernel_filter), true)
        .load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/ironsight"
        )))?;

    for (category, name) in PROGRAMS {
        let program: &mut TracePoint = ebpf.program_mut(name).context(name)?.try_into()?;
        program.load().with_context(|| format!("loading {name}"))?;
        program.attach(category, name)?;
    }

    let kernel_stats: PerCpuArray<_, u64> =
        PerCpuArray::try_from(ebpf.take_map("STATS").context("STATS map")?)?;
    let ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS map")?)?;
    // SAFETY: tokio needs the fd to stay open and unchanged while registered. The RingBuf owns
    // its fd and the AsyncFd owns the RingBuf, so they are dropped together.
    let mut ring = unsafe { AsyncFd::register_with_interest(ring, Interest::READABLE) }?;

    // Snapshot after attaching: anything started from now on arrives as an event.
    let mut table = ProcessTable::load();
    info!("process table loaded: {} processes", table.len());

    let metrics = Arc::new(Metrics::default());
    metrics.ring_capacity.store(RINGBUF_BYTES.into(), Relaxed);
    let (stream, _) = broadcast::channel(4096);
    let mut out = Output::new(args.log_file.as_deref(), stream.clone())?;
    let clock = Clock::new()?;

    let listener = TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("listening on {}", args.listen))?;
    let dashboard = args
        .dashboard_dir
        .is_dir()
        .then(|| args.dashboard_dir.clone());
    if dashboard.is_none() {
        info!(
            "no dashboard at {} (build it with `npm run build` in dashboard/)",
            args.dashboard_dir.display()
        );
    }
    let state = AppState {
        metrics: metrics.clone(),
        stream,
    };
    tokio::spawn(server::serve(listener, state, dashboard));
    info!(
        "ironsight running: dashboard at http://{0}/, metrics at http://{0}/metrics, stream at ws://{0}/ws",
        args.listen
    );

    let ctrl_c = signal::ctrl_c();
    tokio::pin!(ctrl_c);
    // The kernel only wakes us once 64 KiB are waiting (see WAKEUP_BYTES in agent-ebpf);
    // this timer picks up quieter traffic, so an event waits at most 20 ms.
    let mut drain = tokio::time::interval(Duration::from_millis(20));
    let mut every_second = tokio::time::interval(Duration::from_secs(1));
    let mut rules_check = tokio::time::interval(Duration::from_secs(2));
    let mut sweep = tokio::time::interval(Duration::from_secs(30));
    let mut last_counts = [0u64; 4];
    loop {
        tokio::select! {
            res = &mut ctrl_c => { res?; break; }
            guard = ring.readable_mut() => guard?.clear_ready(),
            _ = drain.tick() => {}
            _ = every_second.tick() => {
                for (i, last) in last_counts.iter_mut().enumerate() {
                    let now = metrics.events[i].load(Relaxed);
                    metrics.events_per_sec[i].store(now - *last, Relaxed);
                    *last = now;
                }
                let dropped: u64 = kernel_stats.get(&stats::DROPPED, 0)?.iter().sum();
                let backlog = kernel_stats.get(&stats::BACKLOG, 0)?.iter().copied().max().unwrap_or(0);
                if dropped > metrics.dropped.swap(dropped, Relaxed) {
                    warn!("ring buffer full: {dropped} events dropped so far");
                }
                metrics.ring_backlog.store(backlog, Relaxed);
                metrics.processes.store(table.len() as u64, Relaxed);
                metrics.rules.store(rules.len() as u64, Relaxed);
            }
            _ = rules_check.tick() => match rules.reload_if_changed() {
                Some(Ok(n)) => info!("reloaded {n} rules from {}", args.rules.display()),
                Some(Err(e)) => error!("keeping previous rules, reload failed: {e:#}"),
                None => {}
            },
            _ = sweep.tick() => {
                let removed = table.sweep();
                debug!("process table: {} processes, {removed} swept", table.len());
            }
        }
        // Whatever woke us, handle everything that is waiting in the ring buffer.
        while let Some(item) = ring.get_mut().next() {
            let Some(event) = event::parse(&item) else {
                continue;
            };
            metrics.events[event.detail.index()].fetch_add(1, Relaxed);
            // With --no-kernel-filter, apply the kernel's path filter here instead.
            if let Detail::Open { file } = &event.detail
                && args.no_kernel_filter
                && !sensitive(&file.path)
            {
                continue;
            }
            let mut record = table.record(event);
            record.time = clock.time(record.ts_ns);
            out.emit(&record)?;
            for alert in rules.evaluate(&record) {
                let p = &alert.event.process;
                let what = if p.cmdline.is_empty() {
                    &p.name
                } else {
                    &p.cmdline
                };
                warn!(
                    "ALERT [{}] {}: {what} (pid {})",
                    alert.severity.as_str(),
                    alert.rule,
                    p.pid
                );
                metrics.alert(&alert.rule, alert.severity);
                out.emit(&alert)?;
            }
        }
        out.flush()?;
    }
    out.flush()?;
    info!("exiting");
    Ok(())
}

/// The same matcher the kernel uses (shared from agent-common).
fn sensitive(path: &str) -> bool {
    let mut buf = [0u8; FILENAME_LEN];
    let n = path.len().min(FILENAME_LEN - 1);
    buf[..n].copy_from_slice(&path.as_bytes()[..n]);
    is_sensitive_path(&buf, n)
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

// Keep Detail::KINDS and the metrics arrays the same length.
const _: () = assert!(Detail::KINDS.len() == 4);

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
