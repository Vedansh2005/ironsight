mod config;
mod event;
mod metrics;
mod output;
mod proc_table;
mod rules;
mod server;

use std::{
    os::unix::fs::MetadataExt,
    sync::{Arc, atomic::Ordering::Relaxed},
    time::Duration,
};

use agent_common::{FILENAME_LEN, RINGBUF_BYTES, is_sensitive_path, off, stats};
use anyhow::Context as _;
use aya::{
    Ebpf, EbpfLoader,
    maps::{PerCpuArray, RingBuf},
    programs::TracePoint,
};
use tokio::{
    io::{Interest, unix::AsyncFd},
    net::TcpListener,
    signal::{
        self,
        unix::{SignalKind, signal},
    },
    sync::broadcast,
};
use tracing::{debug, error, info, warn};
use tracing_subscriber::EnvFilter;

use crate::{
    config::{Config, LogFormat},
    event::Detail,
    metrics::Metrics,
    output::{Clock, Output},
    proc_table::ProcessTable,
    rules::RuleSet,
    server::AppState,
};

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
    let config = Config::load()?;
    init_logging(config.log_format);
    raise_memlock_limit();

    let rules = RuleSet::load(&config.rules)?;
    info!(rules = rules.len(), path = %config.rules.display(), "loaded rules");

    let mut ebpf = load_ebpf(config.kernel_filter)?;
    let kernel_stats: PerCpuArray<_, u64> =
        PerCpuArray::try_from(ebpf.take_map("STATS").context("STATS map")?)?;
    let ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS map")?)?;
    // SAFETY: tokio needs the fd to stay open and unchanged while registered. The RingBuf owns
    // its fd and the AsyncFd owns the RingBuf, so they are dropped together.
    let mut ring = unsafe { AsyncFd::register_with_interest(ring, Interest::READABLE) }?;

    // Snapshot after attaching: anything started from now on arrives as an event.
    let table = ProcessTable::load();
    info!(processes = table.len(), "process table loaded");

    let metrics = Arc::new(Metrics::default());
    metrics.ring_capacity.store(RINGBUF_BYTES.into(), Relaxed);
    let (stream, _) = broadcast::channel(4096);
    let mut pipe = Pipeline {
        out: Output::new(config.log_file.as_deref(), stream.clone())?,
        clock: Clock::new()?,
        table,
        rules,
        metrics: metrics.clone(),
        kernel_filter: config.kernel_filter,
    };

    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("listening on {}", config.listen))?;
    let dashboard = config
        .dashboard_dir
        .is_dir()
        .then(|| config.dashboard_dir.clone());
    if dashboard.is_none() {
        info!(path = %config.dashboard_dir.display(), "no dashboard found (build it with `npm run build` in dashboard/)");
    }
    tokio::spawn(server::serve(
        listener,
        AppState {
            metrics: metrics.clone(),
            stream,
        },
        dashboard,
    ));
    info!(
        "ironsight running: dashboard http://{0}/  metrics http://{0}/metrics  stream ws://{0}/ws",
        config.listen
    );

    let ctrl_c = signal::ctrl_c();
    tokio::pin!(ctrl_c);
    let mut sigterm = signal(SignalKind::terminate())?;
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
            _ = sigterm.recv() => break,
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
                    warn!(dropped, "ring buffer full, events dropped");
                }
                metrics.ring_backlog.store(backlog, Relaxed);
                metrics.processes.store(pipe.table.len() as u64, Relaxed);
                metrics.rules.store(pipe.rules.len() as u64, Relaxed);
            }
            _ = rules_check.tick() => match pipe.rules.reload_if_changed() {
                Some(Ok(n)) => info!(rules = n, "reloaded rules"),
                Some(Err(e)) => error!("keeping previous rules, reload failed: {e:#}"),
                None => {}
            },
            _ = sweep.tick() => {
                let removed = pipe.table.sweep();
                debug!(processes = pipe.table.len(), removed, "process table swept");
            }
        }
        // Whatever woke us, handle everything that is waiting in the ring buffer.
        while let Some(item) = ring.get_mut().next() {
            pipe.handle(&item)?;
        }
        pipe.out.flush()?;
    }

    // Graceful shutdown: handle what is still in the ring buffer, flush every output, then
    // detach the eBPF programs from the kernel.
    info!("shutting down");
    while let Some(item) = ring.get_mut().next() {
        pipe.handle(&item)?;
    }
    pipe.out.flush()?;
    drop(ring);
    drop(ebpf);
    info!("stopped");
    Ok(())
}

/// Everything that turns one raw kernel event into output.
struct Pipeline {
    table: ProcessTable,
    rules: RuleSet,
    out: Output,
    metrics: Arc<Metrics>,
    clock: Clock,
    kernel_filter: bool,
}

impl Pipeline {
    fn handle(&mut self, bytes: &[u8]) -> anyhow::Result<()> {
        let Some(event) = event::parse(bytes) else {
            return Ok(());
        };
        self.metrics.events[event.detail.index()].fetch_add(1, Relaxed);
        // Without in-kernel filtering, apply the kernel's path filter here instead.
        if let Detail::Open { file } = &event.detail
            && !self.kernel_filter
            && !sensitive(&file.path)
        {
            return Ok(());
        }
        let mut record = self.table.record(event);
        record.time = self.clock.time(record.ts_ns);
        self.out.emit(&record)?;
        for alert in self.rules.evaluate(&record) {
            let p = &alert.event.process;
            let process = if p.cmdline.is_empty() {
                &p.name
            } else {
                &p.cmdline
            };
            warn!(rule = %alert.rule, severity = alert.severity.as_str(), pid = p.pid, %process, "alert");
            self.metrics.alert(&alert.rule, alert.severity);
            self.out.emit(&alert)?;
        }
        Ok(())
    }
}

fn init_logging(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let log = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false);
    match format {
        LogFormat::Text => log.init(),
        LogFormat::Json => log.json().init(),
    }
}

/// Kernels before 5.11 charge BPF maps against RLIMIT_MEMLOCK, which is tiny by default.
/// Newer kernels use memcg accounting, so failure here is harmless.
fn raise_memlock_limit() {
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: plain syscall wrapper; we pass a valid pointer to a stack value.
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!(ret, "removing the locked-memory limit failed");
    }
}

/// Loads the embedded eBPF object with this kernel's constants patched in, and attaches it.
fn load_ebpf(kernel_filter: bool) -> anyhow::Result<Ebpf> {
    // Tracepoint layouts change between kernels, so ask this kernel where each field is.
    let offsets = off::FIELDS
        .iter()
        .enumerate()
        .map(|(i, (category, event, field))| {
            match tracepoint_field_offset(category, event, field) {
                // Optional fields only exist on newer kernels; 0 tells the program "absent".
                Err(_) if off::OPTIONAL.contains(&i) => Ok(0),
                result => result,
            }
        })
        .collect::<anyhow::Result<Vec<u32>>>()?;
    debug!(?offsets, "tracepoint field offsets");
    // The kernel reports PIDs in this namespace, so they match what we read from /proc
    // (differs from global PIDs inside containers and WSL2).
    let pidns = std::fs::metadata("/proc/self/ns/pid").context("stat /proc/self/ns/pid")?;

    // The eBPF object is compiled by build.rs and embedded in this binary at compile time.
    let mut ebpf = EbpfLoader::new()
        .override_global("OFFSETS", &offsets[..], true)
        .override_global("PIDNS_DEV", &pidns.dev(), true)
        .override_global("PIDNS_INO", &pidns.ino(), true)
        .override_global("AGENT_PID", &std::process::id(), true)
        .override_global("FILTER_OPENS", &u32::from(kernel_filter), true)
        .load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/ironsight"
        )))?;

    for (category, name) in PROGRAMS {
        let program: &mut TracePoint = ebpf.program_mut(name).context(name)?.try_into()?;
        program.load().with_context(|| format!("loading {name}"))?;
        program.attach(category, name)?;
    }
    Ok(ebpf)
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
    // Linux 7.0 (GitHub's runners): the kernel also copies the path into the record.
    const OPENAT_7_0: &str = "\tfield:const char * filename;\toffset:24;\tsize:8;\tsigned:0;
\tfield:int flags;\toffset:32;\tsize:8;\tsigned:0;
\tfield:umode_t mode;\toffset:40;\tsize:8;\tsigned:0;
\tfield:__data_loc char[] __filename_val;\toffset:48;\tsize:4;\tsigned:0;";

    #[test]
    fn finds_offsets_on_old_and_new_kernels() {
        assert_eq!(field_offset(FORK_5_15, "child_pid"), Some(44));
        assert_eq!(field_offset(FORK_6_18, "child_pid"), Some(20));
        assert_eq!(field_offset(FORK_5_15, "parent_comm"), Some(8));
        assert_eq!(field_offset(FORK_6_18, "pid"), None); // no partial match on common_pid/parent_pid
        assert_eq!(field_offset(OPENAT, "filename"), Some(24)); // pointer type "const char *"
        assert_eq!(field_offset(OPENAT, "flags"), Some(32));
        assert_eq!(field_offset(OPENAT, "__filename_val"), None); // optional: absent before 7.0
        assert_eq!(field_offset(OPENAT_7_0, "__filename_val"), Some(48));
        assert_eq!(field_offset(OPENAT_7_0, "filename"), Some(24)); // not confused with __filename_val
    }

    #[test]
    fn userspace_filter_matches_kernel_filter() {
        assert!(sensitive("/etc/shadow"));
        assert!(sensitive("/home/a/.ssh/id_ed25519"));
        assert!(!sensitive("/etc/hostname"));
        assert!(!sensitive(&"x".repeat(1000))); // longer than the kernel buffer
    }
}
