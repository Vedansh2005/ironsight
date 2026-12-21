# Benchmarks

How much does ironsight cost the machine it watches, how much can it take in, and what does
filtering inside the kernel buy? All numbers below come from [`scripts/bench.sh`](../scripts/bench.sh),
which you can run yourself (see [Reproduce](#reproduce)).

## Setup

| | |
|---|---|
| Machine | 12 vCPUs, 8 GB RAM, WSL2 (Hyper-V VM) on a Windows laptop |
| Kernel | 6.18.58.1-microsoft-standard-WSL2 |
| Load generators | stress-ng 0.17.06 (`--exec 4` as user nobody, `--open 4`), and a Python TCP connection storm (2 clients connecting to and resetting a local listener) |
| Method | each setup runs 10 s, median of 3 runs after a warm-up run; agent stdout to `/dev/null` |
| Setups | no agent, agent with in-kernel filtering (default), agent with `--no-kernel-filter` |

## Results

| Workload | Agent | Workload ops/s | Agent CPU (% of 1 core) | Agent RSS (MB) | Events/s received | Dropped |
|---|---|---:|---:|---:|---:|---:|
| exec (process churn) | none | 1 295 | | | | |
| exec (process churn) | in-kernel filter | 945 | 10.4 | 8.9 | 2 407 | **0** |
| exec (process churn) | `--no-kernel-filter` | 1 404 | 19.6 | 9.6 | 32 223 | **184 499** |
| open (file opens) | none | 80 626 | | | | |
| open (file opens) | in-kernel filter | 92 211 | **1.6** | 8.8 | 3 | 0 |
| open (file opens) | `--no-kernel-filter` | 91 629 | **11.0** | 8.9 | 130 962 | 0 |
| connect (TCP churn) | none | 41 493 | | | | |
| connect (TCP churn) | in-kernel filter | 36 546 | 13.9 | 8.9 | 36 548 | 0 |
| connect (TCP churn) | `--no-kernel-filter` | 37 344 | 14.7 | 8.8 | 37 383 | 0 |

> **About the "workload ops/s" column:** on this VM identical runs of the same workload vary
> by 15–30 % (the open baseline even came out *below* both agent runs), so differences in that
> column are mostly noise, not overhead. The agent-side columns are stable across runs. The
> overhead estimates below therefore use the kernel's own accounting of time spent in each
> eBPF program instead.

### Kernel-side cost per program call

Measured with the kernel's BPF statistics (`sysctl kernel.bpf_stats_enabled=1`, then
`bpftool prog show`), across all three workloads with in-kernel filtering on:

| eBPF program | Calls | Average cost per call |
|---|---:|---:|
| `sched_process_fork` | 19 955 | 3.9 µs |
| `sched_process_exit` | 19 952 | 6.1 µs |
| `sched_process_exec` | 10 229 | 6.3 µs |
| `sys_enter_openat` (includes the path filter) | 1 829 471 | 0.65 µs |
| `inet_sock_set_state` | 2 128 491 | 0.51 µs |

What that means per operation:

| Operation | Kernel time added | At the measured rate |
|---|---|---|
| process start (fork + exec + exit) | ~16 µs | ~1 300 processes/s → ~2 % of one CPU |
| file open | ~0.65 µs | ~85 000 opens/s → ~5.5 % of one CPU, spread over 4 CPUs |
| TCP connection (~6 state changes across both ends) | ~3 µs | ~40 000 connections/s → ~12 % of one CPU, spread over the clients' CPUs |

For comparison, the userspace agent processes each event that reaches it in roughly 1–4 µs
(e.g. 14 % of a core for ~37 000 connect events/s, including enrichment, rule matching and
JSON output). Memory stays at about **9 MB** in every scenario.

### In-kernel filtering: on vs off

`--no-kernel-filter` sends every file open to userspace and applies the same matcher there,
so the output is identical; only where the work happens changes.

```mermaid
xychart-beta
    title "Agent CPU during the open storm (% of one core)"
    x-axis ["in-kernel filter", "no kernel filter"]
    y-axis "CPU %" 0 --> 12
    bar [1.6, 11.0]
```

```mermaid
xychart-beta
    title "Events dropped during process churn (10 s x 3 runs)"
    x-axis ["in-kernel filter", "no kernel filter"]
    y-axis "dropped events" 0 --> 200000
    bar [0, 184499]
```

- **Open storm:** 3 events/s cross into userspace instead of 131 000; agent CPU drops ~7×.
- **Process churn:** every new process opens its shared libraries. Without the filter those
  opens arrive in bursts from many CPUs at once and overflow the 256 KiB ring buffer:
  184 499 events lost, including real exec events. With the filter, nothing is lost.

### Peak intake

With no kernel filter and `stress-ng --open` on all 12 CPUs, the agent took in
**194 530 events/s** at 24 % of one core and 8 MB, while 139 566 more were dropped because the
ring buffer was full. That is the agent's ceiling on this machine. With the default filter,
the same load sends almost nothing to userspace.

## What benchmarking changed: batched wakeups

The first benchmark run showed the TCP connection storm running **~45 % slower** with the agent
attached, and the agent using 58 % of a core for only ~23 000 events/s. `bpf_stats` showed
the connect hook costing **2.6 µs per call**, mostly around the ring-buffer submit.

Cause: by default, a ring-buffer submit wakes the reader whenever it has caught up, and a fast
reader almost always has, so *every* event paid for an interrupt in the producing process and
a context switch in the agent. Fix: submit with `BPF_RB_NO_WAKEUP`, force a wakeup only once
64 KiB are waiting, and let the agent drain the buffer on a 20 ms timer as well.

| | Before | After |
|---|---:|---:|
| `inet_sock_set_state` cost per call | 2 644 ns | **511 ns** |
| TCP churn: agent CPU | 58.2 % | **13.9 %** |
| TCP churn: workload slowdown | ~45 % | **~10–12 %** |
| Open storm, no kernel filter: agent CPU | 54.1 % (97 557 events/s) | **11.0 %** (130 962 events/s) |
| Peak intake | 167 149 events/s at 37 % CPU | **194 530 events/s at 24 % CPU** |

Trade-off: on a quiet machine an event can wait up to 20 ms before the agent reads it.

## Reproduce

```bash
sudo apt install -y stress-ng linux-tools-generic   # bpftool is optional (kernel-cost table)
cargo build --release
sudo scripts/bench.sh          # 10 s per run, median of 3; REPEAT=5 sudo scripts/bench.sh 20 for more
```

## Caveats

- One machine, a VM: absolute numbers will differ on bare metal; ratios (filter on/off,
  before/after) are the meaningful part.
- `bpf_stats` itself adds a little time to every call it measures.
- The workloads are synthetic worst cases (thousands of operations per second per core);
  typical servers produce far fewer exec/open/connect events.
