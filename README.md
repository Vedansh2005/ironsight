# ironsight

**A lightweight eBPF runtime security and observability agent for Linux, written in Rust.**

[![CI](https://github.com/Vedansh2005/ironsight/actions/workflows/ci.yml/badge.svg)](https://github.com/Vedansh2005/ironsight/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/Rust-2024-orange?logo=rust)
![eBPF](https://img.shields.io/badge/eBPF-Aya-blue)
![Linux](https://img.shields.io/badge/Linux-5.8%2B-yellow?logo=linux&logoColor=white)
![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-green)

ironsight runs small, verified programs **inside the Linux kernel** to watch what processes
do (what they run, which sensitive files they open, where they connect) and streams it to a
Rust agent that enriches each event with the process tree, user and container, checks it
against YAML detection rules, and raises alerts. Similar in spirit to
[Falco](https://falco.org/) and [Tetragon](https://tetragon.io/), built from scratch.

![ironsight dashboard: a reverse-shell alert with its process lineage](docs/dashboard.jpg)

## Features

- **Kernel-side capture** with six eBPF programs on stable tracepoints: process exec, exit
  and fork, opens of sensitive files (**filtered inside the kernel**), outbound TCP connections
  (IPv4/IPv6).
- **Enrichment:** executable, command line, user, container ID and the full ancestor chain for
  every event; PIDs correct inside containers and WSL2.
- **Detection rules** in YAML: validated on load, **hot-reloaded**, 8 starter rules (reverse
  shell, web-server shell, credential file access, SSH keys, binaries in `/tmp`, mining pools, ...).
- **Outputs:** JSON lines (stdout + file), Prometheus metrics, WebSocket stream, and a React
  **dashboard** with each alert's process lineage.
- **One binary for many kernels:** tracepoint layouts are read from the running kernel at startup.
- **Measured:** ~9 MB memory; in the kernel ~0.13 µs per syscall, ~0.65 µs per file open, ~0.5 µs per
  TCP state change; up to ~190 000 events/s intake ([benchmarks](docs/BENCHMARKS.md)).
- **Production basics:** TOML config, structured logs, graceful shutdown, Docker image,
  Kubernetes DaemonSet, CI that loads the real eBPF programs into the runner's kernel.

## Quick start

Needs Linux **5.8+ with BTF** (Ubuntu 22.04+, Debian 12, Fedora 36+; WSL2 works) and root.

```bash
# 1. Toolchain (Ubuntu/Debian)
sudo apt update && sudo apt install -y build-essential pkg-config git curl zstd python3
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y && . "$HOME/.cargo/env"
rustup toolchain install nightly --component rust-src
# Prebuilt bpf-linker (`cargo install bpf-linker` needs a matching system LLVM and usually fails)
curl -fsSL https://github.com/aya-rs/bpf-linker/releases/latest/download/bpf-linker-$(uname -m)-unknown-linux-musl.tar.zst | tar --zstd -x -C ~/.cargo/bin
# Node.js 20+ for the dashboard: https://nodejs.org or your package manager

# 2. Get the code and check the machine
git clone https://github.com/Vedansh2005/ironsight.git && cd ironsight
./scripts/check-env.sh                    # prints the exact fix for anything missing

# 3. Build and run
(cd dashboard && npm ci && npm run build) # once
cargo build --release
sudo ./target/release/ironsight           # dashboard at http://127.0.0.1:9090/
```

Then, in a second terminal, run the safe demo attack (everything stays on localhost):

```bash
sudo scripts/demo-attack.sh
```

It runs a reverse shell to a local "attacker", a fake web server spawning a shell, a binary
from `/tmp`, a read of `/etc/shadow` and a mining-pool connection attempt. Each one appears as
an alert on stdout, in the agent's log and on the dashboard.

## How it works

```mermaid
flowchart TB
    P["processes<br/>fork, execve, exit, openat, connect"]
    subgraph kernel["Linux kernel: eBPF programs and maps"]
        TP["6 tracepoint programs<br/>filter + package events"]
        M[("PARENTS, CONNECTING,<br/>SCRATCH, STATS maps")]
        RB[("EVENTS<br/>ring buffer")]
    end
    A["ironsight agent (Rust + tokio)<br/>decode → process table → rules"]
    O["JSON lines · Prometheus /metrics<br/>WebSocket /ws → dashboard"]
    P --> TP
    TP <--> M
    TP -- "only interesting events" --> RB
    RB --> A --> O
```

1. At startup the agent reads this kernel's tracepoint layouts, patches the offsets into the
   embedded eBPF object and loads it; the kernel **verifier** proves the programs safe.
2. The programs fire on process, file and network activity, drop what isn't interesting
   **inside the kernel**, and write the rest straight into a shared **ring buffer**.
3. The agent drains the buffer, attaches process context (from its process table), checks
   the rules and sends events and alerts to every output.

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains every design decision and trade-off
(ring buffer vs perf buffer, in-kernel filtering, tracepoints vs kprobes, runtime offsets vs
CO-RE, two-step connection capture, PID namespaces, batched wakeups, why file opens use
`raw_syscalls`, verifier constraints).

## Events

```json
{"type":"open","file":{"path":"/etc/shadow","flags":0,"write":false},"time":"2026-12-21T14:01:59.078Z","ts_ns":41270062535,
 "process":{"pid":1523,"ppid":1173,"uid":0,"user":"root","name":"cat","exe":"/usr/bin/cat","cmdline":"cat /etc/shadow","container_id":null},
 "ancestors":[{"pid":1173,"name":"bash","exe":"/usr/bin/bash"},{"pid":1,"name":"systemd","exe":"/usr/lib/systemd/systemd"}]}
```

| Field | Meaning |
|-------|---------|
| `type` | `exec`, `exit`, `open` or `connect` |
| `time` / `ts_ns` | wall-clock time (UTC, RFC 3339) / nanoseconds since boot for exact ordering |
| `process` | `pid`, `ppid`, `uid`, `user`, `name` (max 15 chars), `exe`, `cmdline`, `container_id` |
| `ancestors` | parent, grandparent, … (up to 8), each `{pid, name, exe}` |
| `file` (open) | `path` as passed (may be relative), `flags` (`O_*` bits), `write` |
| `net` (connect) | `saddr`, `sport`, `daddr`, `dport`, `established` (`false` = attempt failed) |

File opens are reported only for `/etc/shadow`, `/etc/gshadow`, `/etc/passwd`, `/etc/sudoers*`
and paths containing `/.ssh/` (filtered in the kernel). PIDs are as seen from the agent's PID
namespace, so they match `ps` wherever it runs.

## Detection rules

Rules live in [`rules/default.yaml`](rules/default.yaml). A rule fires when the event type
matches and **every** condition holds:

```yaml
- name: shell_spawned_by_web_server
  description: A web server started a shell. Typical of a web shell or remote code execution.
  severity: high            # low | medium | high | critical
  event: exec               # exec | exit | open | connect
  match:
    - field: process.name
      in: [sh, bash, dash, zsh, ksh, ash]
    - field: parent.name
      in: [nginx, apache2, httpd, node, php-fpm]
```

- **Operators** (each takes a list): `in`, `not_in`, `starts_with`, `contains`.
- **Fields:** `process.{name,exe,cmdline,user,uid,container_id}`, `parent.{name,exe}`,
  `ancestors.{name,exe}` (true if *any* ancestor matches), `file.{path,write}`,
  `net.{daddr,dport,established}`.
- **Validated on load** (unknown fields/operators, duplicates, fields not on the event type)
  and **hot-reloaded** every 2 s; a broken edit is logged and the previous rules stay active.

| Starter rule | Fires on |
|--------------|----------|
| `shell_spawned_by_web_server` | a shell whose parent is nginx, apache, httpd, node or php-fpm |
| `reverse_shell` | a shell making an outbound TCP connection |
| `netcat_connection` | nc / ncat / netcat / socat making an outbound connection |
| `shadow_file_read` | `/etc/shadow` or `/etc/gshadow` opened by anything but login/account tools |
| `account_file_modified` | `/etc/passwd`, `/etc/shadow` or `/etc/sudoers*` opened for writing outside admin tools |
| `ssh_key_access` | a file under `.ssh/` opened by anything but ssh tools |
| `exec_from_tmp` | a program run from `/tmp`, `/var/tmp` or `/dev/shm` |
| `crypto_miner_port` | a connection to a common mining-pool (stratum) port |

Tuning note: on a developer machine `shell_spawned_by_web_server` also fires when `npm` (a
`node` process) runs package scripts; remove `node` from its list there.

## Outputs

- **JSON lines** on stdout and, with `--log-file`, appended to a file: every event, plus
  `{"type":"alert","rule":...,"severity":...,"event":{...}}` lines.
- **Dashboard** at `http://127.0.0.1:9090/`: alerts with severity, the selected alert's
  process lineage, events/sec for the last minute, and a filterable live feed.
- **WebSocket** `ws://127.0.0.1:9090/ws`: the same JSON lines, live (slow clients skip
  messages rather than slowing the agent).
- **Prometheus** `http://127.0.0.1:9090/metrics`:

| Metric | Meaning |
|--------|---------|
| `ironsight_events_total{type}`, `ironsight_events_per_second{type}` | events received |
| `ironsight_events_dropped_total` | events lost **in the kernel** because the ring buffer was full |
| `ironsight_ringbuf_backlog_bytes`, `ironsight_ringbuf_capacity_bytes` | ring-buffer usage |
| `ironsight_open_paths_unreadable_total` | file opens whose path couldn't be read from the calling process |
| `ironsight_alerts_total{rule,severity}` | alerts raised |
| `ironsight_processes`, `ironsight_rules_loaded` | process-table size, active rules |

The agent's own log (startup, alerts, rule reloads) goes to stderr as text or JSON.

## Configuration

Command-line flags override a TOML file ([`deploy/ironsight.toml`](deploy/ironsight.toml)
shows every key), which overrides the defaults:

```console
$ ironsight --help
  -c, --config <CONFIG>            TOML config file. Flags given here override its values
      --rules <RULES>              Detection rules file (YAML), reloaded when it changes [default: rules/default.yaml]
      --log-file <LOG_FILE>        Also append every event and alert as JSON lines to this file
      --listen <LISTEN>            Address for the dashboard, /metrics and /ws [default: 127.0.0.1:9090]
      --dashboard-dir <DASHBOARD_DIR>  Built dashboard to serve at / [default: dashboard/dist]
      --no-kernel-filter           Filter file opens in userspace instead of the kernel (for benchmarking)
      --log-format <LOG_FORMAT>    Format of the agent's own log on stderr [default: text] (text, json)
```

`RUST_LOG=debug` adds detail (e.g. the tracepoint offsets found). On SIGINT or SIGTERM the
agent handles what is left in the ring buffer, flushes its outputs and detaches its programs.

## Deployment

**Docker**

```bash
docker build -t ironsight .
docker run --rm --privileged --pid=host \
  -v /sys/kernel/tracing:/sys/kernel/tracing:ro -v /etc/passwd:/etc/passwd:ro \
  -p 127.0.0.1:9090:9090 ironsight
```

`--privileged` lets it load eBPF programs, `--pid=host` lets it see every process on the host,
tracefs provides the tracepoint layouts, and the host's `/etc/passwd` turns user IDs into names.

**Kubernetes:** [`deploy/kubernetes/daemonset.yaml`](deploy/kubernetes/daemonset.yaml) runs
one agent per node (hostPID, privileged), with config and rules in a ConfigMap (edits are
hot-reloaded) and Prometheus scrape annotations. Push the image to your registry and set it
in the manifest first.

## Performance

Measured with [`scripts/bench.sh`](scripts/bench.sh) on a 12-vCPU WSL2 VM; method, full
tables and charts in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| | |
|---|---|
| Agent memory | ~9 MB RSS |
| Kernel cost per call | any syscall ~0.13 µs (opens are found via `raw_syscalls`), file open 0.65 µs (incl. path filter), TCP state change 0.51 µs, exec 6.2 µs |
| In-kernel filtering, open storm | agent CPU 1.6 % vs 11 % of a core without it |
| In-kernel filtering, process churn | 0 events dropped vs 208 421 without it |
| Peak intake (no filter, 12 CPUs) | ~190 000 events/s at ~24 % of a core |

Benchmarking also found that waking the agent for every event made a TCP connection storm
~45 % slower; batching ring-buffer wakeups cut the connect hook from 2.6 µs to 0.5 µs per call.

## Testing

| What | How |
|------|-----|
| Unit tests | event decoding and struct layout, tracepoint-format parsing (5.15 and 6.18 layouts), path filter, process table, container IDs, config precedence, metrics format, timestamps |
| Property-based tests | rule matcher and parser ([proptest](https://github.com/proptest-rs/proptest)) |
| Integration test | [`scripts/integration-test.sh`](scripts/integration-test.sh): loads the real programs, runs the demo attack, checks events, all expected alerts, metrics, the WebSocket and clean shutdown |
| CI | [GitHub Actions](.github/workflows/ci.yml): fmt, clippy `-D warnings`, tests, release build, the integration test **on the runner's kernel**, dashboard lint + build |

```bash
cargo fmt --all --check && cargo clippy --release --all-targets -- -D warnings
cargo test --release
sudo scripts/integration-test.sh
```

## Project layout

```
ironsight/
├── agent-ebpf/src/main.rs      kernel side: 6 tracepoint programs and their maps
├── agent-common/src/lib.rs     #[repr(C)] event types and the path filter, shared by both sides
├── agent/src/
│   ├── main.rs                 load + attach, main loop, graceful shutdown
│   ├── event.rs                safe decoding of kernel events; output types
│   ├── proc_table.rs           process table: exe, cmdline, user, container, ancestors
│   ├── rules.rs                YAML rules: parse, validate, match, hot reload
│   ├── output.rs               JSON lines, wall-clock time
│   ├── metrics.rs, server.rs   Prometheus text, HTTP + WebSocket + dashboard
│   └── config.rs               CLI flags + TOML
├── dashboard/                  React + TypeScript + Vite
├── rules/default.yaml          starter detection rules
├── deploy/                     container config, Kubernetes DaemonSet
├── scripts/                    check-env, demo-attack, integration-test, bench
├── docs/                       ARCHITECTURE.md, BENCHMARKS.md
└── Dockerfile, .github/workflows/ci.yml
```

## Development

- **Edit anywhere, run on Linux.** `.gitattributes` forces LF line endings, so files edited on
  Windows still work after `git pull` on Linux.
- **WSL2:** `wsl --install -d Ubuntu-24.04`, then follow the Quick start inside it (clone into
  `~/`, not `/mnt/c`). Open the dashboard from Windows at `http://localhost:9090/`.
- **Dashboard with hot reload:** `cd dashboard && npm run dev` (http://localhost:5173, proxies
  `/ws` and `/metrics` to the running agent).
- **See what is loaded:** `sudo bpftool prog show | grep -A3 sched_process`,
  `sudo bpftool map show | grep -A1 EVENTS`.

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `could not find llvm-config` installing bpf-linker | use the prebuilt download from the Quick start |
| `Operation not permitted` at startup | run as root (`sudo`) |
| `tracefs format for … not found` | `sudo mount -t tracefs nodev /sys/kernel/tracing` |
| build errors about `rust-src` / `core` | `rustup toolchain install nightly --component rust-src` |
| `no dashboard found` in the log | `cd dashboard && npm ci && npm run build` |
| `ironsight_events_dropped_total` rising | the agent can't keep up; keep in-kernel filtering on (it is by default) |

## Roadmap

- [x] **Phase 0:** workspace, toolchain check
- [x] **Phase 1:** process exec events with parent PID, through a ring buffer, as JSON
- [x] **Phase 2:** sensitive file opens (filtered in-kernel) and outbound TCP connections
- [x] **Phase 3:** enrichment: process tree, user, command line, container ID
- [x] **Phase 4:** YAML detection rules with hot reload and property-based tests
- [x] **Phase 5:** JSON-lines log, Prometheus metrics, WebSocket stream
- [x] **Phase 6:** React dashboard: live feed, alerts, process lineage, events/sec chart
- [x] **Phase 7:** benchmarks, and batched ring-buffer wakeups
- [x] **Phase 8:** config, graceful shutdown, structured logs, Docker, Kubernetes, CI, docs, demo attack

Possible next steps: argv captured in the kernel (no `/proc` race for very short processes),
UDP and Unix-socket events, `openat2`, and LSM hooks to *block* actions, not just report them.

## License

Userspace code: [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
eBPF code: [MIT](LICENSE-MIT) or [GPL-2.0](LICENSE-GPL2), at your option. The kernel
requires a GPL-compatible license for most BPF helpers.
