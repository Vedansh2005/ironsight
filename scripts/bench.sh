#!/usr/bin/env bash
# Benchmarks ironsight under synthetic load. Run as root on Linux after `cargo build --release`.
#
# For each workload it measures three setups: no agent (baseline), the agent with in-kernel
# filtering (the default) and the agent with --no-kernel-filter. Each is run REPEAT times and
# the median is reported: workload throughput, agent CPU and memory, events/s the agent
# received and events dropped in the kernel. Output is a Markdown table.
#
#   usage: sudo scripts/bench.sh [seconds per run, default 10]      (REPEAT=3 by default)
set -euo pipefail
cd "$(dirname "$0")/.."

DUR=${1:-10}
REPEAT=${REPEAT:-3}
BIN=./target/release/ironsight
PORT=9099
TICKS=$(getconf CLK_TCK)
CPUS=$(nproc)

[ "$(id -u)" = 0 ] || { echo "run as root: sudo $0" >&2; exit 1; }
[ -x "$BIN" ] || { echo "build first: cargo build --release" >&2; exit 1; }
command -v stress-ng >/dev/null || { echo "install stress-ng: sudo apt install stress-ng" >&2; exit 1; }

# Connection storm: 2 client processes open and immediately reset TCP connections to a local
# listener (SO_LINGER 0, so no TIME_WAIT and no port exhaustion). Prints connections/s.
STORM=$(mktemp /tmp/connect-storm.XXXXXX.py)
trap 'rm -f "$STORM"' EXIT
cat > "$STORM" <<'EOF'
import multiprocessing as mp, socket, struct, sys, threading, time
dur = float(sys.argv[1])
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0)); srv.listen(4096); port = srv.getsockname()[1]
def accept():
    while True:
        srv.accept()[0].close()
threading.Thread(target=accept, daemon=True).start()
def client(q):
    n, end = 0, time.time() + dur
    while time.time() < end:
        s = socket.create_connection(("127.0.0.1", port))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close(); n += 1
    q.put(n)
q = mp.Queue(); procs = [mp.Process(target=client, args=(q,)) for _ in range(2)]
for p in procs: p.start()
print(sum(q.get() for _ in procs) / dur)
EOF

# name|command printing ops/s. stress-ng's exec stressor refuses to run as root.
SN='--metrics-brief 2>&1 | awk '"'"'/metrc:/ && $5 ~ /^[0-9]+$/ { print $(NF-1) }'"'"' | tail -1'
WORKLOADS=(
  "exec (process churn)|runuser -u nobody -- stress-ng --exec 4 --timeout ${DUR}s $SN"
  "open (file opens)|stress-ng --open 4 --timeout ${DUR}s $SN"
  "connect (TCP churn)|python3 $STORM $DUR"
)

run_load() { (cd /tmp && bash -c "$1"); }

# Sum of a metric over all its label sets.
metric() {
  curl -sf "http://127.0.0.1:$PORT/metrics" | awk -v m="$1" '$1 == m || index($1, m "{") == 1 { s += $2 } END { print s + 0 }'
}
cpu_ticks() { awk '{ print $14 + $15 }' "/proc/$1/stat"; }
rss_kb() { awk '/^VmRSS/ { print $2 }' "/proc/$1/status"; }
median() { sort -g | awk '{ v[NR] = $1 } END { print v[int((NR + 1) / 2)] }'; }

start_agent() {
  "$BIN" --listen "127.0.0.1:$PORT" "$@" >/dev/null 2>/tmp/ironsight-bench.log &
  AGENT=$!
  for _ in $(seq 100); do curl -sf "http://127.0.0.1:$PORT/metrics" >/dev/null && return; sleep 0.1; done
  echo "agent did not start, see /tmp/ironsight-bench.log" >&2; exit 1
}
stop_agent() { kill -INT "$AGENT"; wait "$AGENT" || true; }

# One measured run with the agent already started; prints "ops cpu% rss_kb events/s dropped".
measure() {
  local ev0 dr0 t0 ops ev1 dr1 t1
  ev0=$(metric ironsight_events_total); dr0=$(metric ironsight_events_dropped_total); t0=$(cpu_ticks "$AGENT")
  ops=$(run_load "$1")
  sleep 2 # let the agent drain the ring buffer and refresh its metrics
  ev1=$(metric ironsight_events_total); dr1=$(metric ironsight_events_dropped_total); t1=$(cpu_ticks "$AGENT")
  echo "$ops $(awk -v d="$((t1 - t0))" -v hz="$TICKS" -v s="$DUR" 'BEGIN { printf "%.1f", 100 * d / hz / s }') $(rss_kb "$AGENT") $(( (ev1 - ev0) / DUR )) $((dr1 - dr0))"
}

col() { awk -v c="$1" '{ print $c }'; }

echo "Environment: $(uname -r), $CPUS CPUs, stress-ng $(stress-ng --version | cut -d' ' -f3), ${DUR}s per run, median of $REPEAT runs after one warm-up run"
echo
echo "| Workload | Agent | Workload ops/s | Slowdown | Agent CPU (% of 1 core) | Agent RSS (MB) | Events/s received | Dropped (total) |"
echo "|---|---|---:|---:|---:|---:|---:|---:|"
for w in "${WORKLOADS[@]}"; do
  name=${w%%|*}; cmd=${w#*|}
  run_load "$cmd" > /dev/null # warm-up: caches, page tables, first-run costs
  base=$(for _ in $(seq "$REPEAT"); do run_load "$cmd"; done | median)
  printf '| %s | none | %.0f | | | | | |\n' "$name" "$base"
  for mode in "in-kernel filter" "--no-kernel-filter"; do
    if [ "$mode" = "--no-kernel-filter" ]; then start_agent --no-kernel-filter; else start_agent; fi
    runs=$(for _ in $(seq "$REPEAT"); do measure "$cmd"; done)
    ops=$(col 1 <<< "$runs" | median)
    printf '| %s | %s | %.0f | %s | %s | %s | %s | %s |\n' "$name" "$mode" "$ops" \
      "$(awk -v b="$base" -v o="$ops" 'BEGIN { printf "%.1f%%", 100 * (b - o) / b }')" \
      "$(col 2 <<< "$runs" | median)" \
      "$(awk '{ printf "%.1f", $1 / 1024 }' <<< "$(col 3 <<< "$runs" | sort -g | tail -1)")" \
      "$(col 4 <<< "$runs" | median)" \
      "$(col 5 <<< "$runs" | awk '{ s += $1 } END { print s }')"
    stop_agent
  done
done

# Peak: how many events per second the agent takes in when every file open on all CPUs is
# sent to it (no kernel filter), and whether any are dropped.
start_agent --no-kernel-filter
read -r _ cpu rss evs dropped <<< "$(measure "stress-ng --open $CPUS --timeout ${DUR}s $SN")"
stop_agent
echo
echo "Peak intake (open storm on all $CPUS CPUs, no kernel filter): $evs events/s received, $dropped dropped, agent CPU $cpu% of one core, RSS $(( rss / 1024 )) MB."

# Kernel-side cost: the kernel's own per-program run time (bpf_stats), if bpftool works here.
# Ubuntu's /usr/sbin/bpftool is a wrapper that refuses kernels it has no package for, so also
# try the real binaries it wraps.
BPFTOOL=
for b in $(command -v bpftool) /usr/lib/linux-tools-*/bpftool; do
  if [ -x "$b" ] && "$b" prog show > /dev/null 2>&1; then BPFTOOL=$b; break; fi
done
if [ -n "$BPFTOOL" ]; then
  sysctl -qw kernel.bpf_stats_enabled=1
  start_agent
  for w in "${WORKLOADS[@]}"; do run_load "${w#*|}" > /dev/null; done
  echo
  echo "| eBPF program | Invocations | Average cost per invocation |"
  echo "|---|---:|---:|"
  "$BPFTOOL" prog show --json | python3 -c '
import json, sys
for p in json.load(sys.stdin):
    if p.get("type") == "tracepoint" and p.get("run_cnt"):
        print("| {} | {:,} | {:.0f} ns |".format(p["name"], p["run_cnt"], p["run_time_ns"] / p["run_cnt"]))'
  stop_agent
  sysctl -qw kernel.bpf_stats_enabled=0
else
  echo; echo "(bpftool not found: skipping per-program kernel cost)"
fi
