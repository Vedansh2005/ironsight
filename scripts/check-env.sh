#!/usr/bin/env bash
# Checks that this Linux machine can build and run ironsight.
# Prints OK/MISSING per item and the exact command to fix anything missing.
set -u
fail=0
# rustup and cargo-installed tools live here; shells opened before installing don't have it yet.
PATH="$HOME/.cargo/bin:$PATH"
ok()   { printf '  OK       %s\n' "$1"; }
miss() { printf '  MISSING  %s\n           fix: %s\n' "$1" "$2"; fail=1; }

echo "ironsight environment check"

# Kernel >= 5.8 (BPF ring buffer).
kver=$(uname -r)
major=${kver%%.*}; rest=${kver#*.}; minor=${rest%%.*}
if [ "$major" -gt 5 ] || { [ "$major" -eq 5 ] && [ "$minor" -ge 8 ]; }; then
  ok "kernel $kver (>= 5.8)"
else
  miss "kernel $kver is older than 5.8" "upgrade the kernel (ring buffer needs 5.8+)"
fi

# BTF lets one compiled eBPF object run on many kernels (CO-RE).
if [ -r /sys/kernel/btf/vmlinux ]; then ok "BTF (/sys/kernel/btf/vmlinux)"
else miss "BTF" "use a distro kernel built with CONFIG_DEBUG_INFO_BTF=y (Ubuntu 20.10+, Fedora 31+)"; fi

# Tracepoint we attach to in Phase 0/1.
tp=/sys/kernel/tracing/events/sched/sched_process_exec
[ -d /sys/kernel/debug/tracing ] && [ ! -d "$tp" ] && tp=/sys/kernel/debug/tracing/events/sched/sched_process_exec
if sudo test -d "$tp"; then ok "tracepoint sched:sched_process_exec"
else miss "tracepoint sched:sched_process_exec" "sudo mount -t tracefs nodev /sys/kernel/tracing"; fi

command -v cc >/dev/null && command -v pkg-config >/dev/null && ok "C toolchain + pkg-config" \
  || miss "C toolchain / pkg-config" "sudo apt install -y build-essential pkg-config"

if command -v rustup >/dev/null; then
  ok "rustup"
  rustup toolchain list | grep -q '^stable' && ok "rust stable" \
    || miss "rust stable" "rustup toolchain install stable"
  if rustup toolchain list | grep -q '^nightly'; then
    ok "rust nightly"
    rustup component list --toolchain nightly --installed | grep -q '^rust-src' && ok "nightly rust-src" \
      || miss "nightly rust-src" "rustup component add rust-src --toolchain nightly"
  else
    miss "rust nightly + rust-src" "rustup toolchain install nightly --component rust-src"
  fi
else
  miss "rustup" "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y && . \"\$HOME/.cargo/env\""
fi

command -v bpf-linker >/dev/null && ok "bpf-linker" \
  || miss "bpf-linker" 'sudo apt install -y zstd && curl -fsSL https://github.com/aya-rs/bpf-linker/releases/latest/download/bpf-linker-$(uname -m)-unknown-linux-musl.tar.zst | tar --zstd -x -C ~/.cargo/bin'

command -v python3 >/dev/null && ok "python3 (demo and test scripts)" \
  || miss "python3 (demo and test scripts)" "sudo apt install -y python3"

if command -v node >/dev/null && [ "$(node -p 'process.versions.node.split(".")[0]')" -ge 20 ]; then
  ok "node $(node --version)"
else
  miss "node >= 20 (dashboard)" "curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash - && sudo apt install -y nodejs"
fi

echo
[ $fail -eq 0 ] && echo "All good." || echo "Fix the MISSING items above, then re-run."
exit $fail
