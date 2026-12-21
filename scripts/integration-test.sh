#!/usr/bin/env bash
# End-to-end test: loads the real eBPF programs into this kernel, runs the demo attack and
# checks that the expected events, alerts, metrics and WebSocket stream all show up.
# Needs root, Linux 5.8+ with BTF, `cargo build --release`, python3 and curl. Used by CI.
#
#   usage: sudo scripts/integration-test.sh
set -euo pipefail
cd "$(dirname "$0")/.."

BIN=./target/release/ironsight
PORT=9098
OUT=$(mktemp -d)
trap 'kill -INT "$AGENT" 2>/dev/null || true; rm -rf "$OUT"' EXIT
fail() { echo "FAIL: $*" >&2; echo "--- agent log:" >&2; cat "$OUT/agent.log" >&2; exit 1; }

"$BIN" --listen "127.0.0.1:$PORT" --log-file "$OUT/events.jsonl" > "$OUT/stdout.jsonl" 2> "$OUT/agent.log" &
AGENT=$!
for _ in $(seq 100); do curl -sf "http://127.0.0.1:$PORT/metrics" > /dev/null && break; sleep 0.1; done
curl -sf "http://127.0.0.1:$PORT/metrics" > /dev/null || fail "agent did not start"
ws=$(curl -s -i --max-time 1 -H "Connection: Upgrade" -H "Upgrade: websocket" \
  -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
  "http://127.0.0.1:$PORT/ws" || true)
grep -q "101 Switching Protocols" <<< "$ws" || fail "WebSocket upgrade failed"

DEMO_PAUSE=0 scripts/demo-attack.sh > "$OUT/demo.log" 2>&1
sleep 2 # let the agent drain the ring buffer and refresh metrics

metrics=$(curl -sf "http://127.0.0.1:$PORT/metrics")
kill -INT "$AGENT"
wait "$AGENT" || fail "agent exited with an error"

events="$OUT/events.jsonl"
cmp -s "$events" "$OUT/stdout.jsonl" || fail "log file and stdout differ"
for t in exec exit open connect; do
  grep -q "\"type\":\"$t\"" "$events" || fail "no $t event"
done
for rule in reverse_shell shell_spawned_by_web_server exec_from_tmp shadow_file_read crypto_miner_port; do
  grep -q "\"rule\":\"$rule\"" "$events" || fail "alert $rule did not fire"
done
grep -q '"ancestors":\[{' "$events" || fail "no ancestor chain in events"
grep -q 'ironsight_alerts_total{rule="reverse_shell",severity="critical"}' <<< "$metrics" || fail "alert metric missing"
grep -q '^ironsight_events_dropped_total 0$' <<< "$metrics" || fail "events were dropped"
grep -q "stopped" "$OUT/agent.log" || fail "no graceful shutdown"
python3 -c 'import json,sys; [json.loads(l) for l in open(sys.argv[1])]' "$events" || fail "invalid JSON line"

echo "PASS: $(wc -l < "$events") events, $(grep -c '"type":"alert"' "$events") alerts"
