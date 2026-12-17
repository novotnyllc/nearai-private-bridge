#!/usr/bin/env bash
# Offline check of live-run.sh with a stand-in setup-linux.sh. Run as root with CAP_NET_ADMIN in a fresh,
# loopback-only disposable guest whose name is passed in RUN_MARKER:
#   RUN_MARKER=<guest name> bash test/isolation/live-run.test.sh
# Refuses to start if any path or table it uses already exists, and removes only what it created.
set -euo pipefail
die() { echo "LIVE_RUN_TEST_FAIL: $*" >&2; exit 1; }
[[ -n "${RUN_MARKER:-}" && "$(hostname)" == "$RUN_MARKER" && "$(id -u)" == 0 ]] || die "needs root in the guest named by RUN_MARKER"
[[ "$(ls /sys/class/net)" == lo ]] || die "guest is not loopback-only"
paths=(/tmp/live-run /run/live-run.pid /run/live-ready /run/live-stop.status /run/live-stop.waiter /run/live-stop.ack /tmp/stub-stopped)
for p in "${paths[@]}"; do [[ ! -e "$p" ]] || die "$p already exists"; done
for tb in egress client; do ! /usr/sbin/nft list table inet "$tb" >/dev/null 2>&1 || die "nft table $tb already exists"; done
src=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d); made_egress=0
cleanup() { rm -rf "$t" "${paths[@]}"; (( made_egress )) && /usr/sbin/nft delete table inet egress; /usr/sbin/nft list table inet client >/dev/null 2>&1 && /usr/sbin/nft delete table inet client; true; }
trap cleanup EXIT
cp "$src/live-run.sh" "$t/"
cat > "$t/setup-linux.sh" <<'STUB'
#!/usr/bin/env bash
d=$2
if [[ $1 == start ]]; then
  readlink /proc/self/fd/5 > "$d/fd5"; cat <&5 | sha256sum | cut -c1-64 > "$d/keysha"
  tr '\0' ' ' < /proc/self/cmdline > "$d/argv"; env > "$d/env"
  [[ -z "${STUB_SLOW:-}" ]] || sleep 1.5
  echo "SETUP_READY ocx=19437 bridge=28142"
else echo stopped > /tmp/stub-stopped; fi
STUB
chmod 755 "$t/"*
key=synthetic-key-not-real-0123456789abcdef
want=$(printf '%s' "$key" | sha256sum | cut -c1-64)
reset() { rm -rf "${paths[@]}"; }
expect70() { local rc=0; "$@" >/dev/null 2>&1 || rc=$?; [[ $rc == 70 ]] || die "expected 70, got $rc: $*"; }
expect70 sh -c "printf '%s\n' '$key' | bash '$t/live-run.sh'"   # no egress table yet
/usr/sbin/nft -f - <<'NFT'
table inet egress {
  chain out {
    type filter hook output priority 0; policy drop;
    oif "lo" accept
  }
}
NFT
expect70 sh -c "printf '%s\n' '$key' | bash '$t/live-run.sh'"   # policy without the verifier rule
/usr/sbin/nft delete table inet egress
/usr/sbin/nft -f - <<'NFT'
table inet egress {
  chain out {
    type filter hook output priority 0; policy drop;
    oif "lo" accept
    meta skuid 2001 ip daddr 192.0.2.1 tcp dport 443 ct state new counter name "verifier_pinned" accept
  }
  counter verifier_pinned {}
}
NFT
made_egress=1
reset; expect70 sh -c "printf 'short\n' | bash '$t/live-run.sh'"
reset; expect70 sh -c "printf '%s\n%s\n' '$key' extra | bash '$t/live-run.sh'"
reset; expect70 sh -c "printf '%s\n' 'bad key with spaces 0123456789' | bash '$t/live-run.sh'"
reset; expect70 sh -c "printf '%s\n' 'plus+slash/notbridgeformat0123456789' | bash '$t/live-run.sh'"
reset; expect70 sh -c "head -c 300 /dev/zero | tr '\0' a | bash '$t/live-run.sh'"
reset
printf '%s\n' "$key" | LIVE_HOLD_SECONDS=60 bash "$t/live-run.sh" > "$t/o" 2>&1 & p=$!
for _ in $(seq 50); do grep -q LIVE_READY "$t/o" 2>/dev/null && break; sleep 0.1; done
grep -qx "LIVE_READY guest=$RUN_MARKER ocx=19437 bridge=28142 stop: container exec $RUN_MARKER /opt/u0/harness/live-run.sh stop" "$t/o" || die "ready line"
[[ "$(stat -c '%a %u' /run/live-ready)" == "600 0" && "$(cat /run/live-ready)" == "$RUN_MARKER" ]] || die "ready marker"
[[ "$(cut -c1-6 /tmp/live-run/fd5)" == "pipe:[" ]] || die "fd 5 is not a pipe"
[[ "$(cat /tmp/live-run/keysha)" == "$want" ]] || die "key did not reach fd 5"
if grep -qF "$key" /tmp/live-run/argv /tmp/live-run/env "$t/o"; then die "key leaked into argv, env or output"; fi
/usr/sbin/nft list chain inet client out | grep -q 'meta skuid 1006 oif "lo" tcp dport 19437' || die "client allow rule"
/usr/sbin/nft list chain inet client out | grep -q 'meta skuid 1006 counter name "client_denied" drop' || die "client drop rule"
expect70 sh -c "printf '%s\n' '$key' | bash '$t/live-run.sh'"   # second start refused
read -r real_pid real_start < /run/live-run.pid
echo "1 $real_start" > /run/live-run.pid; expect70 bash "$t/live-run.sh" stop   # forged pid refused
echo "$real_pid $real_start" > /run/live-run.pid
out=$(bash "$t/live-run.sh" stop) || die "stop command failed"
[[ "$out" == "LIVE_STOP_DONE guest=$RUN_MARKER" ]] || die "stop output: $out"
wait $p || die "holder exit"
grep -qx "LIVE_STOPPED guest=$RUN_MARKER" "$t/o" || die "stopped line"
[[ -e /tmp/stub-stopped ]] || die "setup stop not called"
[[ ! -e /run/live-ready && ! -e /run/live-run.pid && ! -e /run/live-stop.status && ! -e /run/live-stop.waiter && ! -e /run/live-stop.ack ]] || die "markers left"
# Hold expiry with no stop command: the holder stops in order and exits promptly.
reset
started=$(date +%s)
printf '%s
' "$key" | LIVE_HOLD_SECONDS=1 bash "$t/live-run.sh" > "$t/o2" 2>&1 || die "expiry exit"
(( $(date +%s) - started < 6 )) || die "expiry took too long"
grep -qx "LIVE_STOPPED guest=$RUN_MARKER" "$t/o2" || die "expiry stopped line"
[[ ! -e /run/live-stop.status && ! -e /run/live-run.pid ]] || die "expiry markers left"
# Handshake order: the holder is still alive when the stop command prints its result.
reset
printf '%s
' "$key" | LIVE_HOLD_SECONDS=60 bash "$t/live-run.sh" > "$t/o3" 2>&1 & p=$!
for _ in $(seq 50); do grep -q LIVE_READY "$t/o3" 2>/dev/null && break; sleep 0.1; done
read -r hp hs < /run/live-run.pid
out=$(bash "$t/live-run.sh" stop; [[ -e /proc/$hp && "$(awk '{print $22}' /proc/$hp/stat 2>/dev/null)" == "$hs" ]] && echo HOLDER_ALIVE_AT_ACK) || die "stop 2"
grep -qx "LIVE_STOP_DONE guest=$RUN_MARKER" <<<"$out" || die "stop 2 output"
grep -qx HOLDER_ALIVE_AT_ACK <<<"$out" || die "holder exited before the stop command finished"
wait $p || die "holder 2 exit"
# SIGTERM during setup: stopped in order once setup returns, never marked ready, no client policy.
reset; /usr/sbin/nft delete table inet client  # added by the runs above in this test
printf '%s\n' "$key" | STUB_SLOW=1 LIVE_HOLD_SECONDS=60 bash "$t/live-run.sh" > "$t/o4" 2>&1 & p=$!
for _ in $(seq 50); do [[ -s /run/live-run.pid ]] && break; sleep 0.05; done
out=$(bash "$t/live-run.sh" stop) || die "stop during setup failed"
[[ "$out" == "LIVE_STOP_DONE guest=$RUN_MARKER" ]] || die "stop during setup output: $out"
wait $p || die "holder 3 exit"
if grep -q LIVE_READY "$t/o4"; then die "marked ready after a stop during setup"; fi
[[ -e /tmp/stub-stopped && ! -e /run/live-ready ]] || die "setup not stopped in order"
if /usr/sbin/nft list table inet client >/dev/null 2>&1; then die "client policy added after stop"; fi
echo LIVE_RUN_TEST_OK
