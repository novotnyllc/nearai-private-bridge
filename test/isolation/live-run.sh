#!/usr/bin/env bash
# Guest entry for the live candidate, run as root after egress.sh. Key: exactly one line on stdin.
# Starts setup-linux.sh with the key only on fd 5 as an anonymous pipe, limits the Codex client uid 1006 to
# OCX on loopback 19437, writes a root-only ready marker and holds until "live-run.sh stop", SIGTERM or
# LIVE_HOLD_SECONDS (default 900), then stops setup in order.
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
H=$(cd "$(dirname "$0")" && pwd)
PIDF=/run/live-run.pid READY=/run/live-ready DIR=/tmp/live-run STOPST=/run/live-stop.status
WAITF=/run/live-stop.waiter ACKF=/run/live-stop.ack
fail() { echo "LIVE_REFUSE: $*" >&2; exit 70; }
[[ "$(id -u)" == 0 && -n "${RUN_MARKER:-}" && "$(hostname)" == "$RUN_MARKER" ]] || fail "guest identity"
birth() { awk '{print $22}' "/proc/$1/stat"; }
if [[ "${1:-}" == stop ]]; then
  [[ -f "$PIDF" && "$(stat -c %u "$PIDF")" == 0 ]] || fail "not running"
  read -r pid start < "$PIDF"
  [[ "$pid" =~ ^[0-9]+$ && "$(stat -c %u "/proc/$pid" 2>/dev/null)" == 0 && "$(birth "$pid" 2>/dev/null)" == "$start" ]] || fail "pid file does not match a live root live-run"
  # Handshake: the holder waits (bounded) for our acknowledgement before it exits, so the guest
  # is not removed before this command has printed its result.
  (umask 077; echo "$$ $(birth $$)" > "$WAITF")
  kill -TERM "$pid"
  confirmed() { [[ -f "$STOPST" && "$(stat -c '%u %a' "$STOPST")" == "0 600" && "$(cat "$STOPST")" == ok ]]; }
  ok=0
  for _ in $(seq 300); do
    confirmed && { ok=1; break; }
    [[ -e "/proc/$pid" && "$(birth "$pid" 2>/dev/null)" == "$start" ]] || break
    sleep 0.2
  done
  (( ok )) || ! confirmed || ok=1
  (( ok )) || { rm -f "$WAITF"; fail "ordered stop not confirmed"; }
  echo "LIVE_STOP_DONE guest=$RUN_MARKER"
  (umask 077; echo ack > "$ACKF")
  exit 0
fi
[[ $# == 0 ]] || fail "usage"
[[ ! -e "$PIDF" && ! -e "$DIR" && ! -e "$STOPST" && ! -e "$WAITF" && ! -e "$ACKF" ]] || fail "already started"
# Captured whole: grep -q on a pipe can SIGPIPE nft and fail under pipefail.
rules=$(/usr/sbin/nft list chain inet egress out 2>/dev/null) || fail "egress proof missing: E1"
[[ "$rules" == *"policy drop;"* && "$rules" == *'counter name "verifier_pinned" accept'* ]] || fail "egress proof missing: E2"
[[ -z "$(pgrep -u 1006,2001,2002 || true)" ]] || fail "profile uids busy"
key=
IFS= read -r -n 257 key || true
if IFS= read -r -n 1 _; then key=; fail "more than one line of input"; fi
exec 0</dev/null
# Same format the bridge accepts.
[[ "$key" =~ ^[A-Za-z0-9_.=-]{24,256}$ ]] || { key=; fail "key format"; }
stop_req=0
trap 'stop_req=1' TERM INT  # a stop during setup is honoured, in order, as soon as setup returns
echo "$$ $(birth $$)" > "$PIDF"; chmod 600 "$PIDF"
mkdir -m 700 "$DIR"
# printf is a builtin, so the key is never in an argument list; process substitution gives fd 5 a pipe.
rc=0; out=$(bash "$H/setup-linux.sh" start "$DIR" 5< <(printf '%s' "$key")) || rc=$?
key=
echo "$out"
if (( rc != 0 )) || [[ "$out" != *"SETUP_READY ocx=19437 bridge=28142"* ]]; then
  bash "$H/setup-linux.sh" stop "$DIR" || true; rm -f "$PIDF"; fail "setup exit $rc"
fi
stopping=0
stop_live() {
  (( stopping )) && return; stopping=1; rm -f "$READY"
  if bash "$H/setup-linux.sh" stop "$DIR"; then st=ok; else st=failed; fi
  (umask 077; echo "$st" > "$STOPST"); rm -f "$PIDF"
  # A stop command that registered itself gets up to 10 s to acknowledge, then up to 5 s to exit.
  # With no waiter (hold expiry, SIGTERM from elsewhere) the holder exits at once.
  if [[ "$st" == ok && -f "$WAITF" && "$(stat -c %u "$WAITF")" == 0 ]]; then
    read -r wpid wstart < "$WAITF" || true
    if [[ "${wpid:-}" =~ ^[0-9]+$ && "$(birth "$wpid" 2>/dev/null)" == "${wstart:-}" ]]; then
      for _ in $(seq 50); do [[ -f "$ACKF" ]] && break; sleep 0.2; done
      for _ in $(seq 25); do [[ -e "/proc/$wpid" && "$(birth "$wpid" 2>/dev/null)" == "$wstart" ]] || break; sleep 0.2; done
    fi
  fi
  rm -f "$WAITF" "$ACKF" "$STOPST"
  [[ "$st" == ok ]] || fail "setup stop failed"
  echo "LIVE_STOPPED guest=$RUN_MARKER"; exit 0
}
trap stop_live TERM INT
(( stop_req == 0 )) || stop_live  # stopped before ready: no client policy, no ready marker
/usr/sbin/nft -f - <<'NFT' || { bash "$H/setup-linux.sh" stop "$DIR" || true; rm -f "$PIDF"; fail "client policy"; }
table inet client {
  counter client_ocx {}
  counter client_denied {}
  chain out {
    type filter hook output priority 1; policy accept;
    meta skuid 1006 oif "lo" tcp dport 19437 counter name client_ocx accept
    meta skuid 1006 counter name client_denied drop
  }
}
NFT
(umask 077; echo "$RUN_MARKER" > "$READY")
echo "LIVE_READY guest=$RUN_MARKER ocx=19437 bridge=28142 stop: container exec $RUN_MARKER /opt/u0/harness/live-run.sh stop"
sleep "${LIVE_HOLD_SECONDS:-900}" & wait $! || true
stop_live
