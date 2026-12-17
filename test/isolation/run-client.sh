#!/usr/bin/env bash
# Live client runner, guest-only. One ephemeral Codex 0.178.0 turn to the paired OCX on 127.0.0.1:19437.
# Prompt on stdin, answer on stdout. Nothing is kept: the Codex home holds plaintext and is removed on exit.
# Usage (guest root): run-client.sh --list [run dir]   prints the discovered model IDs, one per line
#                    run-client.sh [--model <id>] [run dir] < prompt
# <id> is an exact nearai/<owner>/<name>, an exact <owner>/<name> or a unique <name>. Without --model exactly one model must exist.
# Reads the setup-linux.sh contract: <dir>/marker and <dir>/ocx.id ("pid birth uid port"). live-run.sh restricts uid 1006 egress.
set -euo pipefail
fail() { echo "CLIENT_REFUSE: $*" >&2; exit 70; }
MODE=run SEL="" SEL_SET=""
while [[ $# -gt 0 ]]; do case "$1" in
  --list) [[ $MODE != list ]] || fail "repeated --list"; MODE=list; shift;;
  --model) [[ $# -ge 2 && -n "$2" ]] || fail "--model needs a nonempty value"; [[ -z "$SEL_SET" ]] || fail "repeated --model"; SEL=$2; SEL_SET=1; shift 2;;
  -*) fail "unknown option $1";;
  *) break;;
esac; done
[[ $MODE == list && -n "$SEL_SET" ]] && fail "--list takes no --model"
PORT=19437 OCX_UID=2002 CX_UID=1006 BR_UID=2001 BR_PORT=28142 R=${1:-/tmp/live-run}
CX=/opt/u4/p/node_modules/@openai/codex
MARK=$(cat "$R/marker" 2>/dev/null) && [[ -n "$MARK" ]] || fail "setup marker"
[[ "$(stat -c %u:%a /run/live-ready 2>/dev/null)" == 0:600 && "$(cat /run/live-ready)" == "$(hostname)" ]] || fail "live ready marker"
read -r BR_PID BR_START buid bport < "$R/bridge.id" || fail "setup bridge record"
[[ "$buid" == "$BR_UID" && "$bport" == "$BR_PORT" && "$(awk '{print $22}' "/proc/$BR_PID/stat" 2>/dev/null)" == "$BR_START" ]] || fail "bridge identity"
[[ "$(ss -Hltn "sport = :$BR_PORT" | awk '{print $4}' | sort -u)" == "127.0.0.1:$BR_PORT" ]] || fail "bridge not listening on loopback only"
nftc=$(/usr/sbin/nft list table inet client 2>/dev/null) || fail "client nft policy not active"
[[ "$nftc" == *"skuid $CX_UID"*"dport $PORT"*accept* && "$nftc" == *"skuid $CX_UID"*drop* ]] || fail "client nft policy lacks the OCX accept or the uid $CX_UID drop"
read -r OCX_PID OCX_START ouid oport < "$R/ocx.id" || fail "setup ocx record"
[[ "$ouid" == "$OCX_UID" && "$oport" == "$PORT" ]] || fail "setup record uid or port"
[[ "$OCX_PID" =~ ^[0-9]+$ && "$(awk '{print $22}' "/proc/$OCX_PID/stat" 2>/dev/null)" == "$OCX_START" ]] || fail "OCX pid or start time changed"
# Read the listener's sockets and environment as its own uid, so no ptrace capability is needed.
AS_OCX="setpriv --reuid=$OCX_UID --regid=$OCX_UID --clear-groups --no-new-privs"
[[ "$(jq -r .version "$CX/package.json" 2>/dev/null)" == 0.178.0 ]] || fail "codex package missing or wrong version"
[[ "$(jq -r '.packages["node_modules/@openai/codex-linux-arm64"].integrity' /opt/u4/p/package-lock.json)" == sha512-gWK0bE5DGVbjihSwp/gC60ihEdEx+Sdyth1mR8xojzFkLIjG24qP+5wKHPCm18/yYvudQKiey0z9KxC+ZsY5kQ== ]] || fail "codex integrity"
# The only listener on the port must be loopback, owned by the paired OCX pid, its uid and this run.
[[ "$(ss -Hltn "sport = :$PORT" | awk '{print $4}' | sort -u)" == "127.0.0.1:$PORT" ]] || fail "no loopback-only listener on $PORT"
[[ "$($AS_OCX ss -Hltnp "sport = :$PORT" | grep -o 'pid=[0-9]*' | sort -u | cut -d= -f2)" == "$OCX_PID" ]] || fail "listener is not OCX_PID"
grep -qP "^Uid:\t$OCX_UID\t" "/proc/$OCX_PID/status" || fail "listener uid is not $OCX_UID"
$AS_OCX cat "/proc/$OCX_PID/environ" | tr '\0' '\n' | grep -qx "NEARAI_MARKER=$MARK" || fail "listener not paired with this run"
# Discovery: one prompt-free GET to the paired OCX as the client uid, keeping only this profile's provider.
PROVIDER=nearai
ids=$(cd / && setpriv --reuid=$CX_UID --regid=$CX_UID --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all env -i PATH=/usr/local/bin:/usr/bin:/bin NO_PROXY=127.0.0.1,localhost \
  node -e 'fetch("http://127.0.0.1:"+process.argv[1]+"/v1/models").then(r=>r.ok?r.json():process.exit(3)).then(j=>{for(const m of j.data??[])if(typeof m.id==="string"&&m.id.startsWith(process.argv[2]+"/"))console.log(m.id)}).catch(()=>process.exit(3))' "$PORT" "$PROVIDER" | sort -u) || fail "model discovery failed"
[[ -n "$ids" ]] || fail "no $PROVIDER models discovered"
ok_id() { [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._:/-]*$ && "$1" != *..* ]]; }
while read -r i; do ok_id "$i" || fail "discovered model id has unexpected characters"; done <<<"$ids"
if [[ $MODE == list ]]; then printf '%s\n' "$ids"; exit 0; fi
# Exact provider-qualified ID, then exact upstream owner/name, then a unique basename. Never a fallback.
if [[ -n "$SEL_SET" ]]; then
  ok_id "$SEL" || fail "model selector has unexpected characters"
  if grep -qxF -- "$SEL" <<<"$ids"; then MODEL=$SEL
  elif grep -qxF -- "$PROVIDER/$SEL" <<<"$ids"; then MODEL=$PROVIDER/$SEL
  else m=$(while read -r i; do [[ "${i##*/}" == "$SEL" ]] && printf '%s\n' "$i"; done <<<"$ids"; true); [[ -n "$m" && "$(wc -l <<<"$m")" == 1 ]] || { printf '%s\n' "$ids" >&2; fail "model '$SEL' not found or ambiguous"; }; MODEL=$m; fi
else
  [[ "$(wc -l <<<"$ids")" == 1 ]] || { printf '%s\n' "$ids" >&2; fail "several models, pass --model"; }; MODEL=$ids
fi
H=$(mktemp -d /tmp/client.XXXXXX); trap 'rm -rf "$H"' EXIT
mkdir -m 700 "$H/home" "$H/home/.codex" "$H/work"
cat > "$H/home/.codex/config.toml" <<EOF
model = "$MODEL"
model_provider = "ocx"
check_for_update_on_startup = false
web_search = "disabled"
[history]
persistence = "none"
[model_providers.ocx]
name = "ocx"
base_url = "http://127.0.0.1:$PORT/v1"
wire_api = "responses"
requires_openai_auth = false
# One submission per prompt: a refused proof must not trigger client retries.
request_max_retries = 0
stream_max_retries = 0
EOF
chown -R $CX_UID:$CX_UID "$H"; chmod 711 "$H"
# Prompt comes from stdin, never arguments. Only the final answer is printed; Codex stderr may echo the prompt and is discarded.
set +e
events=$( cd "$H/work" && timeout -k 3 170 setpriv --reuid=$CX_UID --regid=$CX_UID --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all \
  env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$H/home" CODEX_HOME="$H/home/.codex" TMPDIR="$H/work" NO_PROXY=127.0.0.1,localhost \
  node "$CX/bin/codex.js" exec --ephemeral --disable shell_tool --disable multi_agent --skip-git-repo-check --sandbox read-only --json - 2>/dev/null ); rc=$?
set -e
[[ $rc == 0 ]] || { echo "CLIENT_EXIT $rc" >&2; exit $rc; }
# Release one answer only after a completed turn with exactly one nonempty agent message.
answer=$(jq -sre '[.[] | select(.type=="item.completed" and .item.type=="agent_message") | .item.text] as $m
  | if ([.[] | select(.type=="turn.completed")] | length) == 1 and ($m | length) == 1 and ($m[0] | length) > 0 then $m[0] else error("incomplete turn") end' <<<"$events" 2>/dev/null) || { echo "CLIENT_EXIT 71 incomplete turn" >&2; exit 71; }
unset events
printf '%s\n' "$answer"
echo "CLIENT_EXIT 0" >&2
