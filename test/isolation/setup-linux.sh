#!/usr/bin/env bash
# Fresh Linux install of the NEAR AI bridge and one dedicated OCX profile for the account's discovered TEE models.
# Run as root inside a private network namespace:
#   setup-linux.sh start <run-dir> 5<anonymous-pipe-with-NEAR-key    (run-dir absent, or empty and root-owned)
#   setup-linux.sh stop <run-dir>
# Bridge: uid 2001 via launcher-linux.py on 127.0.0.1:28142. OCX: uid 2002 on 127.0.0.1:19437, home <run-dir>/ocx.
# Client uid 1006 may reach 19437 only after management and readback pass. Only uids 2001 (verifier) and 2002 (OCX) reach the bridge port.
# Stock OCX 2.100.27 redacts proxy from snapshot/apply and provider edit has no proxy flag, so proxy:direct
# is seeded into the fresh home before the first start. Existing installations are refused.
set -euo pipefail
APP=/opt/u0/app OCX_PORT=19437 BRIDGE_PORT=28142 VUID=2001 OUID=2002 CUID=1006
fail() { echo "SETUP_FAIL: $1" >&2; exit "${2:-70}"; }
[[ $EUID == 0 ]] || fail "run as root"
cmd=${1:-}; R=${2:-}
[[ "$R" == /* && "$R" != */ && "$(realpath -m "$R" 5<&-)" == "$R" ]] || fail "absolute canonical run dir required"
dropcmd() { echo setpriv --reuid=$1 --regid=$1 --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all; }
drop() { local u=$1; shift; setpriv --reuid=$u --regid=$u --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all "$@"; }
oenv() { local h=$R/ocx; echo env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=$h OPENCODEX_HOME=$h/.opencodex CODEX_HOME=$h/.codex \
  OCX_OWNER_REGISTRY_DIR=$h/.opencodex/ocx-homes XDG_CONFIG_HOME=$h/.config XDG_DATA_HOME=$h/.local/share XDG_STATE_HOME=$h/.local/state \
  XDG_CACHE_HOME=$h/.cache TMPDIR=$h/tmp NO_PROXY=127.0.0.1,localhost OCX_PLUGINS=0 OCX_DISABLE_UPDATE_CHECK=1 OCX_TELEMETRY=0 \
  OCX_NO_DESKTOP_HANDOFF=1 NEARAI_MARKER=$(cat "$R/marker"); }
listener_pids() { ss -Hltnp "sport = :$1" | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u || true; }
# check <name>: recorded pid alive with same birth, uid, marker env, and still a listener on its port.
check() { local pid birth uid port; read -r pid birth uid port < "$R/$1.id" || return 1
  [[ "$(awk '{print $22}' "/proc/$pid/stat" 2>/dev/null)" == "$birth" ]] || return 1
  grep -qP "^Uid:\t$uid\t" "/proc/$pid/status" || return 1
  tr '\0' '\n' < "/proc/$pid/environ" | grep -qx "NEARAI_MARKER=$(cat "$R/marker")" || return 1
  listener_pids "$port" | grep -qx "$pid"; }
record() { echo "$2 $(awk '{print $22}' "/proc/$2/stat") $3 $4" > "$R/$1.id"; }
mgmt() { check bridge || fail "bridge identity"; check ocx || fail "ocx identity"
  drop $OUID $(oenv) ocx "$@" 5<&-; }
stop_one() { local pid birth uid port; [[ -f "$R/$1.id" ]] || return 0; read -r pid birth uid port < "$R/$1.id"
  [[ "$(awk '{print $22}' "/proc/$pid/stat" 2>/dev/null)" == "$birth" ]] || { rm -f "$R/$1.id"; return 0; }
  check "$1" || fail "$1 identity changed, not stopping"
  [[ $1 != ocx ]] || tr '\0' '\n' < "/proc/$pid/environ" | grep -qx "OPENCODEX_HOME=$R/ocx/.opencodex" || fail "ocx home changed, not stopping"
  kill -TERM "$pid"; for _ in $(seq 60); do [[ -e /proc/$pid ]] || break; sleep 0.25; done
  [[ ! -e /proc/$pid ]] || fail "$1 did not stop"; rm -f "$R/$1.id"; }
owned() { [[ -d "$R" && ! -L "$R" && "$(stat -c %u "$R")" == 0 ]] && for f in marker bridge.id ocx.id; do [[ -f "$R/$f" && ! -L "$R/$f" && "$(stat -c %u "$R/$f")" == 0 ]] || return 1; done; }
do_stop() { owned || fail "not an existing setup run dir"
  # Close client ingress first by inserting a drop ahead of the client accept; the verifier-only bridge rule stays.
  /usr/sbin/nft insert rule inet nearai_ingress out tcp dport $OCX_PORT meta skuid != $OUID drop
  stop_one ocx; stop_one bridge
  rm -f "$R/bearer"
  /usr/sbin/nft delete table inet nearai_ingress
  echo SETUP_STOPPED; }
case "$cmd" in
  stop) do_stop; exit 0;;
  start) ;;
  *) fail "usage: setup-linux.sh start|stop <run-dir>";;
esac

[[ -p /dev/fd/5 ]] || fail "fd 5 must be a pipe"
# Preflight runs with fd 5 closed so no helper inherits the key; the launcher checks it is anonymous.
preflight() {
# Fresh only: absent, or an empty root-owned directory.
if [[ -e "$R" ]]; then [[ -d "$R" && ! -L "$R" && "$(stat -c %u "$R")" == 0 && -z "$(ls -A "$R")" ]] || fail "run dir not fresh"; else mkdir -m 700 "$R"; fi
[[ -z "$(pgrep -u $VUID,$OUID || true)" ]] || fail "uid $VUID or $OUID already has processes"
for p in $OCX_PORT $BRIDGE_PORT; do [[ -z "$(ss -Hltn "sport = :$p")" ]] || fail "port $p in use"; done
! /usr/sbin/nft list table inet nearai_ingress >/dev/null 2>&1 || fail "ingress table exists"
T=$APP/ocx-settings.json
[[ "$(jq -r '.provider.proxy + " " + .provider.baseUrl' "$T")" == "direct http://127.0.0.1:$BRIDGE_PORT/v1" ]] || fail "template proxy or endpoint"
chmod 711 "$R"; cd /
openssl rand -hex 16 > "$R/marker"; chmod 644 "$R/marker"
started=0
# On failure signal only processes carrying this run marker.
trap '[[ $started == 1 ]] && { /usr/sbin/nft insert rule inet nearai_ingress out tcp dport $OCX_PORT meta skuid != $OUID drop; for n in ocx bridge; do [[ -f "$R/$n.id" ]] && stop_one $n; done; for p in $(pgrep -u $OUID,$VUID 5<&-); do tr "\0" "\n" < /proc/$p/environ 2>/dev/null | grep -qx "NEARAI_MARKER=$M" && kill -TERM $p; done; sleep 1; /usr/sbin/nft delete table inet nearai_ingress; } >/dev/null 2>&1 || true' EXIT

# Ingress: bridge only for verifier and OCX uids, OCX port only for OCX uid until readback passes.
/usr/sbin/nft add table inet nearai_ingress
/usr/sbin/nft add chain inet nearai_ingress out '{ type filter hook output priority -1; policy accept; }'
/usr/sbin/nft add rule inet nearai_ingress out tcp dport $BRIDGE_PORT meta skuid != { $VUID, $OUID } drop
/usr/sbin/nft add rule inet nearai_ingress out tcp dport $OCX_PORT meta skuid != $OUID drop
started=1

# Local bearer generated here, readable only by OCX uid; the launcher gets only its digest.
umask 077
openssl rand -hex 32 > "$R/bearer"; chown $OUID:$OUID "$R/bearer"
DIG=$(tr -d '\n' < "$R/bearer" | sha256sum | cut -c1-64)
M=$(cat "$R/marker")
}
preflight 5<&-
setsid $(dropcmd $VUID) env -i PATH=/usr/bin:/bin NEARAI_MARKER="$M" python3 -I "$APP/launcher-linux.py" \
  4<<<"$DIG" > "$R/launcher.out" 2> /dev/null < /dev/null &
lpid=$!
exec 5<&-  # the key pipe stays only with the launcher
for _ in $(seq 880); do grep -qx ready "$R/launcher.out" 2>/dev/null && break; [[ -e /proc/$lpid ]] || fail "launcher exited"; sleep 0.25; done
grep -qx ready "$R/launcher.out" || fail "launcher not ready"
record bridge $lpid $VUID $BRIDGE_PORT; check bridge || fail "bridge listener identity"
# Challenge and HMAC check in Node with the digest on stdin, never in argv.
printf %s "$DIG" | drop $OUID env -i PATH=/usr/local/bin:/usr/bin:/bin node -e '
const c=require("crypto");let d="";process.stdin.on("data",x=>d+=x).on("end",async()=>{try{
const ch=c.randomBytes(32).toString("base64url");
const r=await fetch("http://127.0.0.1:"+process.argv[1]+"/v1/models",{headers:{"x-ocx-nearai-challenge":ch}});
const want=c.createHmac("sha256",Buffer.from(d.trim(),"hex")).update(ch).digest("base64url");
const got=r.headers.get("x-ocx-nearai-proof")||"";
process.exit(r.status===403&&got.length===want.length&&c.timingSafeEqual(Buffer.from(got),Buffer.from(want))?0:1)}catch{process.exit(1)}})' $BRIDGE_PORT 5<&- || fail "bridge HMAC proof"
check bridge || fail "bridge identity after proof"

# Fresh OCX home seeded with the template (proxy direct) and no credential.
H=$R/ocx; mkdir -m 700 "$H" "$H/tmp" "$H/.opencodex"
jq -n --argjson p $OCX_PORT --slurpfile t "$T" '{port:$p, providers:{($t[0].name): $t[0].provider},
  claudeCode:{injectAgents:false, intercept:{enabled:false}}, codexAutoStart:false, codexNativeInjection:false, openaiProviderTierVersion:2,
  syncCodexSubagentDefaults:false, codexShimAutoRestore:false, catalogAutoRefresh:{enabled:false}, asideProfileSync:{allProfiles:false}}' > "$H/.opencodex/config.json"
chown -R $OUID:$OUID "$H"
setsid $(dropcmd $OUID) $(oenv) ocx start --port $OCX_PORT > "$H/start.log" 2>&1 < /dev/null 5<&- &
opid=""
for _ in $(seq 120); do opid=$(listener_pids $OCX_PORT | head -1); [[ -n "$opid" ]] && break; sleep 0.25; done
[[ -n "$opid" ]] || fail "ocx did not listen"
record ocx "$opid" $OUID $OCX_PORT; check ocx || fail "ocx listener identity"
tr '\0' '\n' < "/proc/$opid/environ" | grep -qx "OPENCODEX_HOME=$H/.opencodex" || fail "ocx home"
! compgen -G "$H/.opencodex/config.json.invalid-*" >/dev/null || fail "seeded config rejected"

# Management only after both identities are rechecked.
mgmt account add-key nearai --label local --json < "$R/bearer" > /dev/null || fail "add-key"
# Cold-start discovery ran before the key existed; a keyed GET /v1/models must list exactly the one target under nearai/.
check bridge || fail "bridge identity after discovery"; check ocx || fail "ocx identity after discovery"
# The keyed bridge catalog must be nonempty and unique, and OCX must list exactly those ids under nearai/. GET only.
disc() { tr -d '\n' < "$R/bearer" | drop $OUID env -i PATH=/usr/local/bin:/usr/bin:/bin node -e '
let k="";process.stdin.on("data",x=>k+=x).on("end",async()=>{try{
const get=(p,h)=>fetch("http://127.0.0.1:"+p+"/v1/models",{headers:h,redirect:"error",signal:AbortSignal.timeout(15000)});
const b=await get(process.argv[1],{authorization:"Bearer "+k});if(b.status!==200)process.exit(2);
const bi=((await b.json()).data||[]).map(m=>m&&m.id);
const r=await get(process.argv[2],{});if(r.status!==200)process.exit(3);
const oi=((await r.json()).data||[]).map(m=>m&&m.id).filter(i=>typeof i==="string"&&i.startsWith("nearai/")).map(i=>i.slice(7));
const ok=a=>a.every(i=>typeof i==="string"&&/^[A-Za-z0-9._-]{1,128}\/[A-Za-z0-9._-]{1,128}$/.test(i))&&new Set(a).size===a.length;
if(!bi.length||!ok(bi))process.exit(4);if(!ok(oi))process.exit(5);
const s=a=>JSON.stringify([...a].sort());if(s(bi)!==s(oi))process.exit(6);console.log(s(bi))}catch{process.exit(1)}})' $BRIDGE_PORT $OCX_PORT 5<&-; }
ids=""; drc=0
for _ in 1 2 3 4 5; do drc=0; ids=$(disc) || drc=$?; [[ $drc == 0 ]] && break; [[ $drc == 3 || $drc == 6 ]] || break; sleep 1; done
[[ $drc == 0 ]] || fail "model discovery rejected ($drc)"
check bridge || fail "bridge identity after discovery"; check ocx || fail "ocx identity after discovery"
mgmt provider snapshot > "$R/readback.json" || fail "snapshot"
# Every template field except the redacted proxy must read back unchanged; extra server fields are listed.
[[ "$(jq -c --slurpfile t "$T" '($t[0].provider|del(.proxy)) as $w | (.providers|has($t[0].name)) and .defaultProvider != $t[0].name and (.providers[$t[0].name] | with_entries(select(.key as $k | $w | has($k)))) == $w' "$R/readback.json")" == true ]] || fail "readback differs"
echo "readback default=$(jq -r .defaultProvider "$R/readback.json") providers=$(jq -c '.providers|keys' "$R/readback.json") extra fields: $(jq -c --slurpfile t "$T" '[.providers[$t[0].name] | keys[] | select(. as $k | $t[0].provider | has($k) | not)]' "$R/readback.json")"
[[ "$(jq -r .providers.nearai.proxy "$H/.opencodex/config.json")" == direct ]] || fail "proxy direct lost"
check bridge || fail "bridge identity before release"; check ocx || fail "ocx identity before release"
/usr/sbin/nft insert rule inet nearai_ingress out tcp dport $OCX_PORT meta skuid $CUID accept
trap - EXIT
echo "SETUP_READY ocx=$OCX_PORT bridge=$BRIDGE_PORT"
