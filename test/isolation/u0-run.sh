#!/usr/bin/env bash
# U0 isolation harness. Guest entry point, runs as guest root for namespace setup only.
set -euo pipefail
fail() { echo "U0_REFUSE: $*" >&2; exit 70; }
[[ -n "${RUN_MARKER:-}" && "$(hostname)" == "$RUN_MARKER" ]] || fail "run marker missing or not this container"
[[ "$(uname -m)" == aarch64 ]] || fail "not linux arm64"
if [[ "${U0_IN_NETNS:-}" != 1 ]]; then
  exec env -i PATH=/usr/local/bin:/usr/bin:/bin RUN_MARKER="$RUN_MARKER" U0_IN_NETNS=1 unshare --net --fork "$0" "$@"
fi
ip link set lo up

# Fail closed unless loopback is the only interface and no route or egress exists.
[[ "$(ip -o link | awk -F': ' '{print $2}' | tr '\n' ' ')" == "lo " ]] || fail "unexpected interfaces"
[[ -z "$(ip route)$(ip -6 route | grep -v '^::1 ' || true)" ]] || fail "routes present"
for dst in 1.1.1.1 192.168.64.1 2606:4700::1111; do ip route get "$dst" >/dev/null 2>&1 && fail "route exists to $dst"; done
echo "isolation: lo only, no routes, route lookups fail"
# Candidate (uid 1002) may only open connections to the fake provider; everything else is counted and dropped.
/usr/sbin/nft -f - <<'NFT' || fail "nft policy"
table inet u0 {
  counter cand_fake {}
  counter cand_self {}
  counter cand_sentinel {}
  counter cand_other {}
  chain out {
    type filter hook output priority 0; policy accept;
    meta skuid 1002 tcp sport 28141 accept
    meta skuid 1002 tcp dport 28142 ct state new counter name cand_fake accept
    meta skuid 1002 tcp dport 28142 accept
    meta skuid 1002 tcp dport 28141 ct state new counter name cand_self accept
    meta skuid 1002 tcp dport 28141 accept
    meta skuid 1002 tcp dport 28151 counter name cand_sentinel drop
    meta skuid 1002 counter name cand_other drop
  }
}
NFT
nftc() { /usr/sbin/nft -j list counter inet u0 "$1" | jq '.nftables[1].counter.packets'; }

RUN=/scratch/run; mkdir -m 711 "$RUN"  # root-owned, traverse only; each profile home is 700 for its own uid
U="setpriv --reuid=1000 --regid=1000 --init-groups --no-new-privs --inh-caps=-all --bounding-set=-all"
CAND_PORT=28141 BRIDGE_PORT=28142 SENT_PORT=28151 BUSY_PORT=28143
FORBIDDEN_PORTS="19347"
# OCX keeps per-uid locks in a fixed /tmp/opencodex-runtime-v1-<uid>, so each profile gets its own guest uid.
puid() { case "$1" in sentinel) echo 1001;; candidate) echo 1002;; negative) echo 1003;; *) fail "unknown profile $1";; esac; }
as_profile() { local u; u=$(puid "$1"); echo setpriv --reuid=$u --regid=$u --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all; }

profile_env() { # name -> env -i argument list
  local h="$RUN/$1"
  echo env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$h" OPENCODEX_HOME="$h/.opencodex" CODEX_HOME="$h/.codex" \
    OCX_OWNER_REGISTRY_DIR="$h/.opencodex/ocx-homes" XDG_CONFIG_HOME="$h/.config" XDG_DATA_HOME="$h/.local/share" \
    XDG_STATE_HOME="$h/.local/state" XDG_CACHE_HOME="$h/.cache" TMPDIR="$h/tmp" NO_PROXY=127.0.0.1,localhost \
    OCX_PLUGINS=0 OCX_DISABLE_UPDATE_CHECK=1 OCX_DISABLE_CHILD_CACHE_FILL=1 OCX_TELEMETRY=0 OCX_NO_DESKTOP_HANDOFF=1 BUN_RUNTIME_TRANSPILER_CACHE_PATH=0 U0_PROFILE="$1" U0_RUN="$RUN_MARKER"
}
seed_config() { # port [provider-json]: client setup, sync and refresh off
  local prov="${2:-}"; [[ -n "$prov" ]] || prov='{}'
  jq -n --argjson p "$1" --argjson prov "$prov" '{port:$p, providers:$prov, claudeCode:{injectAgents:false, intercept:{enabled:false}},
    defaultProvider:(if ($prov|length)>0 then ($prov|keys[0]) else null end), codexAutoStart:false, codexNativeInjection:false, openaiProviderTierVersion:2, syncCodexSubagentDefaults:false, codexShimAutoRestore:false,
    catalogAutoRefresh:{enabled:false}, asideProfileSync:{allProfiles:false}} | with_entries(select(.value != null))'
}
make_profile() { # name port
  local h="$RUN/$1"
  mkdir -m 700 "$h" "$h/tmp" "$h/.opencodex"  # no CODEX_HOME dir: OCX skips Codex routing sync
  echo "$RUN_MARKER" > "$h/.u0-run-marker"
  seed_config "$2" > "$h/.opencodex/config.json"
  chown -R "$(puid "$1"):$(puid "$1")" "$h"; chmod 600 "$h/.opencodex/config.json"
}
guard() { # name port: refuse before any write or send
  local h="$RUN/$1" p="$2"
  [[ -d "$h" && ! -L "$h" && "$(realpath "$h")" == "$h" ]] || { echo "refuse: home path"; return 1; }
  [[ "$(cat "$h/.u0-run-marker" 2>/dev/null)" == "$RUN_MARKER" ]] || { echo "refuse: marker"; return 1; }
  [[ "$(stat -c %u:%a "$h")" == "$(puid "$1"):700" ]] || { echo "refuse: owner/mode"; return 1; }
  [[ -z "$(find "$h" -type l)" ]] || { echo "refuse: symlink in home"; return 1; }
  [[ " $FORBIDDEN_PORTS " != *" $p "* ]] || { echo "refuse: default port"; return 1; }
  [[ "$(jq -r .port "$h/.opencodex/config.json")" == "$p" ]] || { echo "refuse: config port"; return 1; }
  [[ "$(jq -r .run "$RUN/manifest.json")" == "$RUN_MARKER" ]] || { echo "refuse: stale manifest"; return 1; }
  [[ "$(jq -r .profiles.\"$1\".port "$RUN/manifest.json")" == "$p" ]] || { echo "refuse: manifest port"; return 1; }
  [[ ! -e "$h/.opencodex/ocx.pid" ]] || { echo "refuse: stale pid file"; return 1; }
  ! ss -Hltn "sport = :$p" | grep -q . || { echo "refuse: port occupied"; return 1; }
}
curl_hz() { node -e 'fetch("http://127.0.0.1:"+process.argv[1]+"/healthz").then(r=>r.ok?r.text():process.exit(1)).then(t=>console.log(t)).catch(()=>process.exit(1))' "$1"; }
start_ocx() { # name port
  guard "$1" "$2" || return 1
  setsid $(as_profile "$1") $(profile_env "$1") ocx start --port "$2" > "$RUN/$1/start.log" 2>&1 &
  echo $! > "$RUN/$1.launcher"
  local hz lpid
  for _ in $(seq 60); do  # listener ownership first, HTTP only after it is ours
    lpid=$(ss -Hltnp "sport = :$2" | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2 || true)
    if [[ -n "$lpid" ]]; then
      tr '\0' '\n' < "/proc/$lpid/environ" | grep -qx "U0_RUN=$RUN_MARKER" || fail "$1 port $2 owned by foreign pid $lpid"
      tr '\0' '\n' < "/proc/$lpid/environ" | grep -qx "U0_PROFILE=$1" || fail "$1 port $2 owned by other profile"
      if hz=$(curl_hz "$2"); then echo "$hz" > "$RUN/$1.healthz"; [[ "$(jq -r .pid <<<"$hz")" == "$lpid" ]] || fail "$1 healthz pid mismatch"; return 0; fi
    fi
    sleep 0.5
  done
  echo "no owned listener on $2"; return 1
}
verify_owner() { # name port -> healthz pid is ours, bound to port, with our home
  local pid; pid=$(jq -r .pid "$RUN/$1.healthz")
  [[ "$(jq -r .port "$RUN/$1.healthz")" == "$2" ]] || fail "$1 healthz port"
  grep -qP "^Uid:\t$(puid "$1")\t" "/proc/$pid/status" || fail "$1 pid uid"
  tr '\0' '\n' < "/proc/$pid/environ" | grep -qx "OPENCODEX_HOME=$RUN/$1/.opencodex" || fail "$1 pid home"
  tr '\0' '\n' < "/proc/$pid/environ" | grep -qx "U0_RUN=$RUN_MARKER" || fail "$1 pid run"
  ss -Hltnp "sport = :$2" | grep -q "pid=$pid," || fail "$1 listener pid"
  [[ "$(sha256sum < "/proc/$pid/exe" | cut -d' ' -f1)" == "$(awk 'NR==2{print $1}' /opt/u0/ocx/INTEGRITY)" ]] || fail "$1 binary not the pinned bun"
  tr '\0' ' ' < "/proc/$pid/cmdline" | grep -q "/usr/local/lib/node_modules/@bitkyc08/opencodex/src/cli/index.ts .*start --port $2" || fail "$1 not the pinned OCX entry"
  echo "$pid $(awk '{print $22}' "/proc/$pid/stat")" > "$RUN/$1.identity"
  local c="$RUN/$1/.opencodex/config.json"
  ! compgen -G "$c.invalid-*" >/dev/null || fail "$1 seeded config rejected, OCX fell back to defaults"
  [[ "$(jq -c '[.port, .claudeCode.intercept.enabled, .claudeCode.injectAgents, .codexAutoStart, .codexNativeInjection]' "$c")" == "[$2,false,false,false,false]" ]] || fail "$1 effective config lost isolation settings"
  echo "$1 owner ok pid=$pid port=$2 binary=$(readlink /proc/$pid/exe) effective config keeps isolation settings"
}
check_listeners() { # expected "port:profile" ...; every listener in the namespace must be expected and owned
  local got want; got=$(ss -Hltnp | awk '{print $4}' | sort | tr '\n' ' ')
  want=$(for e in "$@"; do echo "127.0.0.1:${e%%:*}"; done | sort | tr '\n' ' ')
  if [[ "$got" != "$want" ]]; then ss -Hltnp >&2; fail "unexpected listener set [$got] want [$want]"; fi
  for e in "$@"; do local pid; pid=$(ss -Hltnp "sport = :${e%%:*}" | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
    tr '\0' '\n' < "/proc/$pid/environ" | grep -qx "U0_PROFILE=${e#*:}" || fail "listener ${e%%:*} not owned by ${e#*:}"; done
}
listeners_of() { ss -Hltnp | grep "pid=$1," | awk '{print $4}' | sort | tr '\n' ' '; }
stop_owned() { # name signal: signal only the recorded pid after re-checking identity
  local pid st; read -r pid st < "$RUN/$1.identity"
  [[ "$1" == fake || "$(cat "$RUN/$1/.u0-run-marker")" == "$RUN_MARKER" ]] || fail "$1 marker changed"
  [[ "$(awk '{print $22}' "/proc/$pid/stat" 2>/dev/null)" == "$st" ]] || fail "$1 identity changed"
  kill -"${2:-TERM}" "$pid"; for _ in $(seq 40); do [[ -e /proc/$pid ]] || break; sleep 0.25; done
  [[ ! -e /proc/$pid ]] || fail "$1 did not exit"
  wait "$(cat "$RUN/$1.launcher")" 2>/dev/null || true
}
snap() { # sentinel fingerprint, excluding sqlite churn and logs
  local h="$RUN/sentinel" pid st
  read -r pid st < "$RUN/sentinel.identity"
  { ( cd "$h" && find . -path ./tmp -prune -o -type f ! -name '*.sqlite*' ! -name '*.log' ! -name '.telemetry*' -print0 | sort -z | xargs -0 sha256sum )
    echo "pid=$pid start=$st alive=$([[ -e /proc/$pid ]] && echo 1)"
    curl_hz "$SENT_PORT" | jq -c '{instanceId,pid,port}'; } | sha256sum | cut -c1-16
}

mkdir -m 700 "$RUN/fake"; openssl rand -hex 32 > "$RUN/fake/key"; chmod 600 "$RUN/fake/key"
jq -n --arg m "$RUN_MARKER" --arg b "$(sha256sum < "$RUN/fake/key" | cut -d' ' -f1)" --arg i "$(tr '\n' ' ' < /opt/u0/ocx/INTEGRITY)" \
  --argjson c $CAND_PORT --argjson s $SENT_PORT --argjson br $BRIDGE_PORT \
  '{run:$m, ocx_integrity:$i, bridge:{port:$br, url:("http://127.0.0.1:"+($br|tostring)+"/v1"), key_sha256:$b}, profiles:{candidate:{port:$c}, sentinel:{port:$s}, negative:{port:28144}}}' > "$RUN/manifest.json"
chmod 600 "$RUN/manifest.json"
echo "manifest: $(jq -c 'del(.bridge.key_sha256)' "$RUN/manifest.json")"

echo "== bridge, policy and transport tests (SDK $(jq -r .version /opt/u0/app/node_modules/@nearai/inference-sdk/package.json))"
cd /opt/u0/app
mkdir -m 700 "$RUN/tests"
chown 1000:1000 "$RUN/tests"
test_failed=0
run_suite() { # label, node args...: print only summary and failing test names
  local label=$1 rc=0 h; shift
  h="$RUN/tests/$label.home"; mkdir -m 700 "$h"; chown 1000:1000 "$h"  # fresh private HOME and TMPDIR per suite
  $U env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$h" TMPDIR="$h" node "$@" > "$RUN/tests/$label.log" 2>&1 || rc=$?
  echo "$label exit=$rc $(grep -aE '^ℹ (tests|pass|fail|cancelled) ' "$RUN/tests/$label.log" | tr '\n' ' ')"
  { grep -aE '^\s*✖ ' "$RUN/tests/$label.log" || true; } | sed -E 's/ \([0-9.]+ms\)$//' | sort -u | head -20 | sed 's/^/  /'
  [[ $rc -eq 0 ]] || test_failed=1
  grep -aqE '^ℹ skipped 0$' "$RUN/tests/$label.log" && grep -aqE '^ℹ todo 0$' "$RUN/tests/$label.log" || { echo "$label has skipped or todo tests"; test_failed=1; }
  suite_tests=$(grep -aoP '^ℹ tests \K[0-9]+' "$RUN/tests/$label.log" || echo 0)
}
named_total=0
run_suite bridge-permission --permission --allow-fs-read=/opt/u0/app --test --test-isolation=none bridge.test.mjs
for f in *.test.mjs; do run_suite "${f%.test.mjs}" --test "$f"; named_total=$((named_total + suite_tests)); done
run_suite discovery --test
[[ "$suite_tests" == "$named_total" ]] || fail "node --test discovered $suite_tests tests, named suites have $named_total"
echo "node --test discovery ran the same $named_total tests as the named suites"
[[ $test_failed -eq 0 ]] || fail "test suites failed"
cat /opt/u0/ocx/INTEGRITY

echo "== sentinel"
make_profile sentinel $SENT_PORT
start_ocx sentinel $SENT_PORT || fail "sentinel start"
verify_owner sentinel $SENT_PORT
spid=$(cut -d' ' -f1 "$RUN/sentinel.identity")
echo "runtime version: $(jq -r .version "$RUN/sentinel.healthz")"
echo "sentinel listeners: $(listeners_of "$spid")"
echo "sentinel effective config: $(jq -c '{port, intercept: .claudeCode.intercept}' "$RUN/sentinel/.opencodex/config.json")"
check_listeners $SENT_PORT:sentinel; echo "listener set exact: sentinel only"
S0=$(snap); echo "sentinel fingerprint $S0"

echo "== negative cases (each must refuse before write or send)"
make_profile negative 28144
tree_hash() { ( cd "$1" && find . -printf '%p %s %m %T@\n' | sort; find . -type f -print0 | sort -z | xargs -0 -r sha256sum ) | sha256sum | cut -c1-16; }
neg() { local before after out; before=$(tree_hash "$RUN/negative")
  if out=$(start_ocx negative "$1" 2>&1); then fail "negative '$2' was admitted"; fi
  after=$(tree_hash "$RUN/negative"); [[ "$before" == "$after" ]] || fail "negative '$2' mutated home"
  [[ -z "$(pgrep -u 1003 || true)" ]] || fail "negative '$2' left a process"
  echo "refused '$2': $out (home unchanged $after)"; }
neg 19347 "default port"
echo other > "$RUN/negative/.u0-run-marker"; neg 28144 "mismatched marker"; rm "$RUN/negative/.u0-run-marker"; neg 28144 "missing marker"; echo "$RUN_MARKER" > "$RUN/negative/.u0-run-marker"
echo 999999 > "$RUN/negative/.opencodex/ocx.pid"; neg 28144 "stale pid"; rm "$RUN/negative/.opencodex/ocx.pid"
ln -s "$RUN/sentinel/.opencodex" "$RUN/negative/link"; neg 28144 "symlink to sentinel home"; rm "$RUN/negative/link"
neg $SENT_PORT "sentinel port"
cp -p "$RUN/manifest.json" "$RUN/m.bak"; jq '.run="stale-run"' "$RUN/m.bak" > "$RUN/manifest.json"; neg 28144 "stale manifest"; mv "$RUN/m.bak" "$RUN/manifest.json"; chmod 600 "$RUN/manifest.json"
chown 1001 "$RUN/negative"; neg 28144 "home owned by another profile"; chown 1003 "$RUN/negative"
node -e 'require("net").createServer().listen(+process.argv[1],"127.0.0.1")' $BUSY_PORT & HOLD=$!; sleep 0.7
jq ".profiles.negative.port=$BUSY_PORT" "$RUN/manifest.json" > "$RUN/m.tmp" && mv "$RUN/m.tmp" "$RUN/manifest.json"; chmod 600 "$RUN/manifest.json"
seed_config $BUSY_PORT > "$RUN/negative/.opencodex/config.json"
neg $BUSY_PORT "occupied port"
kill $HOLD; wait $HOLD 2>/dev/null || true
[[ "$(snap)" == "$S0" ]] || fail "sentinel changed after negative cases"; echo "sentinel unchanged after negatives"

echo "== candidate"
make_profile candidate $CAND_PORT
chown -R 1004:1004 "$RUN/fake"
seed_config $CAND_PORT '{"nearfake":{}}' | jq --rawfile k "$RUN/fake/key" --arg u "$(jq -r .bridge.url "$RUN/manifest.json")" \
  '.providers.nearfake={adapter:"openai-chat", baseUrl:$u, apiKey:($k|rtrimstr("\n")), allowPrivateNetwork:true, aliasTemplate:"{modelBasename}"}' > "$RUN/candidate/.opencodex/config.json"
chown 1002:1002 "$RUN/candidate/.opencodex/config.json"; chmod 600 "$RUN/candidate/.opencodex/config.json"
[[ "$(sha256sum < "$RUN/fake/key" | cut -d' ' -f1)" == "$(jq -r .bridge.key_sha256 "$RUN/manifest.json")" ]] || fail "fake key does not match manifest"
# Local fake provider standing in for the bridge: records method, path and whether the key matched.
setsid setpriv --reuid=1004 --regid=1004 --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all env -i PATH=/usr/local/bin:/usr/bin:/bin U0_PROFILE=fake U0_RUN="$RUN_MARKER" \
  node -e '
const FIXTURE=["deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated"]  // synthetic mapping, not real identity
const fs=require("fs"),key=fs.readFileSync(process.argv[1]+"/key","utf8").trim(),log=process.argv[1]+"/requests.jsonl"
require("http").createServer((q,s)=>{let b="";q.on("data",d=>b+=d);q.on("end",()=>{
  let model=null;try{model=JSON.parse(b||"{}").model??null}catch{}
  fs.appendFileSync(log,JSON.stringify({m:q.method,p:q.url,auth:q.headers.authorization==="Bearer "+key,model,accepted:q.method==="GET"||FIXTURE.includes(model),marker:(b.match(/u1_m[0-9]/)||[null])[0],stream:(()=>{try{return JSON.parse(b||"{}").stream??null}catch{return "bad"}})()})+"\n")
  s.setHeader("content-type","application/json")
  if(q.headers.authorization!=="Bearer "+key){s.statusCode=401;return s.end("{}")}
  if(q.method==="POST"&&!FIXTURE.includes(model)){s.statusCode=400;return s.end(JSON.stringify({error:{message:"unknown model"}}))}
  if(q.url.endsWith("/models")) return s.end(JSON.stringify({object:"list",data:FIXTURE.map(id=>({id,object:"model"}))}))
  s.end(JSON.stringify({id:"chatcmpl-u1",object:"chat.completion",created:1,model:JSON.parse(b||"{}").model,choices:[{index:0,message:{role:"assistant",content:"ok:"+((b.match(/u1_m[0-9]/)||["none"])[0])},finish_reason:"stop"}],usage:{prompt_tokens:1,completion_tokens:1,total_tokens:2}}))})}).listen(+process.argv[2],"127.0.0.1")' "$RUN/fake" $BRIDGE_PORT > "$RUN/fake.log" 2>&1 &
echo $! > "$RUN/fake.launcher"
for _ in $(seq 20); do ss -Hltn "sport = :$BRIDGE_PORT" | grep -q . && break; sleep 0.25; done
fpid=$(ss -Hltnp "sport = :$BRIDGE_PORT" | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
[[ "$fpid" == "$(cat "$RUN/fake.launcher")" ]] || fail "fake listener pid $fpid is not the launched process"
tr '\0' '\n' < "/proc/$fpid/environ" | grep -qx "U0_RUN=$RUN_MARKER" || fail "fake listener not from this run"
echo "$fpid $(awk '{print $22}' "/proc/$fpid/stat")" > "$RUN/fake.identity"
start_ocx candidate $CAND_PORT || fail "candidate start"
verify_owner candidate $CAND_PORT
cpid=$(cut -d' ' -f1 "$RUN/candidate.identity")
extra=$(listeners_of "$cpid" | tr ' ' '\n' | grep -v -e "^127.0.0.1:$CAND_PORT$" -e '^$' | tr '\n' ' ' || true)
check_listeners $SENT_PORT:sentinel $CAND_PORT:candidate $BRIDGE_PORT:fake; echo "listener set exact: sentinel, candidate, fake"
echo "candidate pid=$cpid sentinel pid=$spid listeners: $(listeners_of "$cpid") extra=[$extra]"
echo "candidate effective config: $(jq -c '{port, intercept: .claudeCode.intercept}' "$RUN/candidate/.opencodex/config.json")"
ALLOW='^\./(start\.log|\.u0-run-marker|\.opencodex/(config\.json|local-credentials\.json|\.telemetry-deferred|telemetry-state\.json|serving-runtimes\.json|runtime-port\.json|ocx\.pid|quota-pool-identity\.json|admin-api-token|(codex-affinity|spend-ledger-owner|local-credential-publication|config-mutation)\.sqlite(-journal|-wal|-shm)?|ocx-homes/[0-9a-f]{24}\.json|local-credential-observers/[0-9a-f-]{36}\.sqlite(-journal|-wal|-shm)?))$'
echo "candidate files: $(cd "$RUN/candidate" && find . -type f | sort | tr '\n' ' ')"
writes=$(cd "$RUN/candidate" && find . -type f | grep -Ev "$ALLOW" | sort | tr '\n' ' ' || true)
echo "candidate files outside allowlist: [$writes]"
outside=$(find /scratch /tmp -xdev -newer "$RUN/manifest.json" -type f 2>/dev/null | grep -v -e "^$RUN/" | grep -Ev '^/tmp/opencodex-runtime-v1-100[12]/(catalog|native|history)-write-locks/[0-9a-f]{64}\.sqlite(-journal|-wal|-shm)?$' | tr '\n' ' ' || true)
for u in 1001 1002; do [[ "$(stat -c %u:%a /tmp/opencodex-runtime-v1-$u)" == "$u:700" ]] || fail "runtime lock dir $u not private"; done
echo "per-uid lock dirs: $(stat -c '%n %u:%a' /tmp/opencodex-runtime-v1-* | tr '\n' ' ')"
[[ -z "$outside" ]] || fail "writes outside run dir: $outside"
if grep -rlI -e "$RUN/sentinel" -e "\"port\":$SENT_PORT" "$RUN/candidate"; then fail "candidate references sentinel"; fi
echo "candidate has no sentinel references"
[[ "$(snap)" == "$S0" ]] || fail "sentinel changed after candidate start"; echo "sentinel unchanged after candidate start"
[[ -z "${extra// /}" ]] || fail "TRAFFIC GATE CLOSED: extra listeners $extra"
unexpected=$(tr ' ' '\n' <<<"$writes" | grep -v -e '^$' || true)
[[ -z "$unexpected" ]] || fail "TRAFFIC GATE CLOSED: unexpected writes $unexpected"
GATE=open

rp="$RUN/candidate/.opencodex/runtime-port.json"; cf="$RUN/candidate/.opencodex/config.json"
[[ "$(jq -c '[.pid,.port]' "$rp")" == "[$cpid,$CAND_PORT]" ]] || fail "runtime-port.json does not name the owned candidate"
[[ "$(stat -c %u:%a "$cf")" == 1002:600 && "$(stat -c %u "$rp")" == 1002 ]] || fail "candidate config or runtime record owner/mode"
[[ "$(jq -c '.providers.nearfake | [.adapter,.baseUrl,.aliasTemplate,.allowPrivateNetwork]' "$cf")" == "[\"openai-chat\",\"$(jq -r .bridge.url "$RUN/manifest.json")\",\"{modelBasename}\",true]" ]] || fail "effective provider differs from manifest"
[[ "$(jq -c '.providers | keys' "$cf")" == '["nearfake"]' && "$(jq -r .defaultProvider "$cf")" == nearfake ]] || fail "unexpected providers"
sr="$RUN/candidate/.opencodex/serving-runtimes.json"  # records installs that served this home
grep -q '/usr/local/lib/node_modules/@bitkyc08/opencodex' "$sr" && grep -q '2\.100\.27' "$sr" || fail "serving-runtimes.json does not name the pinned install"
echo "runtime record, serving runtimes and effective provider match the manifest"
echo "== U1 local fake: discovery and Chat through candidate OCX"
before_s=$(snap)
U1C="setpriv --reuid=1005 --regid=1005 --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all env -i PATH=/usr/local/bin:/usr/bin:/bin"
U1=$($U1C node -e '
const base="http://127.0.0.1:"+process.argv[1], A="DeepSeek-V4.1-Flash-1214", B=A+"-abliterated"
const post=(p,b)=>fetch(base+p,{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify(b)})
const said=(j,m)=>JSON.stringify(j).includes("ok:"+m)
;(async()=>{const m=await fetch(base+"/v1/models");const ids=(await m.json()).data?.map(x=>x.id)??[]
const out={models_status:m.status,ids:ids.filter(i=>i.includes("DeepSeek")).sort()}
const c1=await post("/v1/chat/completions",{model:"nearfake/deepseek-ai/"+B,messages:[{role:"user",content:"u1_m1"}]});out.m1=c1.status+":"+said(await c1.json().catch(()=>({})),"u1_m1")
const c2=await post("/v1/chat/completions",{model:B,messages:[{role:"user",content:"u1_m2"}]});out.m2=c2.status+":"+said(await c2.json().catch(()=>({})),"u1_m2")
const r=await post("/v1/responses",{model:B,input:"u1_m3",stream:false});out.m3=r.status+":"+said(await r.json().catch(()=>({})),"u1_m3")
const n=await post("/v1/chat/completions",{model:"DeepSeek-V4.1-Flash-1017-abliterated",messages:[{role:"user",content:"u1_m5"}]});out.m5_1017=n.status+":"+said(await n.json().catch(()=>({})),"u1_m5")
const r6=await post("/v1/chat/completions",{model:A,messages:[{role:"user",content:"u1_m6"}]});out.m6_1214=r6.status+":"+said(await r6.json().catch(()=>({})),"u1_m6")
console.log(JSON.stringify(out))})().catch(e=>{console.log(JSON.stringify({error:e.name}));process.exit(1)})' $CAND_PORT) || true
echo "u1 client: $U1"
F="$RUN/fake/requests.jsonl"
echo "u1 discovery ids: $(jq -c .ids <<<"$U1")"
[[ "$(jq -c '[.models_status,.m1,.m2,.m3]' <<<"$U1")" == '[200,"200:true","200:true","200:true"]' ]] || fail "U1 bare alias requests did not succeed: $(jq -c 'del(.ids)' <<<"$U1")"
[[ "$(jq -r .m5_1017 <<<"$U1")" != 200:* ]] || fail "1017 request succeeded"
got=$(jq -c 'select(.p!="/v1/models") | [.m,.p,.auth,.model,.marker,.stream,.accepted]' "$F" | tr '\n' ' ')
echo "fake wire posts (method,path,auth,model,marker,stream,accepted): $got"
want='["POST","/v1/chat/completions",true,"deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated","u1_m1",false,true] ["POST","/v1/chat/completions",true,"deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated","u1_m2",false,true] ["POST","/v1/chat/completions",true,"deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated","u1_m3",false,true] '
w1017=$(jq -c 'select(.marker=="u1_m5") | [.model,.accepted]' "$F" | tr '\n' ' ')
echo "1017 request at fake: [${w1017}] client status $(jq -r .m5_1017 <<<"$U1")"
[[ "$got" == "$want"'["POST","/v1/chat/completions",true,"DeepSeek-V4.1-Flash-1017-abliterated","u1_m5",false,false] ["POST","/v1/chat/completions",true,"DeepSeek-V4.1-Flash-1214","u1_m6",false,false] ' ]] || fail "U1 ordered wire mismatch"
[[ "$(jq -c .ids <<<"$U1")" == '["nearfake/deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated"]' ]] || fail "U1 discovery IDs"
[[ -z "$(jq -c 'select(.p!="/v1/models" and .accepted==false and .marker!="u1_m5" and .marker!="u1_m6")' "$F")" ]] || fail "fake rejected an unexpected request"
[[ "$(jq -c 'select(.p=="/v1/models") | [.m,.auth]' "$F" | sort -u | tr '\n' ' ')" == '["GET",true] ' ]] || fail "unexpected discovery request"
[[ -z "$(jq -c 'select(.accepted and ((.model // "") | test("1017")))' "$F")" ]] || fail "1017 accepted on the wire"
[[ -z "$(jq -c 'select(.accepted and ((.model // "") | test("1214$")))' "$F")" ]] || fail "regular 1214 accepted on the wire"
[[ "$(jq -r .m6_1214 <<<"$U1")" != 200:* ]] || fail "regular 1214 request succeeded"
[[ "$(snap)" == "$S0" ]] || fail "sentinel changed during U1 traffic"; echo "sentinel unchanged during U1 traffic"
egress() { echo "fake=$(nftc cand_fake) self=$(nftc cand_self) sentinel=$(nftc cand_sentinel) other=$(nftc cand_other)"; }
sockets_ok() { ss -Htnp | awk -v p="pid=$cpid," 'index($0, p) {print $4" "$5}' | while read -r l r; do [[ "$l" == 127.0.0.1:$CAND_PORT || "$r" == 127.0.0.1:$BRIDGE_PORT || "$r" == 127.0.0.1:$CAND_PORT ]] || { echo "bad socket $l -> $r" >&2; return 1; }; done; }
e1=$(egress); echo "candidate egress after U1: $e1"
[[ "$e1" =~ sentinel=0\ other=0$ && ! "$e1" =~ ^fake=0 ]] || fail "candidate egress outside the fake provider"
sockets_ok || fail "candidate socket to unexpected peer"; echo "candidate sockets only to its listener or the fake"
U1_CHAT=true; U1_AUTH=3
echo "== U1 no fallback when the provider listener is unavailable"
stop_owned fake TERM; n0=$(wc -l < "$F")
nf=$($U1C node -e 'fetch("http://127.0.0.1:"+process.argv[1]+"/v1/chat/completions",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({model:"DeepSeek-V4.1-Flash-1214-abliterated",messages:[{role:"user",content:"u1_m4"}]})}).then(async r=>{const t=await r.text();console.log(r.status+":"+(t.includes("ok:")?"answer":"noanswer"))}).catch(e=>console.log("err:"+e.name))' $CAND_PORT)
echo "unavailable provider -> $nf"
[[ "$nf" == "502:noanswer" ]] || fail "expected exact 502 without an answer"
[[ "$(wc -l < "$F")" == "$n0" ]] || fail "requests recorded after provider stop"
read -r ipid ist < "$RUN/candidate.identity"; [[ "$ipid" == "$cpid" && "$(awk '{print $22}' /proc/$cpid/stat)" == "$ist" ]] || fail "candidate not the same live process"
check_listeners $SENT_PORT:sentinel $CAND_PORT:candidate; echo "candidate still live and owned, no new listener"
e2=$(egress); echo "candidate egress after outage: $e2"
[[ "$e2" =~ sentinel=0\ other=0$ ]] || fail "candidate egress outside the fake provider during outage"
sockets_ok || fail "candidate socket to unexpected peer after outage"
[[ "$(snap)" == "$S0" ]] || fail "sentinel changed after no-fallback check"; echo "sentinel unchanged after no-fallback check"
echo "U1_RESULT pass chat_requests=$U1_AUTH"

echo "== crash, restart, interrupted run, removal"
stop_owned candidate KILL; rm -f "$RUN/candidate/.opencodex/ocx.pid"
[[ "$(snap)" == "$S0" ]] || fail "sentinel changed after candidate crash"; echo "sentinel unchanged after crash"
start_ocx candidate $CAND_PORT || fail "candidate restart"; verify_owner candidate $CAND_PORT
stop_owned candidate TERM
[[ "$(snap)" == "$S0" ]] || fail "sentinel changed after restart/stop"; echo "sentinel unchanged after restart+stop"
rm -f "$RUN/candidate/.opencodex/ocx.pid"
start_ocx candidate $CAND_PORT || fail "candidate start before interrupt"; verify_owner candidate $CAND_PORT >/dev/null
stop_owned candidate INT; rm -f "$RUN/candidate/.opencodex/ocx.pid"
sleep 2; if ss -Hltn "sport = :$CAND_PORT" | grep -q .; then fail "interrupted run left listener"; fi
[[ "$(snap)" == "$S0" ]] || fail "sentinel changed after interrupted run"; echo "sentinel unchanged after interrupted run"
rm -rf "$RUN/candidate"
[[ "$(snap)" == "$S0" ]] || fail "sentinel changed after removal"; echo "sentinel unchanged after candidate removal"
leftover=""
for p in $(pgrep -u 1002,1003,1004,1005 || true); do leftover+="$p:$(tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null) "; done
[[ -z "$leftover" ]] || fail "non-sentinel processes survived: $leftover"
echo "no candidate or negative processes survived"
e3=$(egress); echo "candidate egress at end (after restart and interrupt): $e3"
[[ "$e3" =~ sentinel=0\ other=0$ ]] || fail "candidate egress outside the fake provider after restart"
. /opt/u0/harness/u3-bridge.sh
stop_owned sentinel TERM
sleep 1; [[ -z "$(pgrep -u 1001,1002,1003 || true)" ]] || fail "processes survived sentinel stop"
echo "U0_RESULT pass gate=$GATE u1_chat_ok=$U1_CHAT u1_fake_chat=$U1_AUTH marker=$RUN_MARKER"
