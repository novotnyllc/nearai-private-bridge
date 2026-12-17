#!/usr/bin/env bash
# U4 Linux Codex CLI qualification. Guest-only: actual Codex CLI -> isolated OCX 2.100.27 -> production bridge() with an injected fake verified client.
# stdin after this script: gzip tar of the pinned public @openai/codex npm install (directory p/).
# Reuses the U0 harness prelude (netns, nft, uids, profile env, guard, owner and listener checks).
set -euo pipefail
if [[ "${U0_IN_NETNS:-}" != 1 ]]; then
  exec 3>&1 1>&2  # stdout carries only the exported tar
  [[ -n "${RUN_MARKER:-}" && "$(hostname)" == "$RUN_MARKER" && "$(uname -m)" == aarch64 ]] || { echo "U4_REFUSE: guest identity" >&2; exit 70; }
  [[ "${U4_PKG_SHA256:-}" =~ ^[0-9a-f]{64}$ ]] || { echo "U4_REFUSE: U4_PKG_SHA256 missing" >&2; exit 70; }
  cat > /tmp/codex-pkg.tgz
  [[ "$(sha256sum < /tmp/codex-pkg.tgz | cut -d" " -f1)" == "$U4_PKG_SHA256" ]] || { echo "U4_REFUSE: package digest" >&2; exit 70; }
  mkdir -p /opt/u4 && tar -xzf /tmp/codex-pkg.tgz -C /opt/u4 && rm /tmp/codex-pkg.tgz && chmod -R a+rX /opt/u4
  cp "$0" /opt/u4/client-run.sh
fi
H=/opt/u0/harness/u0-run.sh
source <(awk '/^mkdir -m 700 "\$RUN\/fake"/{exit} {print}' "$H")
CX=/opt/u4/p/node_modules/@openai/codex
CXV=$(jq -r .version "$CX/package.json"); [[ "$CXV" == 0.178.0 ]] || fail "codex version $CXV"
CXI=$(jq -r '.packages["node_modules/@openai/codex-linux-arm64"].integrity' /opt/u4/p/package-lock.json)
[[ "$CXI" == sha512-gWK0bE5DGVbjihSwp/gC60ihEdEx+Sdyth1mR8xojzFkLIjG24qP+5wKHPCm18/yYvudQKiey0z9KxC+ZsY5kQ== ]] || fail "linux-arm64 integrity"
echo "codex $CXV linux-arm64 $CXI"
# Codex client (uid 1006) may only reach the candidate OCX listener.
/usr/sbin/nft -f - <<'NFT' || fail "nft client policy"
table inet u4 {
  counter cx_ocx {}
  counter cx_other {}
  chain out {
    type filter hook output priority 1; policy accept;
    meta skuid 1006 tcp dport 28141 ct state new counter name cx_ocx accept
    meta skuid 1006 tcp dport 28141 accept
    meta skuid 1006 counter name cx_other drop
  }
}
NFT
cnt() { /usr/sbin/nft -j list counter inet "$1" "$2" | jq '.nftables[1].counter.packets'; }

mkdir -m 700 "$RUN/fake"; openssl rand -hex 32 > "$RUN/fake/key"; chmod 600 "$RUN/fake/key"
jq -n --arg m "$RUN_MARKER" --argjson c $CAND_PORT '{run:$m, profiles:{candidate:{port:$c}}}' > "$RUN/manifest.json"; chmod 600 "$RUN/manifest.json"
make_profile candidate $CAND_PORT
seed_config $CAND_PORT '{"nearai":{}}' | jq --rawfile k "$RUN/fake/key" --arg u "http://127.0.0.1:$BRIDGE_PORT/v1" \
  '.providers.nearai={adapter:"openai-chat", authMode:"key", baseUrl:$u, apiKey:($k|rtrimstr("\n")), allowPrivateNetwork:true, proxy:"direct", liveModels:true, aliasTemplate:"{modelBasename}"}' > "$RUN/candidate/.opencodex/config.json"
chown 1002:1002 "$RUN/candidate/.opencodex/config.json"; chmod 600 "$RUN/candidate/.opencodex/config.json"
chown -R 1004:1004 "$RUN/fake"
# Production bridge() with an injected fake verified client stands in for NEAR.
cat > "$RUN/fake/driver.mjs" <<'DRIVER'
import { readFileSync, appendFileSync, writeFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { bridge, watchStatus } from '/opt/u0/app/bridge.mjs'
// Production bridge() with an injected fake verified client. Synthetic evidence only, no network.
const [dir, port] = process.argv.slice(2)
const key = readFileSync(dir + '/key', 'utf8').trim()
const target = 'deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated'
const node = { signingPublicKey: 'test', gpuEvidence: 'verified', tcbStatus: 'UpToDate', deployment: { runtimeMeasurements: { snpLaunchMeasurement: 'fixture' } } }
let n = 0, last = null; const byId = new Map()
const client = {
  verify: async () => ({ gateway: { tlsBinding: { kind: 'attested' }, tcbStatus: 'UpToDate' }, models: [node] }),
  chat: { completions: { create: async body => {
    last = (JSON.stringify(body).match(/u4_m[0-9]/g) || [null]).pop()
    appendFileSync(dir + '/requests.jsonl', JSON.stringify({ kind: 'create', model: body.model, marker: last,
      stream: body.stream ?? null, tools: Array.isArray(body.tools) ? body.tools.length : 0, accepted: body.model === target }) + '\n')
    const id = 'chat-' + (++n); byId.set(id, last)
    return { model: body.model, id, created: 100, usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
      choices: [{ index: 0, message: { role: 'assistant', content: 'ok:' + last }, finish_reason: 'stop' }] }
  } } },
  // u4_m2 gets a proof without attestations, which the bridge must refuse.
  verifyResponse: async id => { appendFileSync(dir + '/requests.jsonl', JSON.stringify({ kind: 'verify', id, marker: byId.get(id) ?? null }) + '\n')
    return { id, signatureKind: 'provider_tee', attestations: byId.get(id) === 'u4_m2' ? [] : [node], signature: { signedText: target + ':request:response' } } },
  clearResponseCache() {}
}
const server = bridge(() => client, createHash('sha256').update(key).digest('hex'), { models: [target, 'deepseek-ai/DeepSeek-V4.1-Flash-1214'], port: +port, timeoutMs: 20_000, retry: { baseMs: 100, maxMs: 400 } })
server.on('error', () => process.exit(1))
// The driver subscribes to its own status feed and records only dispatch IDs and stages.
server.listen(+port, '127.0.0.1', async () => {
  for await (const e of watchStatus({ bearer: key, port: +port, onReady: () => writeFileSync(dir + '/ready', '1') }))
    appendFileSync(dir + '/stages.jsonl', JSON.stringify({ dispatch: e.dispatch, stage: e.stage }) + '\n')
})
DRIVER
chown -R 1004:1004 "$RUN/fake"
setsid setpriv --reuid=1004 --regid=1004 --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all env -i PATH=/usr/local/bin:/usr/bin:/bin U0_PROFILE=fake U0_RUN="$RUN_MARKER" \
  node "$RUN/fake/driver.mjs" "$RUN/fake" $BRIDGE_PORT > "$RUN/fake.log" 2>&1 &
echo $! > "$RUN/fake.launcher"
for _ in $(seq 20); do ss -Hltn "sport = :$BRIDGE_PORT" | grep -q . && break; sleep 0.25; done
fpid=$(ss -Hltnp "sport = :$BRIDGE_PORT" | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
[[ "$fpid" == "$(cat "$RUN/fake.launcher")" ]] || fail "fake listener pid"
echo "$fpid $(awk '{print $22}' "/proc/$fpid/stat")" > "$RUN/fake.identity"
for _ in $(seq 40); do [[ -e "$RUN/fake/ready" ]] && break; sleep 0.25; done; [[ -e "$RUN/fake/ready" ]] || fail "status subscription not ready"
start_ocx candidate $CAND_PORT || fail "candidate start"
verify_owner candidate $CAND_PORT
check_listeners $CAND_PORT:candidate $BRIDGE_PORT:fake; echo "listener set exact: candidate, fake"

# Fresh Codex home: custom Responses provider on the candidate OCX, no OpenAI auth, no login.
CH="$RUN/codex"; mkdir -m 700 "$CH" "$CH/home" "$CH/home/.codex" "$CH/work"
cat > "$CH/home/.codex/config.toml" <<EOF
model = "DeepSeek-V4.1-Flash-1214-abliterated"
model_provider = "ocxu4"
# No update check or saved history.
check_for_update_on_startup = false
web_search = "disabled"
[history]
persistence = "none"
[model_providers.ocxu4]
name = "ocx-u4"
base_url = "http://127.0.0.1:$CAND_PORT/v1"
wire_api = "responses"
requires_openai_auth = false
# One submission per prompt: a refused proof must not trigger client retries.
request_max_retries = 0
stream_max_retries = 0
EOF
chown -R 1006:1006 "$CH"
codex_run() { # marker -> exit code; writes $CH/<marker>.{out,last,err}
  local rc=0
  ( cd "$CH/work" && timeout -k 3 90 setpriv --reuid=1006 --regid=1006 --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all \
    env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$CH/home" CODEX_HOME="$CH/home/.codex" TMPDIR="$CH/work" NO_PROXY=127.0.0.1,localhost \
    node "$CX/bin/codex.js" exec --ephemeral --disable shell_tool --disable multi_agent --skip-git-repo-check --sandbox read-only --json -o "$CH/$1.last" "Reply with the token $1 only." \
    < /dev/null > "$CH/$1.out" 2> "$CH/$1.err" ) || rc=$?
  echo $rc
}
F="$RUN/fake/requests.jsonl"
S="$RUN/fake/stages.jsonl"
slen() { if [[ -e "$S" ]]; then wc -l < "$S"; else echo 0; fi; }
# Status records written while one prompt ran must be exactly one dispatch with the expected stages.
stage_slice() { local got; sleep 0.3; got=$(tail -n +$(( $1 + 1 )) "$S" | jq -sc 'group_by(.dispatch) | map(map(.stage) | join(","))')
  [[ "$got" == "[\"$2\"]" ]] || fail "status for $3: $got, expected $2"; echo "status for $3: $2"; }
echo "== Codex exec through candidate OCX"
s1=$(slen); rc1=$(codex_run u4_m1); stage_slice $s1 checking,sdk_submitted,receipt_pending,verified,delivered u4_m1
echo "codex exit=$rc1 last=[$(cat "$CH/u4_m1.last" 2>/dev/null)] events=$(jq -r .type "$CH/u4_m1.out" 2>/dev/null | sort | uniq -c | tr -s ' \n' ' ')"
tail -c 1500 "$CH/u4_m1.err" | sed 's/^/  codex stderr: /'
echo "fake wire: $(jq -c '[.m,.p,.auth,.model,.marker,.stream,.tools,.accepted]' "$F" 2>/dev/null | tr '\n' ' ')"
[[ $rc1 == 0 && "$(cat "$CH/u4_m1.last")" == *ok:u4_m1* ]] || fail "codex did not render the fake answer"
[[ "$(jq -c 'select(.kind=="create")' "$F" | wc -l)" == 1 && "$(jq -c 'select(.kind=="verify" and .marker=="u4_m1")' "$F" | wc -l)" == 1 ]] || fail "expected exactly one submission and one receipt check"
[[ -n "$(jq -c 'select(.kind=="create" and .model=="deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated" and .marker=="u4_m1" and .accepted)' "$F")" ]] || fail "marked request is not an authenticated streaming Chat request"
[[ -z "$(jq -c 'select(.accepted==false)' "$F")" ]] || fail "fake rejected a request"
echo "egress: codex->ocx=$(cnt u4 cx_ocx) codex_other=$(cnt u4 cx_other) cand_fake=$(nftc cand_fake) cand_other=$(nftc cand_other) cand_sentinel=$(nftc cand_sentinel)"
[[ "$(cnt u4 cx_other)" == 0 && "$(nftc cand_other)" == 0 && "$(cnt u4 cx_ocx)" != 0 ]] || fail "egress outside the allowed path"

echo "== live runner against the candidate"
echo "$RUN_MARKER" > /run/live-ready; chmod 600 /run/live-ready
LR=/scratch/live-run; mkdir -p "$LR"; echo "$RUN_MARKER" > "$LR/marker"; echo "$(cat "$RUN/candidate.identity") 1002 $CAND_PORT" > "$LR/ocx.id"; echo "$(cat "$RUN/fake.identity") 1004 $BRIDGE_PORT" > "$LR/bridge.id"
echo "$RUN_MARKER" > /run/live-ready; chmod 600 /run/live-ready
/usr/sbin/nft add table inet client; /usr/sbin/nft add chain inet client out '{ type filter hook output priority 3; policy accept; }'; /usr/sbin/nft add rule inet client out oif lo meta skuid 1006 tcp dport $CAND_PORT accept; /usr/sbin/nft add rule inet client out meta skuid 1006 drop
# Harness-private copy pinned to this run's fixture port and uid; the shipped script has no overrides.
sed -e 's/^PORT=19437 OCX_UID=2002 /PORT=28141 OCX_UID=1002 /' -e 's/NEARAI_MARKER=\$MARK/U0_RUN=$MARK/' -e 's/BR_UID=2001/BR_UID=1004/' /opt/u4/run-client.sh > /opt/u4/run-client.offline.sh; chmod 700 /opt/u4/run-client.offline.sh
grep -q '^PORT=28141 OCX_UID=1002 ' /opt/u4/run-client.offline.sh || fail "offline copy not pinned"
for mk in u4_m3 u4_m4; do
  s3=$(slen)
  a3=$(printf "Reply with the token $mk only." | /opt/u4/run-client.offline.sh --model "$([[ $mk == u4_m3 ]] && echo DeepSeek-V4.1-Flash-1214-abliterated || echo deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated)" "$LR") || fail "live runner failed"
  echo "runner answer=[$a3]"; stage_slice $s3 checking,sdk_submitted,receipt_pending,verified,delivered $mk
  [[ "$a3" == ok:$mk && "$(jq -c "select(.kind==\"create\" and .marker==\"$mk\")" "$F" | wc -l)" == 1 && "$(jq -c "select(.kind==\"verify\" and .marker==\"$mk\")" "$F" | wc -l)" == 1 ]] || fail "runner $mk not exactly one submission with the answer"
done
n7=$(wc -l < "$F")
lst=$(/opt/u4/run-client.offline.sh --list "$LR" < /dev/null) || fail "runner list failed"
echo "runner list: $(tr '\n' ' ' <<<"$lst")"
[[ "$lst" == $'nearai/deepseek-ai/DeepSeek-V4.1-Flash-1214\nnearai/deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated' ]] || fail "runner list"
for args in "" "--model DeepSeek-V4.1-Flash-1017" "--model x\";y" "--bogus"; do
  rcx=0; printf 'Reply with the token u4_m9 only.' | /opt/u4/run-client.offline.sh $args "$LR" >/dev/null 2>&1 || rcx=$?
  [[ $rcx == 70 ]] || fail "runner selection '$args' exit $rcx, expected 70"
done
for case in empty repeated list; do rcx=0
  case $case in
    empty) /opt/u4/run-client.offline.sh --model "" "$LR" ;;
    repeated) /opt/u4/run-client.offline.sh --model DeepSeek-V4.1-Flash-1214 --model DeepSeek-V4.1-Flash-1214 "$LR" ;;
    list) /opt/u4/run-client.offline.sh --list --model DeepSeek-V4.1-Flash-1214 "$LR" ;;
  esac < /dev/null > /dev/null 2>&1 || rcx=$?
  [[ $rcx == 70 ]] || fail "runner $case selector exit $rcx, expected 70"
done
[[ "$(wc -l < "$F")" == "$n7" ]] || fail "refused selection dispatched"
echo "runner refused an ambiguous default and unknown, malformed and invalid selections before dispatch"
echo "codex home files after run: $(cd "$CH/home" && find . -type f | sort | tr '\n' ' ')"
echo "== proof refusal fails closed"
n0=$(wc -l < "$F")
s2=$(slen); rc2=$(codex_run u4_m2); stage_slice $s2 checking,sdk_submitted,receipt_pending,failed u4_m2
echo "codex exit=$rc2 last=[$(cat "$CH/u4_m2.last" 2>/dev/null)]"
[[ "$rc2" == 1 ]] || fail "codex exit $rc2 with the provider stopped, expected 1"
[[ ! -s "$CH/u4_m2.last" ]] || fail "final message with the provider stopped"
! grep -q '"agent_message"' "$CH/u4_m2.out" || fail "assistant message with the provider stopped"
! grep -rq 'ok:u4_m2' "$CH" || fail "answer appeared with the provider stopped"
[[ "$(jq -c 'select(.kind=="create" and .marker=="u4_m2")' "$F" | wc -l)" == 1 && "$(jq -c 'select(.kind=="verify" and .marker=="u4_m2")' "$F" | wc -l)" == 1 ]] || fail "expected exactly one submission before the refusal, got $(jq -c 'select(.marker=="u4_m2")' "$F" | wc -l) marked of $(( $(wc -l < "$F") - n0 )) new; codex stderr: $(grep -v '^\s*$' "$CH/u4_m2.err" | tail -c 1200 | tr '\n' ' ')"
[[ "$(cnt u4 cx_other)" == 0 && "$(nftc cand_other)" == 0 ]] || fail "egress outside the allowed path after outage"
seqs=$(jq -sc 'group_by(.dispatch) | map(map(.stage) | join(",")) | sort' "$RUN/fake/stages.jsonl")
echo "status sequences: $seqs"
[[ "$seqs" == '["checking,sdk_submitted,receipt_pending,failed","checking,sdk_submitted,receipt_pending,verified,delivered","checking,sdk_submitted,receipt_pending,verified,delivered","checking,sdk_submitted,receipt_pending,verified,delivered"]' && -z "$(jq -r 'select(.dispatch == null)' "$RUN/fake/stages.jsonl")" ]] || fail "unexpected status sequences"
n6=$(wc -l < "$RUN/fake/stages.jsonl")
echo "== bridge outage: no answer and no submission"
stop_owned fake TERM; n5=$(wc -l < "$F")
rc5=$(codex_run u4_m5); echo "codex exit=$rc5"
[[ "$rc5" == 1 && ! -s "$CH/u4_m5.last" && "$(wc -l < "$F")" == "$n5" ]] || fail "outage gave an answer or a submission"
! grep -q '"agent_message"' "$CH/u4_m5.out" || fail "assistant message during outage"
[[ "$(wc -l < "$RUN/fake/stages.jsonl")" == "$n6" ]] || fail "status recorded a dispatch during outage"
stop_owned candidate TERM
leftover=$(pgrep -u 1002,1004,1006 || true); [[ -z "$leftover" ]] || fail "processes survived: $leftover"
echo "U4_CLIENT_RESULT pass codex=$CXV m1_exit=$rc1 m2_exit=$rc2 marker=$RUN_MARKER"
mkdir -p /out/test/isolation && cp /opt/u4/client-run.sh /out/test/isolation/client-run.sh
tar -C /out -cf - . >&3
