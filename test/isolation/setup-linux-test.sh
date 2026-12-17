#!/usr/bin/env bash
# Guest test for setup-linux.sh in a loopback-only namespace with a synthetic key. No real key, no network.
set -euo pipefail
fail() { echo "SETUP_TEST_FAIL: $*" >&2; exit 70; }
[[ "$(hostname)" == "${RUN_MARKER:-unset}" ]] || fail "run marker"
self=$(realpath "$0")
if [[ "${IN_NS:-}" != 1 ]]; then exec env -i PATH=/usr/local/bin:/usr/bin:/bin RUN_MARKER="$RUN_MARKER" IN_NS=1 unshare --net --fork "$self"; fi
ip link set lo up
[[ "$(ip -o link | awk -F': ' '{print $2}' | tr '\n' ' ')" == "lo " && -z "$(ip route)" ]] || fail "not loopback only"
S=$(dirname "$self")/setup-linux.sh; R=/scratch/live-run
# Offline stub app: the real launcher plus a bridge stub that answers the HMAC challenge and serves the fixture catalog only with the bearer.
cat > /opt/u0/app/bridge.mjs <<'STUB'
import fs from "fs"; import http from "http"; import c from "crypto";
const d = fs.readFileSync(4, "utf8").trim();
http.createServer((q, s) => { if (q.method !== "GET") { fs.appendFileSync("/tmp/stub-nonget", q.method + "\n"); s.statusCode = 405; return s.end(); } const ch = q.headers["x-ocx-nearai-challenge"];
  if (ch) { s.writeHead(403, {"x-ocx-nearai-proof": c.createHmac("sha256", Buffer.from(d, "hex")).update(ch).digest("base64url")}); return s.end(); }
  s.setHeader("content-type", "application/json");
  if (c.createHash("sha256").update((q.headers.authorization || "").replace(/^Bearer /, "")).digest("hex") !== d) { s.statusCode = 401; return s.end(); }
  s.end(fs.readFileSync("/opt/u0/app/fixture.json")); }).listen({fd: 3});
STUB
chmod 644 /opt/u0/app/bridge.mjs  # disposable guest only: stub replaces the real bridge
fixture() { jq -n --args '{object:"list", data:[$ARGS.positional[] | {id:., object:"model"}]}' "$@" > /opt/u0/app/fixture.json; chmod 644 /opt/u0/app/fixture.json; }
IDS=(zai-org/GLM-5-TEE deepseek-ai/Model-A-TEE qwen/Qwen3-TEE)
for neg in empty dup; do
  case $neg in empty) fixture;; dup) fixture "${IDS[0]}" "${IDS[0]}";; esac
  rc=0; exec 5< <(openssl rand -hex 24); bash "$S" start /scratch/neg-$neg < /dev/null > /dev/null 2>&1 || rc=$?; exec 5<&-
  [[ $rc == 70 ]] || fail "$neg catalog start exit $rc"
  [[ -z "$(pgrep -u 2001,2002 || true)" && -z "$(ss -Hltn "sport = :19437")" ]] || fail "$neg catalog left processes"
  ! /usr/sbin/nft list table inet nearai_ingress >/dev/null 2>&1 || fail "$neg catalog left ingress table"
done
echo "empty and duplicate catalogs refused with no client admission"
fixture "${IDS[@]}"
reach() { setpriv --reuid=$1 --regid=$1 --clear-groups --no-new-privs env -i PATH=/usr/local/bin:/usr/bin:/bin node -e 'const s=require("net").connect(+process.argv[1],"127.0.0.1");s.setTimeout(1500,()=>{console.log("no");process.exit()});s.on("connect",()=>{console.log("yes");process.exit()});s.on("error",()=>{console.log("no");process.exit()})' $2; }
mkdir -m 700 "$R"
exec 5< <(openssl rand -hex 24); KP=$(readlink /proc/$$/fd/5)  # key pipe identity captured before start
out=$(bash "$S" start "$R" < /dev/null 2>&1) || fail "start: $(tail -6 <<<"$out" | cut -c1-160)"
[[ "$out" == *"SETUP_READY ocx=19437 bridge=28142"* ]] || fail "no ready line"
grep '^readback extra' <<<"$out" || true
[[ ! -e /tmp/stub-nonget ]] || fail "stub received a non-GET request"; echo "stub saw GET only"
got=$(setpriv --reuid=1006 --regid=1006 --clear-groups --no-new-privs env -i PATH=/usr/local/bin:/usr/bin:/bin node -e 'fetch("http://127.0.0.1:19437/v1/models").then(r=>r.json()).then(j=>console.log(JSON.stringify(j.data.map(m=>m.id).filter(i=>i.startsWith("nearai/")).map(i=>i.slice(7)).sort())))')
[[ "$got" == "$(printf '%s\n' "${IDS[@]}" | sort | jq -R . | jq -sc .)" ]] || fail "client nearai/ list differs from fixture"
[[ ! -e "$R/models.json" ]] || fail "models.json written"
echo "start: SETUP_READY, OCX nearai/ list equals the keyed bridge catalog of ${#IDS[@]} ids"
read -r opid _ < "$R/ocx.id"; read -r lpid _ < "$R/bridge.id"
exec 5<&-
[[ $KP == pipe:* ]] || fail "key pipe identity"
for p in $(pgrep -u 2002); do for f in /proc/$p/fd/*; do [[ "$(readlink "$f")" != "$KP" ]] || fail "ocx process $p holds the key pipe"; done; done
B=$(cat "$R/bearer"); for p in /proc/[0-9]*; do tr '\0' ' ' < $p/cmdline 2>/dev/null | grep -qF "$B" && fail "bearer in argv"; tr '\0' '\n' < $p/environ 2>/dev/null | grep -qF "$B" && fail "bearer in env"; done
echo "bearer absent from argv and env; ocx has no key pipe"
[[ "$(stat -c %u:%a "$R/bearer")" == 2002:600 ]] || fail "bearer mode"
r=$(reach 1006 19437) ; [[ $r == yes ]] || fail "client 1006 cannot reach ocx"
r=$(reach 1006 28142) ; [[ $r == no ]] || fail "client 1006 reaches bridge"
r=$(reach 3000 19437) ; [[ $r == no ]] || fail "other uid reaches ocx"
r=$(reach 3000 28142) ; [[ $r == no ]] || fail "other uid reaches bridge"
r=$(reach 0 28142) ; [[ $r == no ]] || fail "root reaches bridge"
echo "ingress: 1006->ocx yes, 1006->bridge no, other uid no, root->bridge no"
jq -c '{defaultProvider, providers: (.providers|keys)}' "$R/readback.json"
rc=0; "$S" start "$R" 5< <(echo x) >/dev/null 2>&1 || rc=$?; [[ $rc == 70 ]] || fail "second start on used dir exit $rc"
echo "second start refused (70)"
rc=0; "$S" stop /scratch/not-a-run >/dev/null 2>&1 || rc=$?; [[ $rc == 70 ]] || fail "stop on arbitrary dir exit $rc"
mkdir -m 700 /scratch/fake-run; echo x > /scratch/fake-run/marker; rc=0; "$S" stop /scratch/fake-run >/dev/null 2>&1 || rc=$?; [[ $rc == 70 ]] || fail "stop on marker-only dir exit $rc"
[[ "$(stat -c %a "$R/readback.json")" == 600 ]] || fail "readback mode"
echo "stop refuses arbitrary and marker-only dirs; readback 600"
"$S" stop "$R" | grep -qx SETUP_STOPPED || fail "stop"
sleep 0.5; [[ -z "$(pgrep -u 2001,2002 || true)" ]] || fail "processes survived"
[[ -z "$(ss -Hltn "sport = :19437")$(ss -Hltn "sport = :28142")" ]] || fail "ports still bound"
! /usr/sbin/nft list table inet nearai_ingress >/dev/null 2>&1 || fail "ingress table left"
[[ ! -e "$R/bearer" ]] || fail "bearer kept after stop"
[[ "$(stat -c %u "$R/marker")" == 0 ]] || fail "marker owner"
echo "stop: ocx then bridge, ports free, table removed, bearer removed"
R2=/scratch/live-run-2
out=$("$S" start "$R2" 5< <(openssl rand -hex 24) < /dev/null 2>&1) || fail "relaunch: $(tail -1 <<<"$out")"
"$S" stop "$R2" | grep -qx SETUP_STOPPED || fail "relaunch stop"
echo "relaunch in a new empty dir: ready and stopped"
echo SETUP_TEST_OK
