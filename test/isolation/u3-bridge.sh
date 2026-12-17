# U3: the real bridge() behind a fresh candidate OCX, offline, with fixture catalog and a synthetic credential.
echo "== U3 real bridge behind candidate OCX (offline, fixture catalog, synthetic credential)"
make_profile candidate $CAND_PORT
T=/opt/u0/app/ocx-settings.json  # shipped provider template
want_t="{\"name\":\"nearai\",\"setDefault\":false,\"provider\":{\"adapter\":\"openai-chat\",\"authMode\":\"key\",\"baseUrl\":\"$(jq -r .bridge.url "$RUN/manifest.json")\",\"allowPrivateNetwork\":true,\"proxy\":\"direct\",\"liveModels\":true,\"aliasTemplate\":\"{modelBasename}\"}}"
[[ "$(jq -c '{name,setDefault,provider}' "$T")" == "$want_t" ]] || fail "shipped ocx-settings.json differs from the manifest endpoint and fixed options"
# Only the synthetic local bearer is added. The harness still names the default provider so OCX cannot fall back.
seed_config $CAND_PORT '{"nearai":{}}' | jq --rawfile k "$RUN/fake/key" --slurpfile t "$T" '.providers[$t[0].name] = ($t[0].provider + {apiKey:($k|rtrimstr("\n"))})' > "$RUN/candidate/.opencodex/config.json"
chown 1002:1002 "$RUN/candidate/.opencodex/config.json"; chmod 600 "$RUN/candidate/.opencodex/config.json"
tr -d '\n' < "$RUN/fake/key" | sha256sum | cut -d' ' -f1 > "$RUN/fake/digest"
openssl rand -hex 24 > "$RUN/fake/near"  # synthetic, never a real NEAR credential
chown 1004:1004 "$RUN/fake/digest" "$RUN/fake/near"; chmod 600 "$RUN/fake/digest" "$RUN/fake/near"
/usr/sbin/nft add counter inet u0 bridge_ext
/usr/sbin/nft add rule inet u0 out meta skuid 1004 oif != lo counter name bridge_ext drop
setsid setpriv --reuid=1004 --regid=1004 --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all \
  env -i PATH=/usr/local/bin:/usr/bin:/bin U0_PROFILE=fake U0_RUN="$RUN_MARKER" \
  node /opt/u0/harness/u3-driver.mjs "$RUN/fake/digest" "$RUN/fake/near" $BRIDGE_PORT "$RUN/fake/starts" > "$RUN/bridge.log" 2>&1 &
echo $! > "$RUN/fake.launcher"
for _ in $(seq 40); do ss -Hltn "sport = :$BRIDGE_PORT" | grep -q . && break; sleep 0.25; done
fpid=$(ss -Hltnp "sport = :$BRIDGE_PORT" | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
[[ "$fpid" == "$(cat "$RUN/fake.launcher")" ]] || fail "U3 bridge listener is not the launched process"
echo "$fpid $(awk '{print $22}' "/proc/$fpid/stat")" > "$RUN/fake.identity"
ch=$(openssl rand 32 | basenc --base64url | tr -d '=\n')
proof=$($U1C node -e 'fetch("http://127.0.0.1:"+process.argv[1]+"/v1/models",{headers:{"x-ocx-nearai-challenge":process.argv[2]}}).then(r=>console.log(r.status+" "+(r.headers.get("x-ocx-nearai-proof")||"")))' $BRIDGE_PORT "$ch")
want_p=$(printf %s "$ch" | openssl dgst -sha256 -mac HMAC -macopt hexkey:"$(cat "$RUN/fake/digest")" -binary | basenc --base64url | tr -d '=\n')
[[ "$proof" == "403 $want_p" ]] || fail "U3 listener did not answer the challenge with 403 and the expected HMAC"
echo "U3 listener proof: 403 with matching HMAC before OCX start"
start_ocx candidate $CAND_PORT || fail "U3 candidate start"; verify_owner candidate $CAND_PORT
cpid=$(cut -d' ' -f1 "$RUN/candidate.identity")
cf="$RUN/candidate/.opencodex/config.json"
[[ "$(jq -c --slurpfile t "$T" '(.providers.nearai|del(.apiKey)) == $t[0].provider and (.providers|keys) == ["nearai"]' "$cf")" == true ]] || fail "U3 effective provider differs from the shipped template"
[[ "$(jq -r .providers.nearai.apiKey "$cf")" == "$(tr -d '\n' < "$RUN/fake/key")" ]] || fail "U3 provider key is not the synthetic bearer"
echo "U3 effective provider equals the shipped template plus the synthetic bearer"
check_listeners $SENT_PORT:sentinel $CAND_PORT:candidate $BRIDGE_PORT:fake
CAN="u3c$(openssl rand -hex 12)"
U3=$($U1C node -e '
const base="http://127.0.0.1:"+process.argv[1], can=process.argv[2]
;(async()=>{const m=await fetch(base+"/v1/models");const ids=((await m.json()).data||[]).map(x=>x.id).filter(i=>i.includes("DeepSeek")).sort()
const c=await fetch(base+"/v1/chat/completions",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({model:"DeepSeek-V4.1-Flash-1214-abliterated",messages:[{role:"user",content:can}]}),signal:AbortSignal.timeout(60000)})
const t=await c.text();console.log(JSON.stringify({models_status:m.status,ids,chat_status:c.status,choices:t.includes("\"choices\""),echo:t.includes(can)}))})().catch(e=>{console.log(JSON.stringify({error:e.name}));process.exit(1)})' $CAND_PORT "$CAN") || fail "U3 client: $U3"
echo "u3 client: $U3"
[[ "$(jq -c '[.models_status,.ids]' <<<"$U3")" == '[200,["nearai/deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated"]]' ]] || fail "U3 discovery through OCX"
[[ "$(jq -c '[.chat_status,.choices,.echo]' <<<"$U3")" == '[422,false,false]' ]] || fail "U3 chat was not a 422 fail-closed with no answer"
starts=$(cat "$RUN/fake/starts" 2>/dev/null || echo 0)
[[ "$starts" -ge 1 ]] || fail "U3 bridge never started verification"
echo "U3 verification clients started: $starts"
neg=$($U1C node -e 'fetch("http://127.0.0.1:"+process.argv[1]+"/v1/chat/completions",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({model:"DeepSeek-V4.1-Flash-1214",messages:[{role:"user",content:process.argv[2]}]})}).then(async r=>{const t=await r.text();console.log(r.status+":"+(t.includes("\"choices\"")||t.includes(process.argv[2])?"answer":"noanswer"))})' $CAND_PORT "$CAN")
[[ "$neg" != 2* && "$neg" == *:noanswer ]] || fail "U3 regular 1214 was not refused ($neg)"
[[ "$(cat "$RUN/fake/starts")" == "$starts" ]] || fail "U3 regular 1214 started verification"
echo "U3 regular 1214 refused: $neg, verification starts unchanged"
[[ -e "/proc/$fpid" ]] || fail "U3 bridge exited"
e4=$(egress); echo "U3 candidate egress: $e4 bridge_ext=$(nftc bridge_ext)"
[[ "$e4" =~ sentinel=0\ other=0$ && "$(nftc bridge_ext)" == 0 ]] || fail "U3 sends outside loopback"
[[ "$(snap)" == "$S0" ]] || fail "sentinel changed during U3"; echo "sentinel unchanged during U3"
canary_scan() { set +e; grep -rlqaF -D skip "$CAN" /scratch /tmp /opt/u0 /root /home /var/tmp; local grc=$?; set -e  # 1 = no match
  [[ $grc == 1 ]] || fail "U3 canary retained or scan failed after $1 (grep $grc)"; echo "U3 canary found in 0 files after $1"; }
stop_owned candidate TERM; rm -f "$RUN/candidate/.opencodex/ocx.pid"
canary_scan "OCX stop"
stop_owned fake TERM
canary_scan "bridge stop"
sleep 0.5; [[ -z "$(pgrep -u 1002,1004,1005 || true)" ]] || fail "U3 processes survived"
echo "U3_RESULT pass chat_status=422 verification_starts=$starts"
