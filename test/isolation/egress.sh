#!/usr/bin/env bash
# U2 live egress guard. Runs as guest root inside a disposable container only. Pins three public
# hosts, allows only the verifier uid to reach them on TCP 443, proves the policy with nft counters,
# then makes TLS-only connections and one unauthenticated catalog GET. No credentials, no inference.
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fail() { echo "EGRESS_REFUSE: $*" >&2; exit 70; }
[[ "$(id -u)" == 0 && -n "${RUN_MARKER:-}" && "$(hostname)" == "${RUN_MARKER}" ]] || fail "not the disposable guest"
HOSTS=(cloud-api.near.ai nras.attestation.nvidia.com api.trustedservices.intel.com certificates.trustedservices.intel.com kdsintf.amd.com)
VERIFIER=2001 CANDIDATE=2002

# One DNS resolution before the policy, IPv4 only, then files-only lookup.
pins=(); : > /tmp/hosts.pinned
for h in "${HOSTS[@]}"; do
  ip4=$(getent ahostsv4 "$h" | awk '$2=="STREAM"{print $1; exit}'); [[ -n "$ip4" ]] || fail "no IPv4 for $h"
  echo "$ip4 $h" >> /tmp/hosts.pinned; pins+=("$ip4")
done
{ echo "127.0.0.1 localhost"; cat /tmp/hosts.pinned; } > /etc/hosts
echo "hosts: files" > /etc/nsswitch.conf; : > /etc/resolv.conf
set_ips=$(IFS=,; echo "${pins[*]}")
nft -f - <<NFT || fail "nft policy"
table inet egress {
  counter verifier_pinned {}
  counter candidate_denied {}
  counter dns_denied {}
  counter other_denied {}
  chain out {
    type filter hook output priority 0; policy drop;
    oif "lo" accept
    ct state established,related accept
    meta skuid $VERIFIER ip daddr { $set_ips } tcp dport 443 ct state new counter name verifier_pinned accept
    meta skuid $CANDIDATE counter name candidate_denied drop
    udp dport 53 counter name dns_denied drop
    tcp dport 53 counter name dns_denied drop
    counter name other_denied drop
  }
}
NFT
nftc() { nft -j list counter inet egress "$1" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).nftables[1].counter.packets))'; }
echo "pinned: $(tr '\n' ';' < /tmp/hosts.pinned)"
[[ "$(nft list chain inet egress out | grep -c 'policy drop')" == 1 ]] || fail "default drop missing"

as() { local u=$1; shift; setpriv --reuid=$u --regid=$u --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp "$@"; }
probe() { # uid host port -> ok/blocked
  as "$1" node -e '
    const s = require("node:net").connect({ host: process.argv[1], port: +process.argv[2], family: 4, timeout: 3000 });
    s.on("connect", () => { console.log("ok"); s.destroy(); }); s.on("timeout", () => { console.log("blocked"); s.destroy(); });
    s.on("error", () => console.log("blocked"));' "$2" "$3"
}

# Isolation proof before any metadata request.
c0=$(nftc candidate_denied); d0=$(nftc dns_denied); o0=$(nftc other_denied)
[[ "$(probe $CANDIDATE cloud-api.near.ai 443)" == blocked ]] || fail "candidate reached pinned host"
[[ "$(probe $VERIFIER 1.1.1.1 443)" == blocked ]] || fail "verifier reached unpinned IP"
[[ "$(probe $VERIFIER cloud-api.near.ai 80)" == blocked ]] || fail "verifier reached port 80"
as $VERIFIER node -e 'const s=require("node:dgram").createSocket("udp4");s.send(Buffer.alloc(12),53,"8.8.8.8",()=>s.close())' || true
getent hosts example.com >/dev/null && fail "name lookup outside pins"
[[ -z "$(ip -6 addr show scope global 2>/dev/null)" ]] && echo "ipv6: no global address" || echo "ipv6: global address present, covered by inet default drop"
c1=$(nftc candidate_denied); d1=$(nftc dns_denied); o1=$(nftc other_denied)
(( c1 > c0 && d1 > d0 && o1 > o0 )) || fail "counters did not move: candidate $c0->$c1 dns $d0->$d1 other $o0->$o1"
echo "isolation: candidate_denied $c0->$c1 dns_denied $d0->$d1 other_denied $o0->$o1"

# TLS only to evidence endpoints: handshake, report, close. No HTTP request is sent.
v0=$(nftc verifier_pinned)
for h in nras.attestation.nvidia.com api.trustedservices.intel.com certificates.trustedservices.intel.com kdsintf.amd.com; do
  as $VERIFIER node -e '
    const s = require("node:tls").connect({ host: process.argv[1], servername: process.argv[1], port: 443, timeout: 15000 }, () => {
      console.log("tls", process.argv[1], s.authorized ? "authorized" : "UNAUTHORIZED", s.getProtocol(), JSON.stringify(s.getEphemeralKeyInfo()));
      done = true; process.exitCode = s.authorized ? 0 : 1; s.end(); });
    let done = false; // a reset after a completed handshake does not change the result
    s.on("timeout", () => { if (!done) { console.log("tls timeout"); process.exitCode = 1; } s.destroy(); });
    s.on("error", (e) => { if (!done) { console.log("tls error", e.code); process.exitCode = 1; } });' "$h" || fail "tls to $h"
done

# One public unauthenticated catalog GET: no redirects, identity coding, 16 MiB cap, 15 s.
as $VERIFIER node -e '
  const req = require("node:https").get("https://cloud-api.near.ai/v1/models", { headers: { "accept-encoding": "identity", accept: "application/json" }, timeout: 15000, agent: false }, (res) => {
    const g = res.socket.getEphemeralKeyInfo();
    if (res.statusCode !== 200) { console.log("catalog status", res.statusCode); process.exit(1); }
    if ((res.headers["content-encoding"] ?? "identity") !== "identity") { console.log("catalog coding refused"); process.exit(1); }
    let n = 0; const parts = [];
    res.on("data", (c) => { n += c.length; if (n > 16 * 1024 * 1024) { console.log("catalog too large"); process.exit(1); } parts.push(c); });
    res.on("end", () => {
      const rows = JSON.parse(Buffer.concat(parts)).data ?? [];
      console.log("catalog tls", JSON.stringify(g), "rows", rows.length);
      for (const r of rows.filter((r) => JSON.stringify(r.id ?? r.modelId ?? "").includes("1214"))) console.log("row", JSON.stringify(r).slice(0, 2500));
    });
  });
  req.on("timeout", () => { console.log("catalog timeout"); req.destroy(); process.exit(1); });
  req.on("error", (e) => { console.log("catalog error", e.code); process.exit(1); });' || fail "catalog"
v1=$(nftc verifier_pinned); c2=$(nftc candidate_denied)
echo "verifier_pinned $v0->$v1, candidate_denied $c1->$c2"
[[ "$c2" == "$c1" ]] || fail "candidate traffic during live stage"
echo "EGRESS_OK"
