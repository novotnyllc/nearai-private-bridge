#!/bin/zsh
# Live candidate for the account's discovered TEE models. Builds one image from an allowlisted snapshot of the committed HEAD, starts
# one detached disposable guest, proves egress isolation, then hands the NEAR key to live-run.sh on stdin.
# Usage: <one-line key> | test/isolation/run-live.zsh [--refresh]
#   --refresh skips importing the sealed catalog cache; it is still exported after LIVE_READY.
# Ordered stop from another shell: container exec <guest> /opt/u0/harness/live-run.sh stop
set -euo pipefail
exec 3<&0 0</dev/null  # the key stays on fd 3; only the final exec receives it
[[ ! -t 3 ]] || { echo "refusing: pipe the key on stdin" >&2; exit 72; }
refresh=0
case "${1:-}" in --refresh) refresh=1; shift;; "") ;; *) echo "usage: run-live.zsh [--refresh]" >&2; exit 64;; esac
(( $# == 0 )) || { echo "usage: run-live.zsh [--refresh]" >&2; exit 64; }
repo=${0:A:h:h:h}
# Sealed catalog cache: opaque single-line base64 from the bridge, no key; optional, errors are nonfatal.
cache_dir=$HOME/Library/Caches/nearai-private-bridge cache=$HOME/Library/Caches/nearai-private-bridge/models.enc
blob_ok() { (( ${#1} > 0 && ${#1} <= 262144 )) && [[ $1 =~ '^[A-Za-z0-9+/]+={0,2}$' ]]; }
import_cache() {
  local blob
  [[ -d $cache_dir && ! -L $cache_dir && -f $cache && ! -L $cache ]] || return 0
  [[ "$(stat -f '%u %Lp' "$cache_dir")" == "$UID 700" && "$(stat -f '%u %Lp' "$cache")" == "$UID 600" ]] || { echo "catalog cache: bad owner or mode, skipped" >&2; return 0; }
  (( $(stat -f %z "$cache") <= 262145 )) || { echo "catalog cache: too large, skipped" >&2; return 0; }
  blob=$(<"$cache"); blob_ok "$blob" || { echo "catalog cache: malformed, skipped" >&2; return 0; }
  print -r -- "$blob" | timeout -k 3 30 container exec -i "$run" sh -c 'umask 077; f=/run/nearai-catalog/models.enc; head -c 262145 > "$f.tmp" && chown 2001:2001 "$f.tmp" && mv -f "$f.tmp" "$f"' \
    || echo "catalog cache: import failed, continuing" >&2
}
export_cache() {
  local blob tmp
  timeout -k 3 30 container exec "$run" sh -c 'test "$(hostname)" = "$RUN_MARKER"' || { echo "catalog cache: guest identity, not exported" >&2; return 0; }
  blob=$(timeout -k 3 30 container exec "$run" sh -c 'f=/run/nearai-catalog/models.enc; test -f "$f" && test ! -L "$f" && test "$(stat -c %s "$f")" -le 262145 && cat "$f"') || { echo "catalog cache: none to export" >&2; return 0; }
  blob_ok "$blob" || { echo "catalog cache: malformed export, not saved" >&2; return 0; }
  [[ ! -L $cache_dir ]] || { echo "catalog cache: dir is a symlink, not saved" >&2; return 0; }
  mkdir -p -m 700 "$cache_dir" && [[ "$(stat -f '%u %Lp' "$cache_dir")" == "$UID 700" ]] || { echo "catalog cache: bad dir, not saved" >&2; return 0; }
  tmp=$(mktemp "$cache_dir/.models.enc.XXXXXX") || return 0
  { print -r -- "$blob" > "$tmp" && chmod 600 "$tmp" && mv -f "$tmp" "$cache"; } || { rm -f "$tmp"; echo "catalog cache: save failed" >&2; }
}
run="nearai-live-$(uuidgen 3<&- </dev/null | tr 'A-Z' 'a-z' 3<&-)"
image="nearai-live:${run#nearai-live-}"
ctx=
built=0 started=0 rc=0
cleanup() {
  local st=$?
  exec 3<&- 0</dev/null
  (( rc != 0 )) || rc=$st
  [[ -z "$ctx" ]] || rm -rf "$ctx"
  if (( started )); then
    timeout -k 3 60 container stop "$run" >/dev/null 2>&1 3<&- || true
    if ! left=$(timeout -k 3 30 container list --all --quiet 3<&-); then echo "container list failed; cleanup unproven" >&2; rc=71
    elif print -r -- "$left" | grep -qx "$run"; then echo "container $run was not removed" >&2; rc=71; fi
  fi
  if (( built )); then
    timeout -k 3 30 container image delete "$image" >/dev/null 2>&1 3<&- || true
    if ! imgs=$(timeout -k 3 30 container image list 3<&-); then echo "image list failed; cleanup unproven" >&2; rc=71
    elif print -r -- "$imgs" | awk '{print $1":"$2}' | grep -qx "$image"; then echo "image $image was not removed" >&2; rc=71; fi
  fi
  echo "run=$run exit=$rc"
  exit $rc
}
trap cleanup EXIT
trap 'rc=130; exit 130' INT TERM
refuse() { rc=$1; echo "refusing: $2" >&2; exit $1; }
prepare() {
  [[ -z "$(git -C "$repo" status --porcelain)" ]] || refuse 72 "uncommitted changes"
  local host_listen p
  host_listen=$(timeout -k 3 20 netstat -anv -p tcp | awk '$6=="LISTEN"{print $4}')
  for p in 19437 28142; do if print -r -- "$host_listen" | grep -Eq "[.:]$p\$"; then refuse 72 "host port $p in use"; fi; done
  if timeout -k 3 30 container list --all --quiet | grep -qx "$run"; then refuse 72 "guest name exists"; fi
  rev=$(git -C "$repo" rev-parse HEAD)
  ctx=$(mktemp -d /tmp/nearai-live-ctx.XXXXXX)
  git -C "$repo" archive "$rev" package.json package-lock.json launcher-linux.py ocx-settings.json \
    $(git -C "$repo" ls-tree --name-only "$rev" | grep -E '^[^/]+\.mjs$') test/isolation | tar -x -C "$ctx"
  [[ -f "$ctx/test/isolation/setup-linux.sh" ]] || refuse 72 "test/isolation/setup-linux.sh missing at $rev"
  mkdir "$ctx/harness"
  cp "$ctx/test/isolation/"{egress.sh,setup-linux.sh,live-run.sh} "$ctx/harness/"
  [[ ! -f "$ctx/test/isolation/run-client.sh" ]] || cp "$ctx/test/isolation/run-client.sh" "$ctx/harness/"
  chmod 755 "$ctx/harness/"*
  mv "$ctx/test/isolation/Dockerfile" "$ctx/Dockerfile"
  rm -rf "$ctx/test"
  # Release image only: stock Codex CLI 0.178.0, lifecycle scripts off, linux-arm64 integrity pinned.
  cat >> "$ctx/Dockerfile" <<'EOF'
WORKDIR /opt/u4/p
RUN set -eu; npm install --ignore-scripts --no-audit --no-fund @openai/codex@0.178.0; \
  test "$(jq -r .version node_modules/@openai/codex/package.json)" = 0.178.0; \
  test "$(jq -r '.packages["node_modules/@openai/codex-linux-arm64"].integrity' package-lock.json)" = \
    "sha512-gWK0bE5DGVbjihSwp/gC60ihEdEx+Sdyth1mR8xojzFkLIjG24qP+5wKHPCm18/yYvudQKiey0z9KxC+ZsY5kQ=="; \
  rm -rf /root/.npm; chmod -R a+rX,go-w /opt/u4
WORKDIR /opt/u0/app
EOF
  echo "rev $rev inputs sha256 $(cd "$ctx" && find . -type f | LC_ALL=C sort | xargs shasum -a 256 | shasum -a 256 | cut -c1-64)"
  timeout -k 3 900 container build --platform linux/arm64 --progress plain -t "$image" "$ctx" >&2
  built=1
  timeout -k 3 60 container run -d --name "$run" --rm --init --platform linux/arm64 \
    --cap-drop ALL --cap-add CAP_NET_ADMIN --cap-add CAP_SETUID --cap-add CAP_SETGID --cap-add CAP_SETPCAP \
    --cap-add CAP_CHOWN --cap-add CAP_FOWNER --cap-add CAP_DAC_OVERRIDE --cap-add CAP_KILL --cap-add CAP_SYS_PTRACE \
    -e RUN_MARKER="$run" "$image" sleep 1800 >/dev/null
  started=1
  timeout -k 3 30 container exec "$run" sh -c 'test "$(hostname)" = "$RUN_MARKER" && test "$(id -u)" = 0' || refuse 70 "guest identity"
  timeout -k 3 120 container exec "$run" bash /opt/u0/harness/egress.sh || refuse 70 "egress proof"
  timeout -k 3 30 container exec "$run" sh -c '/usr/sbin/nft list chain inet egress out | grep -q "policy drop" && test -z "$(ss -Hltn)"' \
    || refuse 70 "pinned policy or listener check"
  timeout -k 3 30 container exec "$run" install -d -o 2001 -g 2001 -m 700 /run/nearai-catalog || refuse 70 "catalog dir"
  (( refresh )) || import_cache
  echo "guest $run isolated; starting live-run"
}
prepare 3<&-
exported=0
set +e
timeout -k 3 1200 container exec -i "$run" /opt/u0/harness/live-run.sh <&3 3<&- | while IFS= read -r line || [[ -n $line ]]; do
  print -r -- "$line"
  if [[ $line == *LIVE_READY* ]] && (( ! exported )); then exported=1; export_cache 3<&- </dev/null; fi
done
ps=(${pipestatus[@]})
set -e
rc=${ps[1]}; (( rc != 0 || ps[2] == 0 )) || rc=${ps[2]}
exec 3<&-
