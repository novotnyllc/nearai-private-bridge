#!/bin/zsh
# Live abliterated-only candidate. Builds one image from an allowlisted snapshot of the committed HEAD, starts
# one detached disposable guest, proves egress isolation, then hands the NEAR key to live-run.sh on stdin.
# Usage: <one-line key> | test/isolation/run-live.zsh
# Ordered stop from another shell: container exec <guest> /opt/u0/harness/live-run.sh stop
set -euo pipefail
exec 3<&0 0</dev/null  # the key stays on fd 3; only the final exec receives it
[[ ! -t 3 ]] || { echo "refusing: pipe the key on stdin" >&2; exit 72; }
repo=${0:A:h:h:h}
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
  echo "guest $run isolated; starting live-run"
}
prepare 3<&-
timeout -k 3 1200 container exec -i "$run" /opt/u0/harness/live-run.sh <&3 3<&- || rc=$?
exec 3<&-
