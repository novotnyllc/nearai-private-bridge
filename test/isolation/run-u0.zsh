#!/bin/zsh
# Host-side launcher for the U0 isolation harness. Builds from an allowlisted context and runs one
# disposable offline Linux arm64 container. Passes no host environment, mounts or ports.
set -euo pipefail
timeout --version 2>/dev/null | grep -q GNU || { echo "GNU timeout (coreutils) is required" >&2; exit 2; }
repo=${0:A:h:h:h}
run="nearai-u0-$(date +%s)-$RANDOM"
image="nearai-u0-ocx:$run"
ctx=$(mktemp -d /tmp/nearai-u0-ctx.XXXXXX)
cleanup() { rm -rf "$ctx"; }
trap cleanup EXIT
# Read-only host listener metadata: refuse if any port the guest pins is in use on the host.
host_listen=$(timeout -k 3 20 netstat -anv -p tcp | awk '$6=="LISTEN"{print $4}')
for p in 28141 28142 28143 28144 28151; do
  if print -r -- "$host_listen" | grep -Eq "[.:]$p\$"; then echo "host port $p in use; refusing" >&2; exit 72; fi
done
cp "$repo"/package.json "$repo"/package-lock.json "$repo"/*.mjs "$repo"/launcher-linux.py "$repo"/ocx-settings.json "$ctx/"
cp "$repo/test/isolation/Dockerfile" "$ctx/Dockerfile"
mkdir "$ctx/harness"; cp "$repo"/test/isolation/{u0-run.sh,u3-bridge.sh,u3-driver.mjs} "$ctx/harness/"; chmod 755 "$ctx/harness/u0-run.sh"
(cd "$ctx" && find . -type f | sort | xargs shasum -a 256) | tee /dev/stderr | shasum -a 256 | sed 's/^/input tree digest /'
timeout -k 3 600 container build --platform linux/arm64 --progress plain -t "$image" "$ctx"
# Guest-only capabilities for the network namespace and uid drop; workloads run without them.
rc=0
timeout -k 3 300 container run --name "$run" --rm --init --platform linux/arm64 --network none --no-dns \
  --cap-drop ALL --cap-add CAP_SYS_ADMIN --cap-add CAP_NET_ADMIN --cap-add CAP_SETUID --cap-add CAP_SETGID \
  --cap-add CAP_SETPCAP --cap-add CAP_CHOWN --cap-add CAP_FOWNER --cap-add CAP_DAC_OVERRIDE --cap-add CAP_KILL \
  --cap-add CAP_SYS_PTRACE --tmpfs /scratch -e RUN_MARKER="$run" "$image" /opt/u0/harness/u0-run.sh || rc=$?
if ! left=$(timeout -k 3 30 container list --all --quiet); then echo "container list failed; cleanup unproven" >&2; rc=71
elif print -r -- "$left" | grep -qx "$run"; then echo "container $run was not removed" >&2; rc=71
else echo "container $run removed"; fi
if ! timeout -k 3 60 container image delete "$image" >/dev/null; then echo "image $image could not be deleted" >&2; rc=73
elif ! images=$(timeout -k 3 30 container image list); then echo "image list failed; removal unproven" >&2; rc=73
elif print -r -- "$images" | grep -q " $run "; then echo "image $image still present" >&2; rc=73
else echo "image $image removed"; fi
echo "run=$run exit=$rc"
exit $rc
