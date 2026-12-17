# Codex CLI on Linux: client qualification and privacy

This page records the offline qualification of the Linux Codex CLI through a stock OCX profile into the production bridge, whose NEAR client is an injected fake with synthetic verified evidence. It makes no inference request to NEAR or any other service.

## What was tested

`test/isolation/client-run.sh` runs inside a disposable Linux arm64 container started with `--network none --no-dns`, no mounts and no published ports. It reuses the U0 harness prelude from `test/isolation/u0-run.sh` for the loopback-only network namespace, per-profile uids, fresh OCX home, owner and listener checks.

- Client is the official public `@openai/codex` 0.178.0 npm package, with `@openai/codex-linux-arm64` integrity `sha512-gWK0bE5DGVbjihSwp/gC60ihEdEx+Sdyth1mR8xojzFkLIjG24qP+5wKHPCm18/yYvudQKiey0z9KxC+ZsY5kQ==`. It was installed in a separate throwaway container and streamed into the offline guest as a tarball.
- OCX is the pinned 2.100.27 install in the U0 image, running as its own uid with a fresh home on port 28141.
- Codex runs as a separate uid with a fresh `CODEX_HOME`, no login and no OpenAI credential. Its only provider is the candidate OCX listener using the Responses wire API with `requires_openai_auth = false`.
- OCX forwards with the `openai-chat` adapter to the production `bridge()` on port 28142. Its real translation and proof-before-release logic run, and only the NEAR client is a fake.

## Evidence

| Check | Result |
|---|---|
| Network namespace | Only `lo`, no routes, route lookups fail |
| OCX ownership | Listener pid, uid, home, binary and entry point match the pinned install |
| Listener set | Exactly the candidate OCX and the bridge |
| `codex exec` | Exit 0, final message `ok:u4_m1` |
| Submissions | One per prompt for `deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated`, carrying the prompt marker and 5 tool definitions |
| Egress counters | Codex to OCX 1 new connection, Codex elsewhere 0, OCX to fake 2, OCX elsewhere 0 |
| Refused proof | `codex exec` exits 1 with no answer after exactly one submission. Without the two retry settings below, the same refusal caused 6 submissions |
| Live runner | `run-client.sh` against the candidate OCX returned the exact answer after exactly one submission |
| Cleanup | No candidate, fake or client process survives, container removed |

Codex requested a streamed Responses turn, and the bridge replayed its verified reply through OCX as Chat SSE. This covers translation and proof-before-release with synthetic evidence. It does not cover the SDK, real attestation or receipts.

## Required client settings

A fresh `CODEX_HOME/config.toml` with `model = "DeepSeek-V4.1-Flash-1214-abliterated"`, `check_for_update_on_startup = false`, `web_search = "disabled"`, `[history] persistence = "none"` and one provider using `wire_api = "responses"`, `requires_openai_auth = false`, `request_max_retries = 0` and `stream_max_retries = 0`. The two retry settings are required. Codex runs as `codex exec --ephemeral --disable shell_tool --disable multi_agent --skip-git-repo-check --sandbox read-only` in an empty directory as its own uid.

Codex 0.178.0 rejects `approval_policy = "untrusted"`. In the offline check Codex still sent 5 tool definitions, and `codex exec` rejects approval requests.

For a live guest, `test/isolation/run-client.sh` applies these settings. Run it as guest root with `container exec -i <guest> /opt/u0/harness/run-client.sh /tmp/live-run < prompt`, where the directory is the `setup-linux.sh` run directory. It reads the prompt from stdin and prints only the answer. It refuses unless the run marker, the pinned package and a loopback-only OCX listener on port 19437 matching the recorded pid, start time, uid 2002 and marker all agree. `live-run.sh` limits uid 1006 to that port. The Codex home is removed on exit.

## Where plaintext lives

| Component | Sees plaintext | What it may keep |
|---|---|---|
| Codex CLI | Prompt, files it reads, tool output and the answer | Even with `--ephemeral` and history off, `CODEX_HOME` gains `logs_2.sqlite`, `memories_1.sqlite`, `goals_1.sqlite`, `queue_1.sqlite`, `installation_id` and system skills. Their contents were not inspected. `run-client.sh` deletes the whole home on exit. Terminal scrollback stays |
| OCX | Full request and answer, local provider credential | Config, local state databases and logs under its home |
| Local bridge | Plaintext before encryption and after decryption, in memory | Only what the bridge logs. SDK receipt records can stay in memory for up to 60 seconds after a reply |
| Network to NEAR | Ciphertext inside the attested channel | Account identity and metadata |

Use only nonsensitive qualification inputs until the route is verified. Keep a dedicated OCX profile and a dedicated `CODEX_HOME` so that transcripts and state stay in one place that you can remove.

## Reproduce

Run these from the repository root on an Apple silicon Mac with the `container` CLI. `$IMAGE` is a U0 image built from the same Dockerfile and inputs as `test/isolation/run-u0.zsh`. That launcher deletes its own image, so build or tag a copy first.

1. Install the pinned client in a throwaway container. This step needs network access to the public npm registry and uses no mounts or secrets.

       printf '%s\n' 'set -eu' 'npm install --silent --no-audit --no-fund --prefix /tmp/cx/p @openai/codex@0.178.0 >&2' 'tar -C /tmp/cx -cf - p | gzip -1' \
         | container run --rm -i "$IMAGE" bash -s > codex-pkg.tgz

2. Run the check offline. The script refuses unless the container name matches the run marker, the guest is arm64 and the package matches the digest you pass in. It also checks the npm integrity of the linux-arm64 package.

       run=nearai-u4c-$(date +%s); sum=$(shasum -a 256 codex-pkg.tgz | cut -d' ' -f1); n=$(wc -c < test/isolation/client-run.sh | tr -d ' '); m=$(wc -c < test/isolation/run-client.sh | tr -d ' ')
       { cat test/isolation/client-run.sh test/isolation/run-client.sh codex-pkg.tgz; } | container run --name "$run" --rm -i --init --platform linux/arm64 \
         --network none --no-dns --cap-drop ALL --cap-add CAP_SYS_ADMIN --cap-add CAP_NET_ADMIN --cap-add CAP_SETUID --cap-add CAP_SETGID --cap-add CAP_SETPCAP --cap-add CAP_CHOWN --cap-add CAP_FOWNER --cap-add CAP_DAC_OVERRIDE --cap-add CAP_KILL --cap-add CAP_SYS_PTRACE \
         --tmpfs /scratch -e RUN_MARKER="$run" -e U4_PKG_SHA256="$sum" "$IMAGE" \
         bash -c "head -c $n > /tmp/s.sh && mkdir -p /opt/u4 && head -c $m > /opt/u4/run-client.sh && chmod 755 /tmp/s.sh /opt/u4/run-client.sh && exec /tmp/s.sh" > out.tar

Success ends with `U4_CLIENT_RESULT pass`. Any failed isolation, wire or outage check stops the run with `U0_REFUSE` or `U4_REFUSE`.

## Not covered

Codex Desktop, verified NEAR inference, image input and tool-call round trips are outside this run. Live 1214 results, including the one verified `-abliterated` exchange through the bridge, are in the [operator guide](ocx-provider.md#live-status). A separate live run of Codex CLI through OCX to NEAR returned a verified answer, also described there.
