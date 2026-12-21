# Operator guide

This guide verifies a release, starts a disposable Linux guest with the verifier and OCX, lists the available models, sends a prompt with Codex CLI, watches status and stops everything.

## Requirements

- A Mac with the Apple `container` CLI (1.7.1 tested) running and an arm64 Linux kernel installed.
- GNU `timeout` (coreutils) on PATH.
- Network access for the image build and the run.
- A NEAR AI API key in `NEARAI_API_KEY` in your login shell.

Free ports 19437 and 28142 on the Mac before you start. The guest refuses to start if either is in use.

## 1. Verify the release

Use only a checkout of `https://github.com/novotnyllc/nearai-private-bridge.git` whose `v0.3.1` tag is signed by the SSH key with fingerprint `SHA256:mUgy9Tf1/G9QvLPVEQ4rVNwI0hmSOSbq5EIBtg/fkns`. Get that fingerprint from a source other than the release itself. Check out exactly the tagged commit and make sure the tree has no local changes before you run anything from it. If the signature or the fingerprint doesn't match, stop.

## 2. Start

From the verified checkout, in zsh:

    typeset +x NEARAI_API_KEY
    print -r -- "$NEARAI_API_KEY" | zsh test/isolation/run-live.zsh

`typeset +x` keeps the key out of the child's environment, and `print` is a shell builtin, so the key never appears in a command line. The key reaches the guest only on standard input and is passed to the verifier on an anonymous pipe.

The script builds an image from the checked-out commit, starts a guest, checks that its outbound traffic is restricted, then starts the verifier and a fresh OCX. Keep this terminal open. When the guest is ready it prints a line like this.

    LIVE_READY guest=<guest> ocx=19437 bridge=28142 stop: container exec <guest> /opt/u0/harness/live-run.sh stop

Use the `<guest>` name from that line in the commands below. The guest runs for up to 900 seconds.

What's inside:

- The verifier runs as uid 2001 on `127.0.0.1:28142` and answers only after it passes an HMAC challenge from its supervisor.
- OCX 2.100.27 runs as uid 2002 on `127.0.0.1:19437` with its own fresh home. Its default `openai` provider has no credentials. Only the `nearai` provider is selected, and its local key is added through `account add-key`.
- The Codex client uid can reach only OCX on port 19437.

## 3. Choose a model and send a prompt

List the models OCX discovered. This sends no prompt.

    container exec -i <guest> /opt/u0/harness/run-client.sh --list

Each model is printed on its own line as `nearai/<owner>/<name>`. Pick one and send a prompt.

    print -r -- "What is 3 + 5? Answer with the number only." | container exec -i <guest> /opt/u0/harness/run-client.sh --model DeepSeek-V4.1-Flash-1214-abliterated

`--model` accepts the full `nearai/<owner>/<name>` ID, the `<owner>/<name>` ID as NEAR lists it, or a unique `<name>`. Without `--model`, the client picks a model only when exactly one is listed.

This runs one Codex CLI 0.178.0 turn through OCX and prints only the answer. Standard error ends with `CLIENT_EXIT 0`. An unknown, ambiguous or malformed selection prints the list and `CLIENT_REFUSE` and exits 70 before the prompt is read. A turn that didn't complete prints no answer and exits with a non-zero code. The Codex home is removed when it exits, and its settings are in [Codex CLI privacy settings](client-privacy.md).

In the live run, the example above returned `8`.

## 4. Watch status

In another terminal:

    container exec <guest> sh -c 'setpriv --reuid=2002 --regid=2002 --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all env -i PATH=/usr/local/bin:/usr/bin:/bin node /opt/u0/app/bridge.mjs status < /tmp/live-run/bearer'

It writes `subscribed` on standard error, then one line per event. A request moves through `checking`, `sdk_submitted`, `receipt_pending`, `verified` and `delivered`, or ends at `failed` or `cancelled`. `verified` lines add the checks the proof showed, such as `cpu=amd-sev-snp gpu=verified receipt=verified`.

A reply is verified only if its response carries `x-nearai-verified: e2ee-v4-provider-tee`. An HTTP 200 on its own doesn't mean verified.

## 5. Stop

    container exec <guest> /opt/u0/harness/live-run.sh stop

It prints `LIVE_STOP_DONE guest=<guest>`. The first terminal then removes the guest and image and prints `run=<name> exit=<code>`. Exit 0 means a clean stop.

| Exit | Meaning |
| --- | --- |
| 70 | The guest refused to start, for example a failed isolation or setup check |
| 71 | Cleanup of the guest or image couldn't be confirmed |
| 72 | Standard input was a terminal, the checkout had changes, or a port was in use |

## Updating and rolling back

Verify the target tag as in step 1 in a fresh clone, then start from that checkout. Every run uses a new guest and a new run directory, so nothing carries over.

## Installed endpoint

For an existing OCX installation on an Apple silicon Mac, verify the release as in step 1 and skip the disposable harness. The endpoint and the harness use the same port. The endpoint expects Apple Container at `/usr/local/bin/container`, Python 3 at `/usr/bin/python3` and the NEAR key available to the login agent as `NEARAI_API_KEY`. The default plist runs `/usr/bin/python3 -I -B controller.py` directly and reads the key from `launchctl getenv NEARAI_API_KEY` on every guest boot, so rotation or removal takes effect on the next boot and no earlier value is kept. To supply the key from your login shell instead, replace the plist `ProgramArguments` with `<string>/bin/zsh</string><string>-lc</string><string>exec /usr/bin/python3 -I -B "$1" --login-key</string><string>bridge</string><string>@DIR@/controller.py</string>`. In that mode the controller takes `NEARAI_API_KEY` from its environment once at start, keeps it only in memory, never calls launchctl, and needs a service restart after the key changes. Keep credentials out of source files, arguments and plists.

1. Build from the clean checkout with `container build -f endpoint/Dockerfile -t nearai-private-bridge:v0.3.0 .`. Inspect that tag with `container image inspect`. Record the full `configuration.descriptor.digest` including `sha256:`. Keep the previous image available for rollback.
2. Create a private service directory (mode 0700). Copy `endpoint/controller.py` there. Save the image digest in `image.id`. Generate a random local bearer with 32 bytes of entropy encoded as hex. Save only the lowercase SHA-256 hex digest of its ASCII string, excluding the newline, in `bearer.sha256`. Keep these files owner-only. Retain the original bearer in the OCX credential store. Preserve it across upgrades.
3. Copy the plist from `endpoint/` to `~/Library/LaunchAgents/`, replacing `@DIR@` with the XML-escaped absolute service directory. Check it with `plutil -lint`. Bootstrap the plist in your login domain with `launchctl bootstrap "gui/$(id -u)" path-to-plist`. Check for `ready` in the service directory. A failed boot records a stage in `boot-stage`.
4. Add a distinct OCX OpenAI Chat provider using the settings in `ocx-settings.json` and the local bearer. Preserve existing providers and choose a unique alias template if model names overlap. Test discovery with `ocx provider test` and the provider name. Verify a small synthetic request before sending private data.
5. To stop, drain client requests and run `launchctl bootout "gui/$(id -u)/com.novotnyllc.nearai-private-bridge"`. Move the plist outside LaunchAgents to keep it stopped after login. For rollback, restore the previous controller, image tag and matching digest together before bootstrapping again.

## Startup

Without a valid cache, the verifier reads NEAR's authenticated model list for your key at start. That list carries no TEE or encryption details, so each text model must also pass its own SDK hardware attestation check before it is offered. The verifier checks hardware evidence again before the first prompt. The verified list is cached on the Mac in `$HOME/Library/Caches/nearai-private-bridge/models.enc`, an encrypted file tied to your API key that holds only model IDs, context limits and a timestamp. It contains no prompts, keys or attestation state. A cache under 6 hours old lets the next start skip model discovery. The installed endpoint has no scheduled restart. Every chat still requires valid evidence for its model. In the live run, the first cold start made no dispatch until OCX had fetched `/v1/models`. The first request after start can take longer while evidence is fetched.

## Refresh models without a restart

Send an authenticated GET to `/v1/models` with `Cache-Control: no-cache` on the bridge. Ordinary reads continue to use the current list. Concurrent refreshes share one discovery pass. After cancellation, new refresh attempts share the failure until outstanding checks finish. A successful refresh returns the replacement list and updates the sealed guest cache. A failed refresh keeps the old list available and returns 503 or a confirmed upstream 429. A model that disappears from the provider list is removed from new requests. A queued request fails before submission if its model name no longer resolves to the same ID. Work already submitted finishes on its original client.

The installed controller uses a separate single-use file, `models.clean.enc`, in that Mac cache directory. It consumes the snapshot at startup and exports the latest sealed guest list only after a clean drain. A crash or a route replacement forces new discovery. A transient proof failure prevents publication of an incomplete list. The controller retries a failed boot and keeps a running guest available during a failed replacement. Snapshots from before this check are ignored once on upgrade. An incomplete or paginated response cannot establish a model removal. The six-hour check applies to that startup file alone. There is no refresh timer for a running guest. The isolated test harness also accepts `--refresh` to bypass import at startup.

## Prompt caching and usage

The bridge derives a secret prefix scope from the provider and local credentials, model and optional local cache key. It keeps no local answer cache. Restarts and model refreshes preserve that scope. NEAR controls cache capacity and eviction. Rotating either credential separates subsequent requests from the old scope. Cached reads are part of prompt tokens. Reasoning is part of completion tokens. Missing detail means unknown. Incomplete base counts or inconsistent usage suppress the whole measurement, including in streaming replies. Exclude those requests from measured cost totals and report the coverage gap. See the [bridge contract and regression checklist](bridge-contract.md) for the supported fields, failure paths and isolation boundary.

## Concurrent requests

The verifier sizes active work and the waiting queue from available guest memory at startup. Each accepted upload reserves one bounded buffer before reading. Reading the whole body before queueing lets the server see a disconnect while waiting for execution. This is an estimate of input memory. SDK, output and verification allocations can vary. Queued work shares the request deadline. Keep the client write side open until the reply. A TCP FIN is treated as cancellation. A disconnect removes a waiter or cancels the in-flight request. Verification work that cannot be canceled keeps its reservation until it settles. Status streams have a separate budget and slow readers are disconnected.

The macOS relay accepts connections without waiting for a worker. It separates direct POST requests from discovery and status traffic using the first method byte. A challenge and its follow-up stay on the original connection. Host descriptor and process limits and guest memory bound admission. Excess requests receive 503 where the socket permits. The relay clock starts at accept and includes setup and the guest deadline. Each relay passes its socket directly to a supervised process and reaps it on exit or timeout.

On a connection failure the controller rechecks TLS under the existing egress policy. Confirmed loss starts a replacement with fresh address pins and the normal isolation and readiness checks. New connections switch after readiness. Chats drain on the old guest. Status readers receive a reconnect event. The bundled reader reports a gap, proves the replacement listener on a new connection and subscribes again. Events during the gap cannot be replayed. Failed replacements trigger revalidation after backoff. The bridge never resubmits inference during recovery.

## Errors

| What you see | Meaning |
| --- | --- |
| 400 | Unsupported model, field, tool or content. Nothing was sent. |
| 429 before submission | Gateway or GPU evidence throttling. No inference was sent. |
| 503 before any answer | The relay is at capacity, the verifier is waiting for its supervisor, its memory-sized queue is full, or NEAR refused a check before inference. |
| 422 with `x-should-retry: false` | The SDK was called. The error message identifies the phase and upstream status when available. The bridge does not resend. |
| The supervisor prints `unavailable` | The verifier stopped after start. Requests in flight have unknown outcomes. Stop and start a new run. |

The verifier passes `reasoning_effort` to the model unchanged. It drops hosted and MCP functions from mixed tool lists. It refuses requests that select a blocked function or leave no usable tools, along with image input, saved response state and unknown fields.

## Reporting a security issue

Use GitHub private vulnerability reporting for the repository if it's enabled. Otherwise hold the details until a private channel is available. Never include keys, bearers or real prompts.
