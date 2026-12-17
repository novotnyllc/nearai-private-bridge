# Operator guide

This guide verifies a release, starts a disposable Linux guest with the verifier and OCX, lists the available models, sends a prompt with Codex CLI, watches status and stops everything.

## Requirements

- A Mac with the Apple `container` CLI (1.7.1 tested) running and an arm64 Linux kernel installed.
- GNU `timeout` (coreutils) on PATH.
- Network access for the image build and the run.
- A NEAR AI API key in `NEARAI_API_KEY` in your login shell.

Free ports 19437 and 28142 on the Mac before you start. The guest refuses to start if either is in use.

## 1. Verify the release

Use only a checkout of `https://github.com/novotnyllc/nearai-private-bridge.git` whose `v0.2.0` tag is signed by the SSH key with fingerprint `SHA256:mUgy9Tf1/G9QvLPVEQ4rVNwI0hmSOSbq5EIBtg/fkns`. Get that fingerprint from a source other than the release itself. Check out exactly the tagged commit and make sure the tree has no local changes before you run anything from it. If the signature or the fingerprint doesn't match, stop.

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

## Startup

Without a valid cache, the verifier reads NEAR's authenticated model list for your key at start. That list carries no TEE or encryption details, so each text model must also pass its own SDK hardware attestation check before it is offered. The verifier checks hardware evidence again before the first prompt. The verified list is cached on the Mac in `$HOME/Library/Caches/nearai-private-bridge/models.enc`, an encrypted file tied to your API key that holds only model IDs, context limits and a timestamp. It contains no prompts, keys or attestation state. A cache under 6 hours old lets the next start skip model discovery. After your models or permissions change, start with `zsh test/isolation/run-live.zsh --refresh`. The guest keeps the same list in memory for its whole life, and the selected model is still checked on every request. In the live run, the first cold start made no dispatch until OCX had fetched `/v1/models`. The first request after start can take longer while evidence is fetched.

## Errors

| What you see | Meaning |
| --- | --- |
| 400 | Unsupported model, field, tool or content. Nothing was sent. |
| 503 before any answer | The verifier is busy (four requests at a time), still waiting for its supervisor, or NEAR refused a check before anything was sent. |
| 422 with `x-should-retry: false` | The request may have reached the model, but the reply couldn't be verified. It isn't resent. |
| The supervisor prints `unavailable` | The verifier stopped after start. Requests in flight have unknown outcomes. Stop and start a new run. |

The verifier refuses image input, hosted tools, saved response state and unknown fields before anything leaves the guest.

## Reporting a security issue

Use GitHub private vulnerability reporting for the repository if it's enabled. Otherwise hold the details until a private channel is available. Never include keys, bearers or real prompts.
