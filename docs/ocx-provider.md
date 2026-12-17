# Verify the NEAR AI provider for OCX (private)

**Private candidate.** Use it only from a checkout whose `v0.1.0` tag verifies against the pinned signer key, see [Verify a release tag](#verify-a-release-tag). Until then treat it as unreleased. The target model is `deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated`, answered only from an attested TEE. Run everything in a fresh, isolated Linux environment. Never point an active OCX installation at this verifier, and never give the offline steps a real NEAR key.

## What runs

OCX uses its built-in Chat Completions provider. No OCX plugin is required. The provider points to a local verifier on loopback. The verifier uses the pinned NEAR SDK (0.5.0-rc.1) for encryption and checks. Codex, OCX and the verifier handle plaintext. Encryption to the attested model begins at the verifier.

## Dependencies

- macOS with the Apple `container` CLI (1.7.1 tested) running and an arm64 kernel installed.
- GNU `timeout` (coreutils) on PATH.
- Network access only for the image build, which fetches the pinned base image, Debian packages and npm packages. The test run has none.
- Inside the image, OCX is the published `@bitkyc08/opencodex` 2.100.27, installed without lifecycle scripts and checked against a fixed sha512.

## Run the offline verification

From a clean checkout of this branch:

    test/isolation/run-u0.zsh

The launcher prints a SHA-256 digest of the exact build inputs. Record it with the commit you tested. It refuses to start if a test port (28141 to 28144 or 28151) is already listening on the host. The full list of checks and their limits is in [test/isolation](../test/isolation/README.md).

## Settings under test

- **Provider template.** `ocx-settings.json` defines the `nearai` provider with `adapter: "openai-chat"`, `baseUrl: "http://127.0.0.1:28142/v1"`, `proxy: "direct"`, `liveModels: true` and `aliasTemplate: "{modelBasename}"`, so `DeepSeek-V4.1-Flash-1214-abliterated` reaches the wire as the full ID. It does not change the default provider.
- **Proxy setting.** On stock OCX 2.100.27, `ocx provider snapshot` and `apply` redact `proxy`, and `ocx provider edit` has no proxy option. `proxy: "direct"` can only be set by seeding `config.json` in a fresh OCX home before its first start.
- **Profiles.** Each test profile runs as its own guest user with a fresh home, config, registry and temp directory, with plugins disabled. Client setup, sync and refresh features are turned off and the effective config is read back.
- **Verifier.** It serves only `deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated`. It refuses the standard 1214 ID before any verification or network request, refuses every 1017 ID, listens on loopback only at port 28142 and refuses the legacy ports 19347 and 19348.

## Codex CLI settings

The offline client check (`test/isolation/client-run.sh`) runs Codex CLI through the production verifier against a fake provider. It uses a fresh Codex home whose `config.toml` contains these settings. `request_max_retries` and `stream_max_retries` are mandatory, because a refused proof must not lead the client to send the prompt again.

    model = "DeepSeek-V4.1-Flash-1214-abliterated"
    model_provider = "ocxu4"
    check_for_update_on_startup = false
    [history]
    persistence = "none"
    [model_providers.ocxu4]
    name = "ocx-u4"
    base_url = "http://127.0.0.1:<ocx-port>/v1"
    wire_api = "responses"
    requires_openai_auth = false
    request_max_retries = 0
    stream_max_retries = 0

This example comes from the offline check. The earlier live run used the client command in the live run steps below.

## Launcher and protected descriptors

`launcher-linux.py` supervises the verifier on Linux. It is run as `python3 -I launcher-linux.py 4<local-bearer-digest 5<secret-pipe`.

- Descriptor 4 carries the 64-character hex digest of the local bearer.
- Descriptor 5 must be an anonymous pipe carrying the NEAR key. The key never appears in arguments, the environment or files.
- The verifier receives an already-bound loopback listening socket on descriptor 3 and an anonymous pipe on descriptor 6.
- The verifier answers only the HMAC challenge until it is authorized. After it answers a random challenge with a 403 and a matching `x-ocx-nearai-proof`, the launcher writes one byte, `1`, on descriptor 6 and then prints exactly `ready`. An HTTP 403 alone proves nothing.
- After a terminal failure following `ready`, the launcher prints exactly `unavailable` and keeps the port reserved until it is stopped. What clients see in that state has not been established.
- Before reading any secret, the verifier refuses unexpected Node flags, `NODE_*`, `OPENSSL_*` and `SSL_CERT_*` variables and untested Node or OpenSSL versions. It then loads the public NEAR model list. It does not start if any check fails.

These descriptor rules are tested offline and were used in the earlier live run.

## Status and proof

- A verified reply carries `x-nearai-verified: e2ee-v4-provider-tee`. Nothing else, including an HTTP 200, means verified.
- The verifier also offers an authenticated, transient event stream at `GET /v1/status`. Each request gets a random dispatch ID and moves through `checking`, `sdk_submitted`, `receipt_pending`, `verified` and `delivered`, or ends at `failed` or `cancelled`. `sdk_submitted` means handed to the SDK, which does not show network delivery. Only `verified` events carry checks, taken from the verified proof. CPU type is `unknown` when the evidence is mixed or unmarked, and TLS group and attestation freshness are always `unknown`. The event stream keeps no history, and an event cannot be tied to a specific client request.
- `node bridge.mjs status` reads this stream. It takes the bearer on standard input and sends it only after the listener has answered the HMAC challenge on the same connection. It has been tested offline against real and fake listeners, never as an operator procedure.

## Live candidate run

Run it from a clean checkout of the verified tag. The Linux guest runs through Apple Container on macOS, and nothing is installed on the Mac host. It needs the offline prerequisites, network access for the build and the run, and a NEAR key on one line. Use synthetic prompts only.

1. **Start, in the foreground.**

       <one-line key source> | zsh test/isolation/run-live.zsh

   It refuses if standard input is a terminal. It builds one image from the committed HEAD, starts one detached disposable guest, proves egress isolation, then hands the key on standard input to `/opt/u0/harness/live-run.sh`. That runs `setup-linux.sh start /tmp/live-run` with the key only on descriptor 5. The verifier runs as uid 2001 on `127.0.0.1:28142` and a fresh OCX as uid 2002 on `127.0.0.1:19437`. The OCX profile keeps the stock default provider `openai` with no credentials. Only `nearai` is selected explicitly, and the local bearer is added through the protected `account add-key` command. Wait for `LIVE_READY`. The guest holds for up to 900 seconds.

2. **Watch status from another shell.** The verifier accepts connections from uid 2001 and the OCX uid 2002, and the bearer is read from the run directory on standard input.

       container exec <guest> sh -c 'setpriv --reuid=2002 --regid=2002 --clear-groups --no-new-privs --inh-caps=-all --bounding-set=-all env -i PATH=/usr/local/bin:/usr/bin:/bin node /opt/u0/app/bridge.mjs status < /tmp/live-run/bearer'

   It writes `subscribed` on standard error once the subscription is acknowledged, then one line per event on standard output.

3. **Send a prompt.** This runs Codex CLI against OCX on port 19437 and prints only the answer, see [client privacy](client-privacy.md).

       container exec -i <guest> /opt/u0/harness/run-client.sh /tmp/live-run < prompt

4. **Stop in order from another shell.**

       container exec <guest> /opt/u0/harness/live-run.sh stop

   It must print `LIVE_STOP_DONE guest=<guest>`. The controller then removes the guest and image and prints `run=<name> exit=<code>` last. Exit 70 means the guest refused, 71 means cleanup was not proven and 72 means standard input was a terminal. Any non-zero exit means stop and investigate.

To upgrade or roll back, verify the target tag as described below and start a new run from that clean checkout. A run directory is never reused.

## Live status

In one live run inside an Apple Container Linux guest, Codex CLI 0.178.0 sent a synthetic prompt through stock OCX 2.100.27 to the unmodified Linux supervisor and verifier, and on to NEAR. It returned the correct answer, 8 for 3 + 5. The verifier made one dispatch, which moved through `checking`, `sdk_submitted`, `receipt_pending`, `verified` and `delivered`. The verified checks were AMD SEV-SNP, NVIDIA GPU evidence and the signed receipt, with v4 encryption, an ephemeral model key and OHTTP. TLS group and attestation age were not observed and stay unknown.

- **Startup.** The first cold start before OCX's `GET /v1/models` made no dispatch. Authenticated discovery then succeeded.
- **Client isolation.** The client uid's firewall rule dropped 12 packets. Their destinations were not recorded, and no other route was permitted.
- **Status attribution.** The status stream shows what the verifier did, but nothing ties a status event to a specific prompt in the app.
- **Streaming.** In a synthetic RC1 experiment, the stock SDK emitted text fragments before the final frame and only rejected a stream missing its end frame after those fragments. For that reason the verifier never streams upstream. It replays a stream only after the receipt.
- **Standard 1214 model.** The verifier refuses it. Earlier, its worker report request returned HTTP 400 before any prompt was sent.

## What the offline results mean

- **Pass** means the checks held against a fake provider and synthetic models. It does not show that live NEAR attestation, encryption or receipts work, and it says nothing about real hardware.
- A canary request that fails closed with no answer, no echo and no trace in files afterwards is the expected offline result.
- Any failure, skipped test or unexpected listener means stop. Do not continue to any other environment.

## Verify a release tag

Verify the `v0.1.0` tag before using anything from the checkout. These steps were rehearsed offline with a synthetic key, covering an upgrade, a rollback, a foreign signer and a modified checkout. Run nothing from the checkout before verification passes.

1. **Pin the signer key outside any clone.** Fetch the public signing keys from `https://api.github.com/users/clairernovotny/ssh_signing_keys`. Keep only the key whose `ssh-keygen -lf` fingerprint is exactly `SHA256:mUgy9Tf1/G9QvLPVEQ4rVNwI0hmSOSbq5EIBtg/fkns`. Write it to a file at an absolute path outside the clone, as one line in this form.

       bridge namespaces="git" ssh-rsa <base64-key>

2. **Clone without checking out, ignoring local Git configuration.**

       export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_REPLACE_OBJECTS=1
       git clone --no-checkout https://github.com/novotnyllc/nearai-private-bridge.git nearai
       cd nearai

3. **Verify the tag signature.** The command must succeed and report a good signature with exactly the pinned fingerprint. Otherwise stop.

       git -c gpg.ssh.program=/usr/bin/ssh-keygen -c gpg.ssh.allowedSignersFile="<absolute-path-to-trusted-file>" verify-tag refs/tags/v0.1.0

4. **Check the tag names itself.** `git cat-file tag refs/tags/v0.1.0` must contain the line `tag v0.1.0`.

5. **Check out exactly the tagged commit and confirm a clean tree.**

       git switch --detach refs/tags/v0.1.0
       test "$(git rev-parse HEAD)" = "$(git rev-parse 'refs/tags/v0.1.0^{commit}')"
       git status --porcelain --ignored

   The last command must print nothing.

To upgrade or roll back, repeat every step in a fresh clone with the target tag, which must be an approved release.

## Install, update and rollback conditions

- Install only a published release whose tag verifies against the independently pinned signer key with fingerprint `SHA256:mUgy9Tf1/G9QvLPVEQ4rVNwI0hmSOSbq5EIBtg/fkns`. Get that fingerprint from a source other than the release itself. Follow [Verify a release tag](#verify-a-release-tag). If any check fails, stop.
- Use a fresh, isolated OCX home. Never modify or restart an active OCX installation.
- The launcher must print `ready` before OCX is given the local bearer.
- Update and rollback replace the matched verifier and template together, restart with an empty SDK cache and must print `ready` again before use. Roll back only to a compatible verified release.
- Removal means removing the dedicated profile's provider entry and stopping the launcher, leaving every other OCX setting and instance untouched. It has been rehearsed only inside the isolated container.

## Reporting a security issue

If private vulnerability reporting is enabled for the repository on GitHub, use it. Otherwise do not publish details, and wait for a private channel. Never include keys, bearers or real prompts in a report.

## Refusals you may see

| What you see | Meaning |
| --- | --- |
| 503 before any answer | The verifier was full, waiting for the launcher's authorization, or NEAR refused a check before any submission. |
| 422 with `x-should-retry: false` | The verifier may have made its one submission, but the reply could not be verified. It does not repeat the submission. |
| 400 | An unsupported model, field, tool or content type. Nothing was sent. |
| Launcher prints `unavailable` or nothing | The verifier failed its proof, a runtime, credential or catalog check, or stopped. This does not show that nothing was sent, and the outcome of any request in flight is unknown. |
