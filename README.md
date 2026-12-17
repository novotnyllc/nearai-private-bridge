> **Use only a checkout whose `v0.1.0` tag verifies against the pinned signer key.** It runs only inside an Apple Container Linux guest. The model is `deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated`, answered only from an attested trusted execution environment (TEE). Keep active OCX installations separate.
>
> **Operator guide:** [verify, run and stop](docs/ocx-provider.md).

# NEAR AI private inference for OpenCodex

A local verifier lets OCX send Chat requests to `deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated` on NEAR AI, encrypted end to end to an attested model worker. An answer is released only after its signed model receipt is verified.

## I have a sensitive question

Read this before typing anything sensitive into any AI tool.

- **Nothing here is ready for real data.** Until a release is published and qualified, use only synthetic test text.
- **Your own machine still sees plaintext.** OCX, the local verifier and your client (for example Codex CLI) all handle your words before encryption. Their history, logs, sync and backups follow their own settings. Use a machine you trust, turn off history and sync you do not need, and remove local traces afterwards where you can.
- **The model sees your question.** Encryption protects it on the way to the attested worker. The model running there still reads it.
- **Nobody can prove zero retention.** Hardware attestation shows which kind of protected environment answered. It cannot show what that software keeps. If you cannot trust the endpoint, or you need proof that nothing is retained, do not send the data.

## How a request is checked

1. OCX sends a local Chat request to the verifier on loopback, authenticated with a local bearer token.
2. The verifier accepts only text content and declared function tools. It refuses images, hosted tools, saved state, unknown fields and every 1017 model ID before anything leaves the machine.
3. The pinned NEAR SDK (0.5.0-rc.1) verifies the gateway (Intel TDX with TLS key binding), every candidate worker and its NVIDIA GPU evidence, then encrypts the request with NEAR v4 over OHTTP to the selected worker's key. Each request carries a fresh random cache salt inside the encrypted body.
4. Each accepted verifier request makes at most one SDK inference submission. The verifier never repeats it, including after a timeout, overload or unclear failure.
5. The verifier waits for the model's signed receipt and checks it against the same signer, model and encrypted bodies. Only then does it build the reply, as JSON or as a replayed Chat stream ending in `[DONE]`.

Your client shows no text until the receipt is verified. A failed check returns an error and no answer text, reasoning, usage or tool data. After a possible submission, errors are a 422 with `x-should-retry: false`. A verified reply carries `x-nearai-verified: e2ee-v4-provider-tee`. An HTTP success or a selected model name alone never means a reply was verified.

## Role boundaries

| Component | Sees plaintext | Notes |
| --- | --- | --- |
| Your client and OCX | Yes | Keep their own history, logs and sync settings |
| Local verifier | Yes, in memory | Does not log prompts or replies. SDK receipt records can stay in memory for up to 60 seconds after a reply |
| NEAR gateway | No, the body is encrypted | Sees the model name, size and timing |
| Attested model worker | Yes | Runs the model and signs the receipt |

## Status

| Piece | State |
| --- | --- |
| Verifier, Chat validation and receipt checks | Offline tests pass with synthetic data |
| Live NEAR, `-abliterated` | Codex CLI through OCX and the Linux supervisor returned a verified answer, see [live results](docs/ocx-provider.md#live-status) |
| Linux launcher and provider template | Used in the live run inside an Apple Container Linux guest |
| Release | `v0.1.0`, usable only after its tag signature verifies |
| Signer key | Registered, fingerprint `SHA256:mUgy9Tf1/G9QvLPVEQ4rVNwI0hmSOSbq5EIBtg/fkns`. Pin it independently and verify the `v0.1.0` tag before use |
| Codex CLI on Linux | 0.178.0 verified live through stock OCX 2.100.27, see [client privacy](docs/client-privacy.md) |
| Codex Desktop | Not qualified |
| Streaming | Verified JSON, then SSE replay after the receipt |
| Local status | Authenticated, transient `/v1/status` on the local service. It does not guarantee which request a status belongs to |

### Known gaps

- The verifier serves only `-abliterated`. It refuses the standard `deepseek-ai/DeepSeek-V4.1-Flash-1214` ID before any verification or network request. That model was also blocked live, because its worker report request returned HTTP 400 before any prompt was sent.
- Use only a checkout whose signed `v0.1.0` tag verifies, see the [guide](docs/ocx-provider.md#verify-a-release-tag). The Linux guest runs through Apple Container, and nothing is installed on the Mac host.
- Nothing ties a status event to a specific prompt in the app.
- Codex Desktop, image input and tool-call round trips are untested. Status entries carry no attribution guarantee.

## Testing offline

The offline checks run in the isolated harness.

    test/isolation/run-u0.zsh

It builds a disposable Linux arm64 image and runs the U0 to U3 checks in one container with no network, using a fake provider and synthetic models. See [test/isolation](test/isolation/README.md) for prerequisites, what it checks and its limits. Never run these tests against a live OCX or with a real NEAR credential. The Codex CLI check runs separately with `test/isolation/client-run.sh`, see [client privacy](docs/client-privacy.md).

## More

- [Operator guide](docs/ocx-provider.md).
- [Codex CLI client privacy](docs/client-privacy.md).
- License is [MIT](LICENSE).
