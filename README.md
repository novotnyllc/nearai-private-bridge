# NEAR AI private inference for OpenCodex

This project lets OpenCodex (OCX) and Codex CLI talk to NEAR AI models that run in a trusted execution environment (TEE). Each request is encrypted end to end to an attested model worker, and an answer is released only after the worker's signed receipt is verified.

Apple Container runs the verifier in a Linux guest on a Mac. The disposable harness runs OCX inside the guest and saves an encrypted model catalog on the host. The optional [launchd endpoint](docs/ocx-provider.md#installed-endpoint) connects an existing OCX installation to the guest over loopback.

**Start here:** [operator guide](docs/ocx-provider.md).

## What you get

- A local verifier that accepts Chat requests from OCX on loopback and forwards them to NEAR with the official NEAR SDK (0.5.0-rc.1).
- Hardware checks before every prompt is sent. The gateway must prove Intel TDX with a TLS key binding, and every candidate worker must prove its CPU environment and NVIDIA GPU evidence.
- One encrypted submission per request, never resent automatically.
- A reply only after its receipt matches the same signer, model and encrypted bodies. Streams are replayed from the verified answer.

The verifier offers the text models that NEAR's authenticated model list returns for your key and that pass a per-model hardware attestation check. You list them and pick one, see the [operator guide](docs/ocx-provider.md#3-choose-a-model-and-send-a-prompt). As an example, `deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated` has answered live through Codex CLI 0.178.0, stock OCX 2.100.27 and the Linux supervisor, with AMD SEV-SNP, GPU evidence and the receipt verified.

## Before you send anything sensitive

- **Your machine sees plaintext.** Codex, OCX and the verifier handle your words before encryption. Their history, logs and backups follow their own settings, so turn off history and sync you don't need.
- **The model reads your question.** Encryption protects it on the way to the worker, not from the model.
- **Attestation is not a retention promise.** It shows which kind of protected hardware answered. It can't show what that software keeps. If you need proof that nothing is retained, don't send the data.

## Who sees what

| Component | Sees plaintext | Notes |
| --- | --- | --- |
| Codex and OCX | Yes | Their own history, logs and sync settings apply |
| Local verifier | Yes, in memory | Doesn't log prompts or replies. Receipt records stay in memory for up to 60 seconds |
| NEAR gateway | No | Sees the model name, request size and timing |
| Model worker | Yes | Runs the model and signs the receipt |

## Limits

- Text and supported function calls only. See the [request and response contract](docs/bridge-contract.md) for the limits and checks.
- The bridge reports provider cache reads when available. A hit does not guarantee a billing discount.
- The status stream shows what the verifier did, but nothing ties an event to a specific prompt in your app.
- TLS group and attestation age aren't observed, so status reports them as unknown.

## More

- [Operator guide](docs/ocx-provider.md)
- [Codex CLI privacy settings](docs/client-privacy.md)
- [Offline test harness](test/isolation/README.md)
- License is [MIT](LICENSE)
