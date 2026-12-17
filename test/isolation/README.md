# Isolated test harness

One command builds a disposable Linux arm64 image and runs every check in a single offline container:

    test/isolation/run-u0.zsh

Prerequisites: macOS with the Apple `container` CLI (1.7.1 tested) running, an arm64 kernel installed, and GNU `timeout` (coreutils) on PATH. The launcher prints a SHA-256 digest of the exact build inputs. The build step needs network access to fetch the pinned base image, Debian packages and npm packages. The test run itself has none.

## Separation

- The container runs with `--network none`, no mounts, no published ports and no host environment. Only the guest root keeps the capabilities needed to set up a loopback-only network namespace and switch users.
- The launcher refuses to start if a test port (28141–28144, 28151) is listening on the host. It reads listener metadata only and never contacts a host process.
- OCX is the published `@bitkyc08/opencodex` 2.100.27, installed without lifecycle scripts and checked against a fixed sha512. The Bun binary is checked against a fixed sha256 at build time and again for each running process.
- Each profile (sentinel, candidate, refusal cases, fake provider, test client) runs as its own guest uid with a fresh home, config, registry and temp directory. Client setup, sync, the Claude intercept and refresh features are turned off in the seeded config, and the effective config is read back.

## What it checks

1. Loopback is the only interface and no route exists.
2. Every repo-root `*.test.mjs` suite passes with no skipped or todo tests, `bridge.test.mjs` also runs permission-restricted, and plain `node --test` must find the same tests.
3. Refusal cases (default port, wrong or missing marker, stale PID, symlinked home, foreign port, stale manifest, home owned by another profile, occupied port) refuse without changing the profile home.
4. Each OCX process owns its listener, runs the pinned binary and opens no extra listener. Files outside an exact allowlist close the traffic gate.
5. Before any request, the candidate's runtime record, serving-runtimes entry, file owner and mode, and effective provider are checked against the run manifest.
6. The fake provider requires the run's key and serves one synthetic full ID, `deepseek-ai/DeepSeek-V4.1-Flash-1214-abliterated`. This mapping is a fixture and implies no real identity or attestation. Through stock OCX with `aliasTemplate: "{modelBasename}"`, the canonical `nearfake/deepseek-ai/…-abliterated` ID, the bare `DeepSeek-V4.1-Flash-1214-abliterated` and one Responses request converted to Chat all reach the wire as exactly that full ID. The full request sequence is checked in order with per-request markers.
7. Bare `DeepSeek-V4.1-Flash-1017-abliterated` and regular `DeepSeek-V4.1-Flash-1214` requests are not refused by OCX. They are forwarded unchanged, and the fake rejects them with 400. The checks require that neither is ever accepted or answered. Ambiguous basenames are not tested.
8. Guest firewall counters show the candidate connected only to the fake provider and itself, including after restart.
9. With the fake provider stopped, the same bare alias returns exactly 502 with no answer and the candidate stays the same live process.
10. A sentinel OCX stays unchanged through the refusal cases, the candidate's start, traffic, crash, restart, interrupted run and removal. No test process survives, and the launcher confirms the container and its per-run image are gone.
11. U3 starts the real `bridge()` from `bridge.mjs` behind a fresh candidate OCX with a fixture catalog of the abliterated ID only, the local bearer and a random synthetic NEAR credential. Discovery lists only that ID. A canary Chat request for the bare abliterated ID fails closed offline with 422 after one verification start and no answer or echo. The regular 1214 is refused with 400, no answer and no new verification start. Egress stays on loopback, and the canary is found in no file afterwards.

## Limits

- Synthetic data only. Nothing here contacts NEAR, uses real credentials or exercises live inference or attestation. The installed legacy service is not touched.
- Not covered: OCX upgrades, ambiguous model basenames and the sentinel's own outbound traffic.
- A Linux result says nothing about macOS launchd, Keychain or the Desktop app.
- Passing these checks does not qualify the 1214 route for live use or release. Both stay on hold until separately authorized live checks pass.
