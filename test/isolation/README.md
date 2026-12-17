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
6. The fake provider requires the run's key and serves two fixture IDs, `fixture-org/alpha-tee-chat` and `fixture-org/beta-e2ee-chat`. Through stock OCX with `aliasTemplate: "{modelBasename}"`, the canonical `nearfake/fixture-org/alpha-tee-chat`, the bare `beta-e2ee-chat` and one Responses request converted to Chat reach the wire as exactly the listed full IDs. The full request sequence is checked in order with per-request markers.
7. Unlisted IDs (`DeepSeek-V4.1-Flash-1017-abliterated`, `DeepSeek-V4.1-Flash-1214`) are not refused by OCX. They are forwarded unchanged, and the fake rejects them with 400. The checks require that neither is ever accepted or answered. Ambiguous basenames are not tested.
8. Guest firewall counters show the candidate connected only to the fake provider and itself, including after restart.
9. With the fake provider stopped, the same bare alias returns exactly 502 with no answer and the candidate stays the same live process.
10. A sentinel OCX stays unchanged through the refusal cases, the candidate's start, traffic, crash, restart, interrupted run and removal. No test process survives, and the launcher confirms the container and its per-run image are gone.
11. U3 starts the real `bridge()` from `bridge.mjs` through `u3-driver.mjs` behind a fresh candidate OCX, with an injected two-entry catalog (`fixture-org/alpha-tee-chat`, `fixture-org/beta-e2ee-chat`), the local bearer and a random NEAR credential that is not a real key. Discovery lists exactly those IDs. A canary Chat request for the bare `beta-e2ee-chat` fails closed offline with 422 after one verification start and no answer or echo. An unlisted ID is refused with 400, no answer and no new verification start. Egress stays on loopback, and the canary is found in no file afterwards.

## Limits

- The run is offline. It does not contact NEAR, use real credentials or exercise live inference or attestation, and it does not touch an installed service.
- Not covered: OCX upgrades, ambiguous model basenames and the sentinel's own outbound traffic.
- A Linux result says nothing about macOS launchd, Keychain or the Desktop app.
