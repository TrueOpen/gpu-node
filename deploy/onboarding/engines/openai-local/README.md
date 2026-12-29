# `openai-local` Engine Package

Reference container-backed engine package for pure-manifest text models using
the `openai-local` protocol (`deploy/onboarding/engines/README.md`).

## Pinned OCI Image & License Provenance

- **Image**: `docker.io/vllm/vllm-openai@sha256:a4a4c0437bf7240089da5f08aa370c4aee17ae5290f7a3b468825ee26c4c3a6b`
- **Upstream Release**: `v0.31.0` (`linux/amd64`)
- **License**: Apache-2.0 (`https://github.com/vllm-project/vllm/blob/v0.31.0/LICENSE`)
- **Auditable Build Source**: `https://github.com/vllm-project/vllm/blob/v0.31.0/docker/Dockerfile`

## Hard Security & Isolation Controls

1. **Immutable Digest Pinning & `--pull=never`**: `image.json` pins an exact
   `repo@sha256:<64-hex>` digest (mutable `:tag` references are refused).
   `bin/install` pulls the digest into the exact runtime image store (as the
   service user under Route A, or rootful Docker under Route B) and re-verifies
   `RepoDigests`/`Id` via `image inspect`. `bin/start` and `bin/selftest` always
   pass `--pull=never`.
2. **Loopback-Only, Read-Only, Secret-Off-Argv & Fail-Closed Auth**:
   - Exposes only `-p 127.0.0.1:<port>:<port>` (never `0.0.0.0` or `--network=host`).
   - Mounts `<root>/weights/hf-hub` and `<root>/secrets/api_key` read-only (`:ro`),
     and pins `--model` directly to the verified snapshot directory under
     `/weights/hf-hub`.
   - Never passes the API key on host CLI `argv`; reads `/run/secrets/api_key`
     inside the container with `set -eu; VLLM_API_KEY=...; [ -n "$VLLM_API_KEY" ]`
     so an unreadable or empty secret fails closed instead of starting unauthenticated.
   - Refuses symlinks on `container-cache/{home,tmp}` and API key parent paths,
     using `O_DIRECTORY | O_NOFOLLOW` + `os.fchown` under Route B.
   - Runs non-root with `--cap-drop=ALL`, `--security-opt=no-new-privileges`,
     `--read-only`, `--tmpfs /tmp`, writable `HOME=/cache/home` & `TMPDIR=/cache/tmp`,
     `CUDA_DEVICE_ORDER=PCI_BUS_ID`, full offline/no-telemetry environment
     (`HF_HUB_OFFLINE=1`, `VLLM_NO_USAGE_STATS=1`, `DO_NOT_TRACK=1`,
     `HF_HUB_DISABLE_TELEMETRY=1`), and `--no-enable-log-requests`.
3. **Foreground Lifecycle & Orphan Cleanup**:
   - `bin/start` registers `SIGTERM`/`SIGINT` handlers before `Popen`, runs in
     the foreground (never `-d`) under a deterministic container name
     `trueopen-engine-<id>`, clears any stale container on start, and stops/removes
     the container cleanly on exit.
4. **Privilege Boundary (Never Add `trueopen` to Host `docker` Group)**:
   - **Route A (default)**: Rootless Podman (with `/etc/subuid`/`/etc/subgid`
     for `trueopen` and NVIDIA CDI, `--userns=keep-id`) or `trueopen`-owned
     rootless Docker (RootlessKit maps container UID 0 directly to `trueopen`).
   - **Route B (rootful Docker fallback)**: When the host only provides a
     rootful Docker daemon, the onboarding installer isolates `bin/start` in a
     dedicated root-owned `systemd` unit (`ProtectSystem=strict`,
     `NoNewPrivileges=true`) that passes `TRUEOPEN_ENGINE_CONTAINER_UID`
     and `TRUEOPEN_ENGINE_CONTAINER_GID` so the container workload still runs as
     the unprivileged `trueopen` user without ever exposing `/var/run/docker.sock`
     to `trueopen`.
5. **Self-Test Gate (`bin/selftest`)**:
   - Redirects container stdout to stderr, traps `SIGTERM`/`SIGINT`, and prints
     the final JSON summary only after the container is stopped and removed.
   - Probes `GET /health` (HTTP 200), unauthenticated `GET /v1/models` (must be
     HTTP `401`), authenticated `GET /v1/models` (must include exact
     `TRUEOPEN_ENGINE_SERVED_MODEL`, else exit `2`), `GET /metrics` (HTTP 200),
     and two deterministic `POST /v1/completions` calls (`prompt_logprobs=20`,
     `return_tokens_as_token_ids=true`, `return_token_ids=true`, finite
     `raw_logprobs` with valid token-ID keys) checked against manifest
     `verification_thresholds` and packaged `selftest-reference.json`.
   - Exits `4` (fail-closed) if no calibrated `selftest-reference.json` is
     packaged, preventing bond registration without a reference baseline.

## Building

```sh
python3 deploy/onboarding/engines/openai-local/build.py /tmp/openai-local-engine.tar.gz
```
