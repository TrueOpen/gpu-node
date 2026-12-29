# Engine package

The installer does not build an inference engine. It installs the package that
the model package names under `engine.packages` (`url` and `sha256`): the newest
one that is not withdrawn and lists the environment class of the row, or its
chain model where there is no class.

A package is a `tar.gz` with three executables:

| File | Called | Must |
|---|---|---|
| `bin/install <dir>` | as root, after the package is unpacked to `<dir>` | install the pinned environment under `<dir>`; exit non-zero on any mismatch; when it was interrupted, continue if it is called again. Its output is shown as it comes, so it should report progress |
| `bin/selftest` | as the service user, before the first start | try the engine with the real model files on this card; see below |
| `bin/start` | as the service user | run in the foreground and stop on SIGTERM |

`<dir>` is always the same directory of a node, also for a later version. The
installer writes `.package` and `.installed` at its top. A finished installation
is never deleted when the installer runs again with the same package.

All three get these variables:

| Variable | Meaning |
|---|---|
| `TRUEOPEN_ENGINE_WEIGHTS` | model files, already checked against the registration |
| `TRUEOPEN_ENGINE_REGISTRY` | directory with `registry.json` |
| `TRUEOPEN_ENGINE_ENTRIES` | registry entries to serve, comma separated |
| `TRUEOPEN_ENGINE_CHAIN_MODEL_IDS` | their chain model ids, same order |
| `TRUEOPEN_ENGINE_LISTEN` | `127.0.0.1:<port>`, where the node or the tunnel connects |
| `TRUEOPEN_ENGINE_AUX_LISTEN` | `127.0.0.1:<port>`, a second port that is free for the engine's own use |
| `TRUEOPEN_ENGINE_SECRETS` | directory with `loopback`, `verifier_token`, `api_key` (mode 600). Written after `bin/install` has run |
| `TRUEOPEN_ENGINE_DATA` | directory the service user can write |
| `TRUEOPEN_ENGINE_ID` | 12 hex digits, one value per node; see `/dev/shm` below |
| `TRUEOPEN_ENGINE_CHAIN_REST` | chain REST endpoint |
| `TRUEOPEN_ENGINE_MANIFEST` | pure-manifest packages only: path to verified `manifest.canonical.json` |
| `TRUEOPEN_ENGINE_HF_HUB_CACHE` | pure-manifest packages only: `<root>/weights/hf-hub` |
| `TRUEOPEN_ENGINE_MODEL_DIR` | pure-manifest packages only: verified snapshot directory under `hf-hub` |
| `TRUEOPEN_ENGINE_SERVED_MODEL` | pure-manifest packages only: `manifest.source.repo_id` expected on `/v1/models` |
| `TRUEOPEN_ENGINE_API_KEY_FILE` | pure-manifest packages only: `<root>/secrets/api_key` (mode 600) |
| `TRUEOPEN_ENGINE_CACHE` | `bin/install` only: a directory that outlives interrupted and later installations |
| `TRUEOPEN_ENGINE_SELFTEST` | `bin/selftest` only, if the model package has test cases |

`privacy.telemetry_env` of the model package is set as well. Thread counts
(`OMP_NUM_THREADS` and the like) are not: they can change results, so the engine
sets what it was calibrated with.

## Exit codes

| Code | Meaning | What the installer does |
|---|---|---|
| 0 | done, stopped, passed | |
| 1 and others | failed | `bin/start` is started again after a while |
| 2 | this machine or a file is not the registered one | not started again; the owner is told |
| 3 | wrong settings, or not installed | the same |
| 4 | `bin/selftest`: agrees with itself, but the package has no reference to compare with | not a pass |

Only code 0 of `bin/selftest` is a pass, and without one the node does not start.
The result is kept until the engine package, the registration, the card or its
driver changes. If `bin/selftest` exits with code 2 or 3, the installer removes
`.installed` so the next `install.sh` calls `bin/install` again to repair any
damaged environment. Pass `--repair-engine` to `install.sh` to re-unpack the
verified archive from scratch and re-run `bin/install` and `bin/selftest`. An
engine package may also ship an optional `bin/check` (exit 0 intact, 2 mismatch,
3 bad settings) for standalone integrity checks.

If the model package has `self_test.cases`, `TRUEOPEN_ENGINE_SELFTEST` is a
directory with `cases.json` (`format` 1; `cases` with `id`, `entry`, `request` and
`inputs`, which are file names in the same directory). Each `request` file holds
the order input JSON in the model protocol's format; where an input media field
(such as `reference_images`) is left empty, the engine reads it from `inputs`.
The engine runs each case against every registered size and step specification of
its `entry` in `registry.json` and reports the worst-case numeric measures per
case `id`. The last line of stdout must be JSON, which the installer compares with
`pass_if`:

    {"cases": [{"id": "<case>", "measures": {"<measure>": 12}}]}

## What the engine asks of the machine

Optional, in `engine.json` at the top of the package. A key the installer does
not know is refused. It is read before anything large is downloaded.

| Key | Meaning |
|---|---|
| `format` | 1 |
| `one_card_visible` | true: refuse a machine on which more than one card is visible |
| `shm_min_gb` | least size of `/dev/shm`, whole GB |
| `swap_off` | true: refuse while swap is on, instead of a warning |
| `container_runtime` | true: require rootless Podman or Docker + NVIDIA Container Toolkit/CDI (never adds the service user to the host `docker` group) |
| `max_concurrency` | positive integer: `model_management.max_concurrency` written to `cortexd.yaml` (default 1) |

## Memory directory

Directories the engine makes in `/dev/shm` must be named
`trueopen-<anything>-$TRUEOPEN_ENGINE_ID`. The id is the first 12 hex digits of
the SHA-256 of the real path of `<dir>`. `rollback` removes exactly those that
belong to the service user.

The engine must refuse to start when the card, the packages or the source do not
match the registered environment class.
