# Install and check a GPU node

```
./node.sh models --network net.json                          # cards and models
sudo ./node.sh doctor --network net.json --public-host <address>   # can this machine earn; lists licences
sudo ./install.sh --operator trueopen1... --network net.json --public-host <address> --models <model> --accept-licences
sudo ./node.sh port-test --bond <USDC>                       # prove the public port from another network, then write tx files
sudo ./node.sh start --wait                                  # waits for the registration, then starts
sudo ./node.sh next-steps | status | pause | resume | stop | check-update | upgrade | downgrade | rollback
```

## What it does

`doctor` begins with one screen: can this machine earn anything, on which card and model, is the port usable, what bond the chain asks for, and what only you can do. All single checks follow, including the licence terms of every model component and engine, and a comparison of the model package's manifest and registration against the chain.

`install.sh` runs the same checks and changes nothing if one fails. Point `--root` at an empty directory (or an existing installation of this installer): any directory that already holds unrelated files is refused so rollback can never delete your files. Then it installs system packages, `cortexd` and `cortexctl`, the registered model files, the engine package, keys, certificates, configuration and services, and runs the engine's self-test with the real model. Running it again skips what is done and continues what was interrupted; pass `--repair-engine` to re-unpack and reinstall a damaged engine.

When upgrading over a working installation, the previous working state is backed up first. If the new install or its self-test fails, the installer automatically restores the previous working version and clears any older unsigned transaction files so the node can keep serving open orders and nobody signs a stale transaction by mistake.

It does not start the node, never asks for the operator's private key, and never sends a transaction. Before writing any bond transaction, `next-steps` reads the current penalty parameters directly from the chain and requires a completed `port-test`. Transaction fees read from the chain node are capped at 2 USDC and shown before signing. It writes files for you to sign elsewhere, with everything the chain does not have yet:

| File in `transactions/` | Holds | When |
|---|---|---|
| `1-register.json` | bond (or top-up), role, environment class, the first coins of the service address | now; one signature, all or nothing |
| `2-declare-models.json` | the models this node serves | from the next epoch, because a new bond counts only then |

Where the chain admits nodes without a bond, or a model asks for no stake, there is only the first file. Because an unregistered account's first transaction is capped at 950,000 gas (below the chain's 1,000,000 first-transaction limit), start with one or two models in `1-register.json` and declare any additional models afterwards. `next-steps` looks at the chain and writes the files again with what is still missing (including top-ups if a bond fell below the minimum). Use `noded` to sign them; browser wallets can sign only one message at a time on this chain.

**Verify before signing**: because `1-register.json` and `2-declare-models.json` are generated on the GPU machine (which may be rented), copy them to your own computer that holds the operator key and inspect the entire file (`cat 1-register.json`) before running `noded tx sign`. Confirm that:
- the message count and message types match exactly what `next-steps` listed (no extra or missing messages);
- `operator_address` / `from_address` is your own address;
- the bond amount and `MsgSend` recipient (only your node's service address, 1 USDC) are right;
- `auth_info.fee.amount` matches the printed fee;
- `memo`, `payer`, `granter` and `extension_options` are empty.

`start` checks the machine again and reads the service address's account, the bond, the model support and the environment class from the chain. For a new node, it refuses to start if any check or the self-test has not passed; with `--wait` it waits for the chain. For an already-registered node that may still owe audit material, non-vital check failures or an un-retested driver/engine change still start the node in paused mode (taking no new orders) so it can deliver owed material and avoid slashing; run `./node.sh resume` once fixed and re-tested. `status` and `start` also check the public model registry and warn if the running engine was withdrawn or the model was retired. `stop` asks you to `pause` first, because stopping with open orders can cost part of the bond.

## What you must supply

- a network file: use the bundled `networks/trueopen-testnet-2.json` for `trueopen-testnet-2` (endpoints `https://testnet-rpc.trueopen.ai` and `https://testnet-rest.trueopen.ai`, pinned `node_tls_pubkey_hash`, and pre-built `linux/amd64` `cortexd` / `cortexctl` release binaries pinned by SHA-256; update the TLS pin if the `*.trueopen.ai` certificate rotates, and pair with an official `--packages` checkout until model package hashes are pinned), or fill in a copy of `networks/testnet.example.json` using official endpoints and hashes. **The network file is the root of trust**: it names the node binaries, model packages and chain endpoints installed as root, so never use one from an untrusted source. Gateways are read from the chain;
- `cortexd` and `cortexctl`: downloaded automatically and verified by SHA-256 from `programs` in `networks/trueopen-testnet-2.json`, or supplied locally via `--bin-dir` with your own build (`make build`);
- model packages: a list of `url` and `sha256` under `packages` in the network file, or `--packages <folder>`. **Only pass `--packages` with a checkout of the official registry (`github.com/TrueOpen/public-model-registry`)**: a local folder has no hash vouching for it, and its contents decide what is installed as root.

### Obtaining `noded` (on your signing machine)

`1-register.json` and `2-declare-models.json` are signed and broadcast with `noded` on the computer that holds your operator key (never copy the operator key to a rented GPU machine). Download `noded` from a published release of `https://github.com/TrueOpen/validator` when available, or build the `trueopen-testnet-2`-compatible CLI from source (Go 1.25.10+):

```sh
git clone https://github.com/TrueOpen/validator.git
cd validator
git checkout 064f0a715f9e9383562f99e618e6ca2f65f78c20
make build   # produces ./build/noded
```

## Models

The installer has no list of models and no code for one. A model package, a JSON file of the public model registry, names the files, the cards, the engine package and how the node reaches the engine. A new model on a known protocol needs a new package and nothing here.

- A package is refused if its format is unknown, its state is `draft` or `retired` (even on an already-installed machine), all its engine packages are withdrawn, its manifest/registration disagrees with the chain, or its protocol is unknown.
- Model and engine licences are printed by `doctor` and must be accepted with `--accept-licences` (any licence marked non-commercial is refused).
- A package in state `testnet`, or a card marked `ask_first`, is refused with the reason. After TrueOpen has confirmed it to you, `--accept-ask-first` goes on.
- One install is one engine package, one registration file and one environment class; the chain keeps one class per operator address. Multiple nodes on one host (different GPUs and `--root` paths) get distinct systemd unit names derived from the real path of `--root`.
- `engine.connection` decides the node's configuration, the TLS tunnel, the order of the start and the listeners. Known protocols are in `onboard/connection.py`: `ivc-service`, `mm7-loopback`, and `openai-local` (pure-manifest local OpenAI-compatible engine configured under `model_management.transport: local` with `model_manifest.hf_hub_cache`).

The engine package contract is described in [engines/README.md](engines/README.md), and the reference container-backed `openai-local` engine package lives under [engines/openai-local/README.md](engines/openai-local/README.md).

## The public port or outbound relay

By default, the node needs one TCP port reachable from outside to serve audit material keys. `doctor` resolves the address, refuses private addresses, and tests whether a loopback call via the public address returns; it never claims external reachability on that basis alone. Before paying a bond, run `./node.sh port-test` (which listens for a few minutes and serves a unique 8-character word per caller IP), open `http://<public-host>:<public-port>/` from another network such as a phone on mobile data, and type the word back. Pass `--through-gateway` only when a local NAT or Docker port proxy rewrites the caller IP and you actually called from another network.

For nodes behind NAT or an outbound-only firewall with no public inbound port, pass `--outbound-relay` instead of `--public-host` (the two flags are strictly mutually exclusive):

```
sudo ./install.sh --operator trueopen1... --network net.json --models <model> --accept-licences \
  --outbound-relay --relay relay.example.com:8443@<64-hex-spki-sha256> --relay-domain relay.example.com
sudo ./node.sh port-test --bond <USDC>
```

- Wildcard DNS `*.<relay-domain>` must point to the relay's public IP address so Verifiers can resolve the deterministic per-worker hostname `w-<sha256(chain_id + ":" + operator)[:16]>.<relay-domain>`.
- In relay mode, `cortexd` sets `audit_material.key_service_listen: ""` (zero inbound ports) and tunnels end-to-end TLS connections through the L4 TLS-SNI passthrough relay without exposing plaintext or weakening SPKI certificate pinning.
- Two mutually exclusive authentication modes are supported: `--relay-auth service_key` (default, on-chain service-key challenge) and `--relay-auth token --relay-token-file <path>` (a regular mode `0600` secret file of at least 16 bytes, copied into `<root>/secrets/relay_token`).
- `--relay-grace-ms` sets the disconnect admission-brake grace period (`5000`–`120000` ms, default `30000`). If all configured control endpoints stay disconnected beyond the grace period, `cortexd` stops taking new orders automatically.
- `port-test` in relay mode verifies TLS 1.3 + SPKI pin match against every configured control endpoint and checks public DNS resolution of `sni_host` (skipping public IP verification only with `--through-gateway`).

## Upgrading and downgrading

```
sudo ./node.sh check-update --network net-new.json
sudo ./node.sh upgrade --network net-new.json --keep-previous
sudo ./node.sh downgrade
```

- `check-update` compares the installed `cortexd`, `cortexctl`, engine package, and registration file against a pinned `--network` / `--packages` / `--bin-dir` (or reads the unpinned public registry as an advisory check) without touching the running node.
- `upgrade` runs pre-flight checks and downloads target artifacts while the node continues serving traffic, then writes `state/pause` and waits (up to `--drain-timeout`, default 900s) for both `/metrics` (`cortex_intake_gate_accepting == 0`, `cortex_task_queue_rows == 0`, `cortex_diffusion_engine_generations_in_flight == 0` when present, `cortex_panel_open_duties == 0` when present) and the admin UDS `POST /v1/task/list` (0 active rows) to report zero active work.
- Drain is strictly fail-closed: if either endpoint is unreadable or active work remains at timeout, the node is **not** stopped, `state/pause` stays active so in-flight work can finish, and `upgrade` exits non-zero (pass `--force-drain` only if you accept slashing risk for open orders).
- Nodes configured for memory-only audit material with a bond on chain require explicit `--confirm-ram-stop` before stopping.
- Upgrades that change `env_class_id` are refused unless `--allow-env-change` is passed; updated licences require `--accept-licences`.
- After swapping and passing the real-model self-test, `upgrade` starts the new version and checks engine health plus `cortexd` `/readyz` (up to `--health-timeout`, default 120s). On any failure after stopping, it automatically restores the previous working version, clears stale `transactions/`, and restarts the old services so owed audit material continues to be served.
- Passing `--keep-previous` saves the previous working version into an isolated `state/last-good/` slot (`engine.last-good`, `weights.last-good`, ~7.5 GB+ extra disk) after the upgrade succeeds so `upgrade.pending()` is cleared. `downgrade` restores `state/last-good/` inside the same pause -> fail-closed drain -> snapshot -> self-test -> health verification transaction (and rolls back to the pre-downgrade version if anything fails).

## Files

| Path under `--root` (default `/opt/trueopen-gpu`) | Content |
|---|---|
| `keys/` | service key (encrypted) and its password, mode 600. Back it up. Kept by `rollback` |
| `secrets/` | certificates and tokens of the local engine link, mode 600 |
| `ram/` | ramfs for audit keys; empty after every reboot |
| `data/` | the node's order records, the encrypted audit material and, in `data/evidence/audit-tls`, the key of the public port. Kept by `rollback` |
| `cache/` | downloads an engine keeps to install itself again |
| `transactions/` | unsigned transactions for the operator (cleared at the start of `install` and `next-steps`) |
| `state/` | what was installed, `port-test.json`, `licences-accepted`, `before-upgrade` backup, for `rollback` and upgrades |

The password lies next to the key so that the node can restart by itself: the encryption protects a copied key file, not a machine someone else controls. The service key cannot withdraw the bond or the earnings.

The node keeps encrypted audit material on the disk and takes no new orders when less than 20 GiB would stay free.

`rollback` refuses if a bond is still on chain (or if the chain cannot be reached), because rollback removes what the engine kept in `/dev/shm` for orders that may still be audited. Withdraw the bond and let audits finish first, or pass `--force` only if you are sure no order is open.

## Containers

See [docker/Dockerfile](docker/Dockerfile) and [platforms/README.md](platforms/README.md). A container needs `--gpus all` (or one card, if the engine asks for it), `--shm-size`, `--cap-add SYS_ADMIN` (to mount ramfs; where Docker applies its AppArmor profile, as on Ubuntu, also `--security-opt apparmor=unconfined`) and a volume at `/data`.

## Tests

```
tests/offline.sh <image> <bin dir>      # everything, in a container without a network
python3 -m unittest discover -s tests   # no GPU or root; serves on 127.0.0.1
tests/e2e_no_gpu.sh <bin dir>           # root, on a throwaway VM; also covers systemd
```

They install an invented model whose engine and connection the installer does not know. Not covered by any test: a real engine package, a real supported GPU, the platform templates, cortexd past the lookup of a registered operator, a real chain, taking an order.
