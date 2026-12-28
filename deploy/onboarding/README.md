# Install and check a GPU node

中文说明见 [README.zh-CN.md](README.zh-CN.md). Every step prints Chinese and English; `--lang en` (before the command) prints English only.

```
./node.sh models --network net.json                          # cards and models
sudo ./node.sh doctor --network net.json --public-host <address>   # can this machine earn
sudo ./install.sh --operator trueopen1... --network net.json --public-host <address> --models <model> --bond <USDC>
sudo ./node.sh start --wait                                  # waits for the registration, then starts
sudo ./node.sh next-steps | status | pause | resume | stop | rollback
```

## What it does

`doctor` begins with one screen: can this machine earn anything, on which card and model, is the port usable, what bond the chain asks for, and what only you can do. All single checks follow.

`install.sh` runs the same checks and changes nothing if one fails. Then it installs system packages, `cortexd` and `cortexctl`, the registered model files, the engine package, keys, certificates, configuration and services, and runs the engine's self-test with the real model. Running it again skips what is done and continues what was interrupted.

It does not start the node, never asks for the operator's private key, and never sends a transaction. It writes files for you to sign elsewhere, with everything the chain does not have yet:

| File in `transactions/` | Holds | When |
|---|---|---|
| `1-register.json` | bond, role, environment class, the first coins of the service address | now; one signature, all or nothing |
| `2-declare-models.json` | the models this node serves | from the next epoch, because a new bond counts only then |

Where the chain admits nodes without a bond, or a model asks for no stake, there is only the first file. `next-steps` looks at the chain and writes the files again with what is still missing. Use `noded` to sign them; browser wallets can sign only one message at a time on this chain.

`start` checks the machine again and reads the service address's account, the bond, the model support and the environment class from the chain. It refuses to start if one is missing, or if the self-test has not passed; with `--wait` it waits for the chain. `stop` asks you to `pause` first, because stopping with open orders can cost part of the bond.

## What you must supply

- a network file: fill in a copy of `networks/testnet.example.json`. Gateways are read from the chain;
- `cortexd` and `cortexctl`: a URL and SHA-256 in the network file, or `--bin-dir` with your own build (`make build`);
- model packages: a list of `url` and `sha256` under `packages` in the network file, or `--packages <folder>`.

## Models

The installer has no list of models and no code for one. A model package, a JSON file of the public model registry, names the files, the cards, the engine package and how the node reaches the engine. A new model on a known protocol needs a new package and nothing here.

- A package is refused if its format is unknown, its state is `draft` or `retired`, all its engine packages are withdrawn, or its protocol is unknown.
- A package in state `testnet`, or a card marked `ask_first`, is refused with the reason. After TrueOpen has confirmed it to you, `--accept-ask-first` goes on.
- One install is one engine package, one registration file and one environment class; the chain keeps one class per operator address.
- `engine.connection` decides the node's configuration, the TLS tunnel, the order of the start and the listeners. Known protocols are in `onboard/connection.py`: `ivc-service` and `mm7-loopback`.

The engine package is described in [engines/README.md](engines/README.md). None is published yet, so today every install stops at the check.

## The public port

The node needs one port reachable from outside. Without a helper outside nobody can prove that from the machine itself. The check resolves the address, refuses private ones, and calls the port by its public address once: if that call comes back, the port mapping works. It never says that the port is reachable, only what was tested.

## Files

| Path under `--root` (default `/opt/trueopen-gpu`) | Content |
|---|---|
| `keys/` | service key (encrypted) and its password, mode 600. Back it up. Kept by `rollback` |
| `secrets/` | certificates and tokens of the local engine link, mode 600 |
| `ram/` | ramfs for audit keys; empty after every reboot |
| `data/` | the node's order records, the encrypted audit material and, in `data/evidence/audit-tls`, the key of the public port. Kept by `rollback` |
| `cache/` | downloads an engine keeps to install itself again |
| `transactions/` | unsigned transactions for the operator |
| `state/` | what was installed, for `rollback` |

The password lies next to the key so that the node can restart by itself: the encryption protects a copied key file, not a machine someone else controls. The service key cannot withdraw the bond or the earnings.

The node keeps encrypted audit material on the disk and takes no new orders when less than 20 GiB would stay free.

`rollback` also removes what the engine kept in `/dev/shm`. That is the material of orders which may still be audited: let them finish first.

## Containers

See [docker/Dockerfile](docker/Dockerfile) and [platforms/README.md](platforms/README.md). A container needs `--gpus all` (or one card, if the engine asks for it), `--shm-size`, `--cap-add SYS_ADMIN` (to mount ramfs; where Docker applies its AppArmor profile, as on Ubuntu, also `--security-opt apparmor=unconfined`) and a volume at `/data`.

## Tests

```
tests/offline.sh <image> <bin dir>      # everything, in a container without a network
python3 -m unittest discover -s tests   # no GPU or root; serves on 127.0.0.1
tests/e2e_no_gpu.sh <bin dir>           # root, on a throwaway VM; also covers systemd
```

They install an invented model whose engine and connection the installer does not know. Not covered by any test: a real engine package, a real supported GPU, the platform templates, cortexd past the lookup of a registered operator, a real chain, taking an order.
