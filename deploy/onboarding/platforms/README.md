# Templates for rental platforms

Files only: nothing here is published on a platform.

| Platform | Use | Why |
|---|---|---|
| vast.ai | `vast/onstart.sh` in a **VM** template (Ubuntu 24.04) | ordinary vast containers cannot mount ramfs, and the node refuses to keep audit keys anywhere else |
| Lium | the image from `../docker`, start command `platforms/lium/start.sh`, a volume at `/data` | the container disk does not outlive the pod |

For both:

- choose an on-demand machine, not an interruptible one. If a sampled order's audit material is delivered late (within the chain's late window), new orders pause and the first two settlement periods in the rolling window are free, then 5% of the bond each; never delivering costs 50% of the bond and that period's income plus a suspension the first time, and 100% plus permanent exclusion of the operator address the second time. After a power cut or reboot, start the node again at once so late delivery still succeeds; material kept only in memory is lost on reboot;
- choose the exact card that `../node.sh models` shows ("Server Edition" is part of the name), and a machine or container that sees only that one;
- place `--root` on a standard local filesystem (such as the default `/opt/trueopen-gpu`), not on a FUSE-encrypted home mount (such as some cloud `/root` volumes), so `mount -t ramfs` succeeds cleanly;
- give a container a large `--shm-size`: engines keep the material of open orders in `/dev/shm`. Engines that declare `"swap_off": true` in `engine.json` refuse hosts with swap enabled (a container sees the host's swap; disable swap on the host with `swapoff -a`, or on managed cloud containers where host swap cannot be changed, run the engine's `bin/selftest` standalone for hardware checks only — do not serve live orders with swap on);
- map one TCP port to 18464 and pass the outside address and port, then prove it from another network with `../node.sh port-test` before paying a bond; on platforms without a public inbound port, pass `--outbound-relay --relay <host:port@spki> --relay-domain <domain>` instead of `--public-host` (requires wildcard DNS `*.<domain>` pointing to the relay public IP) and verify it with `../node.sh port-test`;
- obtain the network file only from TrueOpen's official repository or release (it decides what is installed as root); if passing `--packages`, use only a checkout of `github.com/TrueOpen/public-model-registry`;
- read the model and engine licences first (`../node.sh doctor`) and set `TRUEOPEN_ACCEPT_LICENCES=1` only after you agree;
- the operator's private key is never needed on the machine. Do not put it in a template variable. Inspect the whole unsigned transaction file (`cat 1-register.json`) on your own computer before signing it with `noded`.

`vast/onstart.sh` and `lium/start.sh` have not been run on the platforms.
