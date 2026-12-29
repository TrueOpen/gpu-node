#!/usr/bin/env bash
# vast.ai: on-start script of a VM template (Ubuntu 24.04 VM, not a container:
# the node needs to mount ramfs, which vast containers do not allow).
# Set in the template: TRUEOPEN_REF (release tag), TRUEOPEN_OPERATOR,
# TRUEOPEN_NETWORK_URL, TRUEOPEN_MODELS, TRUEOPEN_BOND (USDC), TRUEOPEN_ACCEPT_LICENCES=1
# (after reading the licences). Open one TCP port, 18464 by default.
set -euo pipefail
exec >> /var/log/trueopen-onstart.log 2>&1
: "${TRUEOPEN_REF:?}" "${TRUEOPEN_OPERATOR:?}" "${TRUEOPEN_NETWORK_URL:?}"
src=/opt/trueopen-src
command -v git >/dev/null && command -v curl >/dev/null || { apt-get update -qq; apt-get install -y -qq git curl python3 ca-certificates; }
[ -d "$src/.git" ] || git clone --depth 1 --branch "$TRUEOPEN_REF" https://github.com/TrueOpen/gpu-node "$src"
curl -fsS --retry 5 -o /opt/trueopen-network.json "$TRUEOPEN_NETWORK_URL"
host=${PUBLIC_IPADDR:-$(curl -fsS https://api.ipify.org)}
# vast maps an outside port to each inside port and tells it in this variable.
port=${VAST_TCP_PORT_18464:-18464}
args=(--operator "$TRUEOPEN_OPERATOR" --network /opt/trueopen-network.json --public-host "$host" --public-port "$port")
[ -z "${TRUEOPEN_MODELS:-}" ] || args+=(--models "$TRUEOPEN_MODELS")
[ -z "${TRUEOPEN_BOND:-}" ] || args+=(--bond "$TRUEOPEN_BOND")
[ "${TRUEOPEN_ACCEPT_LICENCES:-}" != 1 ] || args+=(--accept-licences)
"$src/deploy/onboarding/install.sh" "${args[@]}"
echo "Next: $src/deploy/onboarding/node.sh port-test, then next-steps"
