#!/usr/bin/env bash
# Installs into /data on the first start, then waits until the node is
# registered on chain and runs it in the foreground.
#   TRUEOPEN_OPERATOR, TRUEOPEN_PUBLIC_HOST   required
#   TRUEOPEN_NETWORK_FILE (default /data/network.json) or TRUEOPEN_NETWORK_JSON
#   TRUEOPEN_BOND (USDC, for the transaction you sign), TRUEOPEN_PUBLIC_PORT, TRUEOPEN_MODELS, TRUEOPEN_PORT_BASE, TRUEOPEN_ACCEPT_ASK_FIRST=1, TRUEOPEN_ACCEPT_LICENCES=1   optional
set -euo pipefail
here=/opt/onboarding
root=/data/node
[ $# -eq 0 ] || exec "$here/node.sh" "$@"
: "${TRUEOPEN_OPERATOR:?set TRUEOPEN_OPERATOR to your operator address}"
: "${TRUEOPEN_PUBLIC_HOST:?set TRUEOPEN_PUBLIC_HOST to the address reachable from outside}"
network=${TRUEOPEN_NETWORK_FILE:-/data/network.json}
[ -z "${TRUEOPEN_NETWORK_JSON:-}" ] || printf '%s\n' "$TRUEOPEN_NETWORK_JSON" > "$network"
args=(--root "$root" --network "$network" --operator "$TRUEOPEN_OPERATOR" --public-host "$TRUEOPEN_PUBLIC_HOST" --bin-dir "$here/bin")
[ -z "${TRUEOPEN_PUBLIC_PORT:-}" ] || args+=(--public-port "$TRUEOPEN_PUBLIC_PORT")
[ -z "${TRUEOPEN_BOND:-}" ] || args+=(--bond "$TRUEOPEN_BOND")
[ -z "${TRUEOPEN_MODELS:-}" ] || args+=(--models "$TRUEOPEN_MODELS")
[ -z "${TRUEOPEN_PORT_BASE:-}" ] || args+=(--port-base "$TRUEOPEN_PORT_BASE")
[ "${TRUEOPEN_ACCEPT_ASK_FIRST:-}" != 1 ] || args+=(--accept-ask-first)
[ "${TRUEOPEN_ACCEPT_LICENCES:-}" != 1 ] || args+=(--accept-licences)
# After a restart with the same settings and programs there is nothing to install. Going straight to the start matters:
# audit material that is due must not wait for an install, or for a chain node that does not answer for a moment.
settings=$({ printf '%s\n' "${args[@]}"; cat "$network" "$here"/bin/*; } | sha256sum)
if [ "$(cat "$root/state/container-settings" 2>/dev/null)" != "$settings" ] || ! "$here/node.sh" container-ready --root "$root"; then
	rc=0
	"$here/install.sh" "${args[@]}" || rc=$?
	if [ "$rc" = 0 ]; then
		printf '%s\n' "$settings" > "$root/state/container-settings"
	elif [ ! -e "$root/state/registered" ]; then
		# A restart policy would otherwise repeat the self-test without a pause.
		echo "The install did not finish ($rc); leaving in 10 minutes."
		sleep 600
		exit "$rc"
	fi
fi
stop=0
trap 'stop=1' TERM INT
while [ "$stop" = 0 ]; do
	"$here/node.sh" start --root "$root" --foreground --wait &
	child=$!
	trap 'stop=1; kill -TERM "$child" 2>/dev/null || true' TERM INT
	rc=0
	wait "$child" || rc=$?
	while kill -0 "$child" 2>/dev/null; do wait "$child" || rc=$?; done
	[ "$stop" = 0 ] || break
	echo "Not started, or ended ($rc); trying again in 10 s."
	sleep 10 & wait $! || true
done
