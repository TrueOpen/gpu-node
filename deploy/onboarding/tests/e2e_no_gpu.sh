#!/usr/bin/env bash
# Run as root on a throwaway Linux VM or in the container of offline.sh. Covers what does not need a GPU: the refusals, then
# the whole install of an invented model (tests/world.py) against a fake nvidia-smi and an invented chain, an interruption,
# running it again, what is left to sign, start and stop, rollback. It reaches no real chain and downloads nothing.
#   tests/e2e_no_gpu.sh <bin dir with cortexd and cortexctl>
set -uo pipefail
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
bin=$1 work=$(mktemp -d) root=/opt/trueopen-e2e
op=trueopen1sxpus493lvtkrfceu3axf9pcw6xezzukka9d95
bad=0
ok() { if "${@:2}"; then echo "PASS $1"; else echo "FAIL $1"; bad=1; fi; }
has() { grep -qF -- "$2" "$1"; }
chmod 755 "$work"
python3 "$here/tests/world.py" "$work" & world=$!
trap 'kill $world 2>/dev/null' EXIT
for _ in $(seq 50); do [ -s "$work/port" ] && break; sleep 0.2; done
export HF_ENDPOINT="http://127.0.0.1:$(cat "$work/port")/weights"
chain() { printf '%s' "$1" > "$work/chain.tmp" && mv "$work/chain.tmp" "$work/chain.json"; }
# change <python statement on d>: a changed copy of the package, in its own folder
change() { rm -rf -- "${work:?}/changed"; mkdir -p "$work/changed/packages"; ln -s "$work/tests" "$work/changed/tests"
	python3 - "$work" "$1" <<'P'
import json, sys
d = json.load(open(sys.argv[1] + "/packages/ember-hologram.json"))
exec(sys.argv[2])
json.dump(d, open(sys.argv[1] + "/changed/packages/ember-hologram.json", "w"))
P
}
args=(--root "$root" --network "$work/net.json" --packages "$work/packages" --operator "$op" --public-host 1.0.0.1 --bin-dir "$bin")
unset_gpu=$PATH

echo "== no GPU"
"$here/install.sh" "${args[@]}" > "$work/1" 2>&1; rc=$?
ok "install refuses without a GPU" test "$rc" = 2
ok "and says so in both languages" sh -c "grep -q 没有检测到 '$work/1' && grep -q 'No NVIDIA GPU detected' '$work/1'"
ok "and changed nothing" test ! -e "$root"

echo "== fake GPU"
mkdir -p "$work/fake"
cat > "$work/fake/nvidia-smi" <<'S'
#!/bin/sh
case "$*" in
*query-gpu*) for i in $(seq 0 $((${FAKE_CARDS:-1} - 1))); do echo "$i, ${FAKE_GPU:-NVIDIA RTX PRO 6000 Blackwell Server Edition}, ${FAKE_MIB:-97887}, 97000, 595.112.07"; done ;;
*) echo "| NVIDIA-SMI 595.112.07   Driver Version: 595.112.07   CUDA Version: 13.0 |" ;;
esac
S
chmod +x "$work/fake/nvidia-smi"
export PATH="$work/fake:$PATH"
"$here/node.sh" models --network "$work/net.json" > "$work/models" 2>&1
ok "models are read by address and hash" sh -c "grep -q ember-small '$work/models' && grep -q 'this machine' '$work/models'"
refuses() { # <what> <word> <arguments...>
	"$here/install.sh" "${@:3}" > "$work/refused" 2>&1; rc=$?
	if [ "$rc" = 2 ] && has "$work/refused" "$2" && [ ! -e "$root" ]; then echo "PASS install refuses $1"; else echo "FAIL install refuses $1"; bad=1; tail -40 "$work/refused"; fi
}
FAKE_GPU="NVIDIA RTX PRO 6000 Blackwell Workstation Edition" refuses "an uncalibrated edition" "Unsupported" "${args[@]}"
FAKE_CARDS=2 refuses "a second card where the engine wants one" "gpu-count" "${args[@]}"
FAKE_MIB=97251 refuses "a card with another memory than registered" "gpu-memory" "${args[@]}"
other=("${args[@]/$work\/packages/$work/changed/packages}" --models ember-small)
change 'd["format"] = 2'; refuses "an unknown format" "format 2" "${other[@]}"
change 'd["engine"]["connection"]["protocol"] = "warp"'; refuses "an unknown protocol" "warp" "${other[@]}"
change 'd["engine"]["packages"][0]["withdrawn"] = {"on": "2026-12-04", "reason": "wrong frames"}'; refuses "a withdrawn engine" "wrong frames" "${other[@]}" --accept-ask-first
change 'd["lifecycle"]["state"] = "draft"'; refuses "a draft" "package-state" "${other[@]}" --accept-ask-first
change 'd["lifecycle"]["state"] = "testnet"'; refuses "a model that is not open" "--accept-ask-first" "${other[@]}"

echo "== install"
mkdir -p "$root/cache/engine" && touch "$root/cache/engine/interrupt"
"$here/install.sh" "${args[@]}" > "$work/3" 2>&1; rc=$?
ok "an interrupted engine install says that it can be run again" sh -c "[ $rc = 2 ] && grep -q 'simply be run again' '$work/3'"
rm -- "$root/cache/engine/interrupt"
"$here/install.sh" "${args[@]}" > "$work/4" 2>&1; rc=$?
ok "install finishes" test "$rc" = 0
[ "$rc" = 0 ] || tail -40 "$work/4"
ok "the engine was not fetched again" sh -c "! grep -q 'Downloaded, hash matches: engine' '$work/4'"
ok "the engine's own output is shown" has "$work/4" "stub: step 2"
ok "the self-test ran as the service user" sh -c "[ \$(stat -c %U '$root/data/engine/selftests') = trueopen ] && grep -q 'self-test passed' '$work/4'"
ok "keys are 0600 and owned by the service user" sh -c "[ -z \"\$(find $root/keys $root/secrets -type f \\( ! -perm 600 -o ! -user trueopen \\))\" ] && [ \$(find $root/keys -type f | wc -l) = 3 ]"
ok "no file is signed for before an amount is given" sh -c "grep -q 'next-steps --root $root --bond' '$work/4' && [ -z \"\$(ls -A $root/transactions)\" ]"
service=$(python3 -c "import json; print(json.load(open('$root/keys/registration.json'))['service_address'])")

key=$(sha256sum "$root/keys/service.json")
"$here/install.sh" "${args[@]}" --bond 5000 > "$work/5" 2>&1; rc=$?
ok "install runs again" test "$rc" = 0
ok "and keeps the key" test "$key" = "$(sha256sum "$root/keys/service.json")"
ok "and does not repeat the self-test" test "$(wc -l < "$root/data/engine/selftests")" = 1
ok "one file registers, funds and declares the environment" python3 - "$root/transactions/1-register.json" "$service" <<'P'
import json, sys
m = json.load(open(sys.argv[1]))["body"]["messages"]
assert [x["@type"].rsplit(".", 1)[1] for x in m] == ["MsgStakeService", "MsgSwitchServiceRoleLock", "MsgDeclareOperatorEnvClass", "MsgSend"], m
assert m[0]["action"]["register"]["amount"] == {"atomic_units": "5000000000"} and m[3]["to_address"] == sys.argv[2]
P
ok "the models follow in the next epoch" test -s "$root/transactions/2-declare-models.json"
leak=0
for f in "$root"/keys/password "$root"/secrets/loopback "$root"/secrets/api_key "$root"/secrets/verifier_token; do
	for out in "$work"/[1-9]; do if grep -qF -- "$(cat "$f")" "$out"; then leak=1; fi; done
done
ok "no secret in the output" test "$leak" = 0

echo "== cortexd accepts the configuration"
# The operator is not on chain, so cortexd must get past its configuration and
# its key and stop at the identity lookup. Going further needs a registered node.
run_cortexd() { (cd "$root" && timeout 60 setpriv --reuid trueopen --regid trueopen --clear-groups env HOME="$root/data" "$root/bin/cortexd" -config "$root/etc/$1") > "$work/$2" 2>&1; }
"$here/node.sh" prepare-ram --root "$root"
run_cortexd cortexd.yaml cortexd
ok "cortexd loads the configuration and the key" has "$work/cortexd" "signer loaded key"
ok "and stops because the operator is not registered" has "$work/cortexd" "resolve current service identity"
[ "$bad" = 0 ] || tail -5 "$work/cortexd"

echo "== start"
"$here/node.sh" start --root "$root" > "$work/6" 2>&1; rc=$?
ok "start refuses an operator that is not set up for this node" sh -c "[ $rc = 2 ] && grep -q '/fail  \\[bond\\]' '$work/6'"
ok "and a service address without an account" grep -q '/fail  \[service-account\]' "$work/6"
chain "{\"account\": 200, \"service\": \"$service\", \"bond\": {\"active_bond\": \"5000000000\", \"role_lock\": \"SERVICE_ROLE_LOCK_V1_WORKER\"}, \"support\": {\"declared_support\": true, \"support_active\": true}, \"env\": {\"declared\": true, \"allowed_for_model\": true, \"state\": {\"env_class_id\": \"$(printf 'cd%.0s' $(seq 32))\"}}}"
"$here/node.sh" next-steps --root "$root" > "$work/7" 2>&1
ok "nothing is left to sign once the chain has it all" sh -c "grep -q 'nothing to sign' '$work/7' && [ -z \"\$(ls -A $root/transactions)\" ]"
"$here/node.sh" doctor --root "$root" > "$work/8" 2>&1
ok "doctor says first whether the machine can earn" sh -c "head -4 '$work/8' | grep -q 'Can this machine earn'"
if [ -d /run/systemd/system ]; then
	systemd-analyze verify /etc/systemd/system/trueopen-trueopen-e2e-*.service > "$work/verify" 2>&1
	ok "systemd accepts the units" sh -c "! grep -E 'trueopen-e2e.*(Unknown|Failed|Invalid|ignoring)' '$work/verify'"
	systemctl start trueopen-trueopen-e2e-{engine,tunnel,gate}.service
	sleep 25
	ok "engine, tunnel and gate stay up under systemd" systemctl is-active trueopen-trueopen-e2e-{engine,tunnel,gate}.service
	ok "the gate opens" has "$root/run/intake.json" '"accept": true'
	"$here/node.sh" stop --root "$root" > /dev/null 2>&1; rc=$?
	ok "stop refuses before a pause" test "$rc" = 2
	"$here/node.sh" pause --root "$root" > /dev/null; sleep 6
	ok "pause closes it" has "$root/run/intake.json" "paused by the operator"
	"$here/node.sh" rollback --root "$root" > /dev/null 2>&1; rc=$?
	ok "rollback refuses while running" test "$rc" = 2
	"$here/node.sh" stop --root "$root" > /dev/null 2>&1
	echo 2 > "$root/data/engine/exit-code"; systemctl start trueopen-trueopen-e2e-engine.service; sleep 12
	ok "an engine that refuses the machine is not started again and again" sh -c "[ \$(systemctl show -p NRestarts --value trueopen-trueopen-e2e-engine.service) = 0 ]"
else
	"$here/node.sh" start --root "$root" --wait > "$work/start" 2>&1; rc=$?
	ok "start goes ahead once the registration is complete" test "$rc" = 0
	sleep 25
	"$here/node.sh" status --root "$root" > "$work/state.log" 2>&1
	ok "engine, tunnel and gate stay up under the supervisor" sh -c "grep -q 'engine: active' '$work/state.log' && grep -q 'tunnel: active' '$work/state.log' && grep -q 'gate: active' '$work/state.log'"
	ok "the engine answers, also through the tunnel" python3 - "$root" <<'P'
import json, ssl, sys, urllib.request
cfg = json.load(open(sys.argv[1] + "/state/install.json")); p = cfg["ports"]; tls = sys.argv[1] + "/secrets/tls/"
urllib.request.urlopen(f"http://127.0.0.1:{p['engine']}/alive")
ctx = ssl.create_default_context(cafile=tls + "ca.pem"); ctx.load_cert_chain(tls + "client.crt", tls + "client.key")
urllib.request.urlopen(f"https://127.0.0.1:{p['tunnel']}/alive", context=ctx)
P
	ok "no thread count is set for the engine" sh -c "grep -q TRUEOPEN_ENGINE_AUX_LISTEN '$root/data/engine/start-variables' && ! grep -q THREADS '$root/data/engine/start-variables'"
	ok "the gate opens" has "$root/run/intake.json" '"accept": true'
	kill -9 "$(cat "$root/run/engine.pid" 2>/dev/null || pgrep -u trueopen -f engine/bin/start | head -1)"; sleep 5
	ok "a killed engine comes back" sh -c "pgrep -u trueopen -f engine/bin/start > /dev/null"
	echo 2 > "$root/data/engine/exit-code"; kill -9 "$(pgrep -u trueopen -f engine/bin/start | head -1)"; sleep 10
	"$here/node.sh" status --root "$root" > "$work/state.log" 2>&1
	ok "an engine that refuses the machine is not started again and again" sh -c "grep -q 'engine: failed' '$work/state.log' && [ \$(grep -c 'trying again cannot help' '$root/log/supervisor.log') = 1 ]"
	"$here/node.sh" stop --root "$root" --force > /dev/null
	ok "stop leaves no process" sh -c "! pgrep -u trueopen"
fi

echo "== rollback"
shm=$(ls -d /dev/shm/trueopen-stub-*)
"$here/node.sh" rollback --root "$root" --purge-weights > "$work/9" 2>&1; rc=$?
ok "rollback" test "$rc" = 0
ok "rollback keeps the keys and removes the rest" sh -c "[ -f $root/keys/service.json ] && [ ! -e $root/bin ] && [ ! -e $root/etc ] && [ ! -e $root/weights ] && [ ! -e $root/engine ] && ! ls /etc/systemd/system/trueopen-trueopen-e2e-* 2>/dev/null"
ok "and the engine's memory directory" test ! -e "$shm"

echo "== the same installer, a model with another connection"
change 'd["engine"]["connection"].update(protocol="ivc-service", link="plain_loopback", credentials=[]); d["lifecycle"]["state"] = "testnet"'
"$here/install.sh" "${other[@]}" --accept-ask-first > "$work/10" 2>&1; rc=$?
ok "installs after the owner's word" test "$rc" = 0
[ "$rc" = 0 ] || tail -40 "$work/10"
ok "without a tunnel" sh -c "[ -s $root/state/install.json ] && [ ! -e $root/etc/stunnel.conf ] && ! grep -q '\"name\": \"tunnel\"' $root/state/install.json"
"$here/node.sh" prepare-ram --root "$root"
run_cortexd cortexd.yaml cortexd2
ok "and cortexd accepts that configuration" sh -c "grep -q 'signer loaded key' '$work/cortexd2'"
[ "$bad" = 0 ] || tail -5 "$work/cortexd2"
PATH=$unset_gpu
echo "work files: $work"
exit $bad
