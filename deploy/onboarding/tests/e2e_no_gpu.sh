#!/usr/bin/env bash
# Run as root on a throwaway Linux VM or in the container of offline.sh. Covers what does not need a GPU: the refusals,
# audit counterexamples (existing owner disk, failing upgrade rollback + clearing old tx files, retired package on an
# installed node, rollback with bond on chain), the whole install of an invented model (tests/world.py) against a fake
# nvidia-smi and an invented chain, an interruption, running it again, port-test, what is left to sign, repair-engine,
# start and stop, rollback. It reaches no real chain and downloads nothing.
#   tests/e2e_no_gpu.sh <bin dir with cortexd and cortexctl>
set -uo pipefail
here=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
bin=$1 work=$(mktemp -d) root=/opt/trueopen-e2e disk=/opt/trueopen-e2e-disk
op=trueopen1sxpus493lvtkrfceu3axf9pcw6xezzukka9d95
bad=0
ok() { if "${@:2}"; then echo "PASS $1"; else echo "FAIL $1"; bad=1; fi; }
has() { grep -qF -- "$2" "$1"; }
chmod 755 "$work"
python3 "$here/tests/world.py" "$work" & world=$!
trap 'kill $world 2>/dev/null; rm -f -- /var/tmp/trueopen-stub-interrupt; rm -rf -- "$disk"' EXIT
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
port_test() { # <output file> <extra flags...>
	python3 - "$here/node.sh" "$root" "$1" "${@:2}" <<'P'
import subprocess, sys, time, urllib.request
cmd = [sys.argv[1], "port-test", "--root", sys.argv[2], "--minutes", "1", *sys.argv[4:]]
with open(sys.argv[3], "wb") as out:
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=out, stderr=subprocess.STDOUT)
    word = ""
    for _ in range(100):
        try:
            with urllib.request.urlopen("http://127.0.0.1:18464/", timeout=2) as r:
                word = r.read().decode().strip()
                break
        except OSError:
            time.sleep(0.05)
    proc.stdin.write((word + "\n").encode())
    proc.stdin.close()
    sys.exit(proc.wait())
P
}
base_args=(--root "$root" --network "$work/net.json" --packages "$work/packages" --operator "$op" --public-host 1.0.0.1 --bin-dir "$bin")
args=("${base_args[@]}" --accept-licences)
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
refuses "without --accept-licences" "--accept-licences" "${base_args[@]}"
FAKE_GPU="NVIDIA RTX PRO 6000 Blackwell Workstation Edition" refuses "an uncalibrated edition" "Unsupported" "${args[@]}"
FAKE_CARDS=2 refuses "a second card where the engine wants one" "gpu-count" "${args[@]}"
FAKE_MIB=97251 refuses "a card with another memory than registered" "gpu-memory" "${args[@]}"
other=("${args[@]/$work\/packages/$work/changed/packages}" --models ember-small)
change 'd["format"] = 2'; refuses "an unknown format" "format 2" "${other[@]}"
change 'd["engine"]["connection"]["protocol"] = "warp"'; refuses "an unknown protocol" "warp" "${other[@]}"
change 'd["engine"]["packages"][0]["withdrawn"] = {"on": "2026-12-04", "reason": "wrong frames"}'; refuses "a withdrawn engine" "wrong frames" "${other[@]}" --accept-ask-first
change 'd["lifecycle"]["state"] = "draft"'; refuses "a draft" "package-state" "${other[@]}" --accept-ask-first
change 'd["lifecycle"]["state"] = "testnet"'; refuses "a model that is not open" "--accept-ask-first" "${other[@]}"

echo "== counterexample A: --root holds the owner's own files"
mkdir -p "$disk/cache" "$disk/log" "$disk/bin" "$disk/data"
echo mine > "$disk/cache/family.jpg"; echo mine > "$disk/log/app.log"; echo mine > "$disk/bin/tool"; echo mine > "$disk/data/db"
chown 1000 "$disk/data/db"
"$here/install.sh" --root "$disk" --network "$work/net.json" --packages "$work/packages" --operator "$op" --public-host 1.0.0.1 --bin-dir "$bin" --accept-licences --bond 5000 > "$work/cex_a" 2>&1; rc=$?
ok "install refuses a --root with existing owner files (A)" sh -c "[ $rc = 2 ] && grep -q 'already holds other things' '$work/cex_a'"
ok "owner files and ownership are untouched (A)" sh -c "[ -f '$disk/cache/family.jpg' ] && [ -f '$disk/log/app.log' ] && [ -f '$disk/bin/tool' ] && [ \"\$(stat -c %u '$disk/data/db')\" = 1000 ]"

echo "== install"
touch /var/tmp/trueopen-stub-interrupt
"$here/install.sh" "${args[@]}" > "$work/3" 2>&1; rc=$?
ok "an interrupted engine install says that it can be run again" sh -c "[ $rc = 2 ] && grep -q 'simply be run again' '$work/3'"
rm -f -- /var/tmp/trueopen-stub-interrupt
"$here/install.sh" "${args[@]}" > "$work/4" 2>&1; rc=$?
ok "install finishes" test "$rc" = 0
[ "$rc" = 0 ] || tail -40 "$work/4"
ok "the engine was not fetched again" sh -c "! grep -q 'Downloaded, hash matches: engine' '$work/4'"
ok "the engine's own output is shown" has "$work/4" "stub: step 2"
ok "the self-test ran as the service user" sh -c "[ \$(stat -c %U '$root/data/engine/selftests') = trueopen ] && grep -q 'self-test passed' '$work/4'"
ok "keys are 0600 and owned by the service user" sh -c "[ -z \"\$(find $root/keys $root/secrets -type f \\( ! -perm 600 -o ! -user trueopen \\))\" ] && [ \$(find $root/keys -type f | wc -l) = 3 ]"
ok "no file is written before port-test" sh -c "grep -q 'port-test --root $root' '$work/4' && [ -z \"\$(ls -A $root/transactions)\" ]"
service=$(python3 -c "import json; print(json.load(open('$root/keys/registration.json'))['service_address'])")

key=$(sha256sum "$root/keys/service.json")
"$here/install.sh" "${args[@]}" --bond 5000 > "$work/5" 2>&1; rc=$?
ok "install runs again" test "$rc" = 0
ok "and keeps the key" test "$key" = "$(sha256sum "$root/keys/service.json")"
ok "and does not repeat the self-test" test "$(wc -l < "$root/data/engine/selftests")" = 1
ok "still no tx file before port-test even with --bond" sh -c "grep -q 'port-test --root $root --bond 5000' '$work/5' && [ -z \"\$(ls -A $root/transactions)\" ]"

echo "== port-test"
port_test "$work/pt_in"; rc=$?
ok "port-test rejects a local caller without --through-gateway" sh -c "[ $rc = 1 ] && grep -q 'not an outside address' '$work/pt_in' && [ -z \"\$(ls -A $root/transactions)\" ]"
port_test "$work/pt_ok" --through-gateway --bond 5000; rc=$?
ok "port-test passes with --through-gateway and writes tx files" sh -c "[ $rc = 0 ] && grep -q 'port can be reached from outside' '$work/pt_ok'"
ok "pre-sign check and chain penalties are printed" sh -c "grep -q 'cat 1-register.json' '$work/pt_ok' && grep -q 'excluded for good' '$work/pt_ok'"
ok "one file registers, funds and declares the environment" python3 - "$root/transactions/1-register.json" "$service" <<'P'
import json, sys
m = json.load(open(sys.argv[1]))["body"]["messages"]
assert [x["@type"].rsplit(".", 1)[1] for x in m] == ["MsgStakeService", "MsgSwitchServiceRoleLock", "MsgDeclareOperatorEnvClass", "MsgSend"], m
assert m[0]["action"]["register"]["amount"] == {"atomic_units": "5000000000"} and m[3]["to_address"] == sys.argv[2]
P
ok "the models follow in the next epoch" test -s "$root/transactions/2-declare-models.json"
leak=0
for f in "$root"/keys/password "$root"/secrets/loopback "$root"/secrets/api_key "$root"/secrets/verifier_token; do
	for out in "$work"/[1-9] "$work"/pt_ok; do if [ -f "$out" ] && grep -qF -- "$(cat "$f")" "$out"; then leak=1; fi; done
done
ok "no secret in the output" test "$leak" = 0

echo "== counterexamples B & C: failing upgrade rolls back and clears tx files; retired refused"
python3 - "$here" "$work" <<'P'
import json, pathlib, sys
sys.path[:0] = [sys.argv[1] + "/tests"]
import world
w = pathlib.Path(sys.argv[2])
raw = world.engine({"format": 1, "one_card_visible": True, "shm_min_gb": 0}, "2")
(w / "engine2.tar.gz").write_bytes(raw)
d = json.loads((w / "packages/ember-hologram.json").read_text())
p = d["engine"]["packages"][0]
d["engine"]["packages"].append({**p, "version": "2", "url": p["url"].replace("engine.tar", "engine2.tar"), "sha256": world.sha(raw), "published_on": "2026-12-02"})
(w / "v2/packages").mkdir(parents=True)
(w / "v2/tests").symlink_to(w / "tests")
(w / "v2/packages/ember-hologram.json").write_text(json.dumps(d))
d["lifecycle"]["state"] = "retired"
(w / "v3/packages").mkdir(parents=True)
(w / "v3/tests").symlink_to(w / "tests")
(w / "v3/packages/ember-hologram.json").write_text(json.dumps(d))
P
echo 4 > "$root/data/engine/selftest-code"
"$here/install.sh" --root "$root" --network "$work/net.json" --packages "$work/v2/packages" --operator "$op" --public-host 1.0.0.1 --bin-dir "$bin" --models ember-small --bond 5000 --accept-licences > "$work/cex_b" 2>&1; rc=$?
ok "failing upgrade self-test exits 1 (B)" test "$rc" = 1
ok "old tx files were cleared on failing upgrade (B)" test -z "$(ls -A "$root/transactions")"
ok "upgrade automatically rolled back to engine 1" sh -c "grep -q 'Went back to the version before the upgrade (engine 1)' '$work/cex_b' && [ \"\$(cat '$root/engine/version')\" = 1 ]"
rm -f -- "$root/data/engine/selftest-code"
"$here/node.sh" next-steps --root "$root" --bond 5000 > "$work/after_b" 2>&1; rc=$?
ok "restored engine 1 still has its passed self-test" sh -c "[ $rc = 0 ] && [ -s '$root/transactions/1-register.json' ]"
"$here/install.sh" --root "$root" --network "$work/net.json" --packages "$work/v3/packages" --operator "$op" --public-host 1.0.0.1 --bin-dir "$bin" --models ember-small --bond 5000 --accept-licences > "$work/cex_c" 2>&1; rc=$?
ok "installed machine refuses a retired package (C)" sh -c "[ $rc = 2 ] && grep -q 'package-state' '$work/cex_c' && [ \"\$(cat '$root/engine/version')\" = 1 ]"

echo "== repair-engine"
echo damaged > "$root/engine/version"
before_tests=$(wc -l < "$root/data/engine/selftests")
"$here/install.sh" "${args[@]}" --repair-engine > "$work/repair" 2>&1; rc=$?
ok "repair-engine restores damaged package files and re-runs self-test" sh -c "[ $rc = 0 ] && [ \"\$(cat '$root/engine/version')\" = 1 ] && [ \"\$(wc -l < '$root/data/engine/selftests')\" -gt $before_tests ]"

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
chain "{\"account\": 200, \"service\": \"$service\", \"bond\": {\"active_bond\": \"5000000000\", \"role_lock\": \"SERVICE_ROLE_LOCK_V1_WORKER\"}, \"support\": {\"declared_support\": true, \"support_active\": false, \"support_fresh_until_epoch\": \"12\"}, \"env\": {\"declared\": true, \"allowed_for_model\": true, \"state\": {\"env_class_id\": \"$(printf 'cd%.0s' $(seq 32))\"}}}"
"$here/node.sh" next-steps --root "$root" > "$work/7" 2>&1
ok "nothing is left to sign once the chain has it all" sh -c "grep -q 'nothing to sign' '$work/7' && [ -z \"\$(ls -A $root/transactions)\" ]"
"$here/node.sh" doctor --root "$root" > "$work/8" 2>&1
ok "doctor says first whether the machine can earn" sh -c "head -4 '$work/8' | grep -q 'Can this machine earn'"
if [ -d /run/systemd/system ]; then
	inst=$(python3 -c "import json; print(json.load(open('$root/state/install.json'))['instance'])")
	systemd-analyze verify /etc/systemd/system/trueopen-"$inst"-*.service > "$work/verify" 2>&1
	ok "systemd accepts the units" sh -c "! grep -E 'trueopen-e2e.*(Unknown|Failed|Invalid|ignoring)' '$work/verify'"
	systemctl start trueopen-"$inst"-{engine,tunnel,gate}.service
	sleep 25
	ok "engine, tunnel and gate stay up under systemd" systemctl is-active trueopen-"$inst"-{engine,tunnel,gate}.service
	ok "the gate opens" has "$root/run/intake.json" '"accept": true'
	"$here/node.sh" stop --root "$root" > /dev/null 2>&1; rc=$?
	ok "stop refuses before a pause" test "$rc" = 2
	"$here/node.sh" pause --root "$root" > /dev/null; sleep 6
	ok "pause closes it" has "$root/run/intake.json" "paused by the operator"
	"$here/node.sh" rollback --root "$root" --force > /dev/null 2>&1; rc=$?
	ok "rollback refuses while running" test "$rc" = 2
	"$here/node.sh" stop --root "$root" > /dev/null 2>&1
	echo 2 > "$root/data/engine/exit-code"; systemctl start trueopen-"$inst"-engine.service; sleep 12
	ok "an engine that refuses the machine is not started again and again" sh -c "[ \$(systemctl show -p NRestarts --value trueopen-'$inst'-engine.service) = 0 ]"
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

echo "== rollback & counterexample D"
shm=$(ls -d /dev/shm/trueopen-stub-*)
"$here/node.sh" rollback --root "$root" --purge-weights > "$work/9_refuse" 2>&1; rc=$?
ok "rollback refuses while a bond is still on chain (D)" sh -c "[ $rc = 2 ] && grep -q -- '--force' '$work/9_refuse'"
"$here/node.sh" rollback --root "$root" --purge-weights --force > "$work/9" 2>&1; rc=$?
ok "rollback with --force" test "$rc" = 0
ok "rollback keeps the keys and removes the rest" sh -c "[ -f $root/keys/service.json ] && [ ! -e $root/bin ] && [ ! -e $root/etc ] && [ ! -e $root/weights ] && [ ! -e $root/engine ] && ! ls /etc/systemd/system/trueopen-trueopen-e2e-* 2>/dev/null"
ok "and the engine's memory directory" test ! -e "$shm"
ok "and the separate owner disk is still intact (D)" sh -c "[ -f '$disk/cache/family.jpg' ] && [ -f '$disk/log/app.log' ] && [ -f '$disk/bin/tool' ] && [ -f '$disk/data/db' ]"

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
