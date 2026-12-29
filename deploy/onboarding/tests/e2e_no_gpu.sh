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
trap 'kill $world ${relay_srv:-} 2>/dev/null; rm -f -- /var/tmp/trueopen-stub-interrupt; rm -rf -- "$disk" /opt/trueopen-e2e-relay /opt/trueopen-e2e-up' EXIT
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
ok "and says why no GPU was found" grep -q 'No NVIDIA GPU detected' "$work/1"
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
ok "bundled trueopen-testnet-2 network file loads cleanly" python3 - "$here" <<'P'
import sys
sys.path[:0] = [sys.argv[1]]
from onboard import table as tables
net = tables.load_network(sys.argv[1] + "/networks/trueopen-testnet-2.json")
assert net["chain_id"] == "trueopen-testnet-2" and net["rpc_endpoint"] == "https://testnet-rpc.trueopen.ai" and net["rest_endpoint"] == "https://testnet-rest.trueopen.ai", net
P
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
ok "start refuses an operator that is not set up for this node" sh -c "[ $rc = 2 ] && grep -q 'fail  \\[bond\\]' '$work/6'"
ok "and a service address without an account" grep -q 'fail  \[service-account\]' "$work/6"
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

echo "== outbound relay mode (--outbound-relay)"
rroot=/opt/trueopen-e2e-relay
# Mutual exclusion with --public-host
"$here/install.sh" --root "$rroot" --network "$work/net.json" --packages "$work/packages" --operator "$op" --public-host 1.0.0.1 --outbound-relay --relay "127.0.0.1:9443@$(printf 'a%.0s' $(seq 64))" --relay-domain relay.example.com --bin-dir "$bin" --accept-licences > "$work/relay_mutex" 2>&1; rc=$?
ok "outbound-relay refuses --public-host mutual exclusion" sh -c "[ $rc = 2 ] && grep -q 'mutually exclusive' '$work/relay_mutex'"
# Loose 0644 token file refused
echo "super-secret-relay-token-123456" > "$work/relay_tok_loose"
chmod 644 "$work/relay_tok_loose"
"$here/install.sh" --root "$rroot" --network "$work/net.json" --packages "$work/packages" --operator "$op" --outbound-relay --relay "127.0.0.1:9443@$(printf 'a%.0s' $(seq 64))" --relay-domain relay.example.com --relay-auth token --relay-token-file "$work/relay_tok_loose" --bin-dir "$bin" --accept-licences > "$work/relay_loose" 2>&1; rc=$?
ok "outbound-relay refuses 0644 token file" sh -c "[ $rc = 2 ] && grep -q '0600' '$work/relay_loose'"

# Start a local TLS 1.3 stub relay server inside the offline container
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=relay.test -keyout "$work/relay.key" -out "$work/relay.crt" >/dev/null 2>&1
relay_spki=$(openssl x509 -in "$work/relay.crt" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum | awk '{print $1}')
python3 - "$work/relay.crt" "$work/relay.key" "$work/relay.port" <<'P' &
import socket, ssl, sys
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(sys.argv[1], sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 0))
s.listen(16)
open(sys.argv[3], "w").write(str(s.getsockname()[1]))
while True:
    c, _ = s.accept()
    try:
        with ctx.wrap_socket(c, server_side=True) as t:
            t.settimeout(1.0)
            try: t.recv(16)
            except OSError: pass
    except OSError:
        c.close()
P
relay_srv=$!
for _ in $(seq 50); do [ -s "$work/relay.port" ] && break; sleep 0.1; done
relay_port=$(cat "$work/relay.port")
sni_host=$(python3 -c "import hashlib; print('w-' + hashlib.sha256('trueopen-testnet-1:$op'.encode()).hexdigest()[:16] + '.relay.example.com')")
echo "1.0.0.1 $sni_host" >> /etc/hosts
echo "super-secret-relay-token-123456" > "$work/relay_tok"
chmod 600 "$work/relay_tok"
chain "{}"
"$here/install.sh" --root "$rroot" --network "$work/net.json" --packages "$work/packages" --operator "$op" \
	--outbound-relay --relay "127.0.0.1:${relay_port}@${relay_spki}" --relay-domain relay.example.com \
	--relay-auth token --relay-token-file "$work/relay_tok" --relay-grace-ms 15000 \
	--port-base 18480 --bin-dir "$bin" --accept-licences > "$work/relay_install" 2>&1; rc=$?
ok "outbound-relay install succeeds" test "$rc" = 0
[ "$rc" = 0 ] || tail -40 "$work/relay_install"
ok "outbound-relay writes empty key_service_listen and outbound_relay block" python3 - "$rroot" "$sni_host" "$relay_spki" "$relay_port" <<'P'
import json, os, stat, sys
rroot, sni, spki, rport = sys.argv[1:5]
lines = [l for l in open(rroot + "/etc/cortexd.yaml") if not l.lstrip().startswith("#")]
am = json.loads("\n".join(lines))["audit_material"]
assert am["key_service_listen"] == "", am
assert am["key_service_endpoint"] == "https://" + sni, am
r = am["outbound_relay"]
assert r["enabled"] is True and r["sni_host"] == sni and r["auth_mode"] == "token", r
assert r["token_file"] == rroot + "/secrets/relay_token" and r["disconnect_brake_grace_ms"] == 15000, r
assert r["control_endpoints"] == [{"address": f"127.0.0.1:{rport}", "tls_pubkey_hash": spki}], r
st = os.lstat(r["token_file"])
assert stat.S_IMODE(st.st_mode) == 0o600, oct(st.st_mode)
P
"$here/node.sh" port-test --root "$rroot" --bond 5000 > "$work/relay_pt" 2>&1; rc=$?
ok "outbound-relay port-test verifies TLS 1.3 + SPKI pin and writes tx files" sh -c "[ $rc = 0 ] && grep -q 'SPKI pins verified' '$work/relay_pt' && [ -s '$rroot/transactions/1-register.json' ]"
"$here/node.sh" prepare-ram --root "$rroot"
(cd "$rroot" && timeout 60 setpriv --reuid trueopen --regid trueopen --clear-groups env HOME="$rroot/data" "$rroot/bin/cortexd" -config "$rroot/etc/cortexd.yaml") > "$work/cortexd_relay" 2>&1
ok "cortexd accepts outbound_relay configuration and loads key" sh -c "grep -q 'signer loaded key' '$work/cortexd_relay' && grep -q 'resolve current service identity' '$work/cortexd_relay'"
[ "$bad" = 0 ] || tail -10 "$work/cortexd_relay"
"$here/node.sh" rollback --root "$rroot" --purge-weights --force > /dev/null 2>&1

echo "== check-update, upgrade (--keep-previous, fail-closed drain, rollback) & downgrade"
uroot=/opt/trueopen-e2e-up
mkdir -p "$work/stub-bin"
cp "$bin/cortexctl" "$work/stub-bin/cortexctl"
cat > "$work/stub-bin/cortexd" <<'STUB'
#!/usr/bin/env python3
import http.server, json, os, pathlib, signal, socketserver, sys, threading
cfg_path = sys.argv[sys.argv.index("-config") + 1]
lines = [l for l in open(cfg_path) if not l.lstrip().startswith("#")]
cfg = json.loads("\n".join(lines))
root = os.path.dirname(os.path.dirname(cfg_path))
health_host, health_port = cfg["health"]["bind"].split(":")
uds_path = cfg["admin"]["uds_path"]
ctrl_path = os.path.join(root, "data", "stub-ctrl.json")
def ctrl():
    try: return json.loads(pathlib.Path(ctrl_path).read_text())
    except OSError: return {}
def eng_ver():
    try: return pathlib.Path(root, "engine", "version").read_text().strip()
    except OSError: return "?"
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_): pass
    def do_GET(self):
        c = ctrl()
        if self.path == "/readyz":
            fail_ver = c.get("fail_readyz_version")
            code = 503 if fail_ver and fail_ver == eng_ver() else 200
            body = b"unready" if code != 200 else b"ready"
            self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        elif self.path == "/metrics":
            paused = os.path.exists(os.path.join(root, "state", "pause"))
            in_flight = c.get("in_flight", 0)
            body = f'cortex_build_info{{version="stub"}} 1\ncortex_intake_gate_accepting {0 if paused else 1}\ncortex_diffusion_engine_generations_in_flight {in_flight}\n'.encode()
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        else:
            self.send_response(404); self.end_headers()
class U(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_): pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        if n: self.rfile.read(n)
        rows = ctrl().get("uds_rows", [])
        body = json.dumps({"rows": rows}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
if os.path.exists(uds_path): os.unlink(uds_path)
class US(socketserver.UnixStreamServer): allow_reuse_address = True
hs = http.server.ThreadingHTTPServer((health_host, int(health_port)), H)
us = US(uds_path, U)
os.chmod(uds_path, 0o660)
threading.Thread(target=hs.serve_forever, daemon=True).start()
threading.Thread(target=us.serve_forever, daemon=True).start()
stop = threading.Event()
signal.signal(signal.SIGTERM, lambda *_: stop.set())
signal.signal(signal.SIGINT, lambda *_: stop.set())
stop.wait()
hs.shutdown(); us.shutdown()
STUB
chmod 755 "$work/stub-bin/cortexd"

"$here/install.sh" --root "$uroot" --network "$work/net.json" --packages "$work/packages" --operator "$op" --public-host 1.0.0.1 --port-base 18490 --bin-dir "$work/stub-bin" --accept-licences > "$work/up_install" 2>&1; rc=$?
ok "upgrade test node installs" test "$rc" = 0
uservice=$(python3 -c "import json; print(json.load(open('$uroot/keys/registration.json'))['service_address'])")
chain "{\"account\": 200, \"service\": \"$uservice\", \"bond\": {\"active_bond\": \"5000000000\", \"role_lock\": \"SERVICE_ROLE_LOCK_V1_WORKER\"}, \"support\": {\"declared_support\": true, \"support_active\": false, \"support_fresh_until_epoch\": \"12\"}, \"env\": {\"declared\": true, \"allowed_for_model\": true, \"state\": {\"env_class_id\": \"$(printf 'cd%.0s' $(seq 32))\"}}}"
"$here/node.sh" check-update --root "$uroot" --packages "$work/v2/packages" --bin-dir "$work/stub-bin" > "$work/up_chk" 2>&1; rc=$?
ok "check-update detects engine 1 -> 2" sh -c "[ $rc = 0 ] && grep -q 'engine: 1' '$work/up_chk'"
if [ ! -d /run/systemd/system ]; then
	"$here/node.sh" start --root "$uroot" > "$work/up_start" 2>&1; rc=$?
	ok "upgrade test node starts under supervisor" test "$rc" = 0
	sleep 4
	echo '{"in_flight": 1}' > "$uroot/data/stub-ctrl.json"
	"$here/node.sh" upgrade --root "$uroot" --packages "$work/v2/packages" --bin-dir "$work/stub-bin" --drain-timeout 2 > "$work/up_drain" 2>&1; rc=$?
	ok "upgrade aborts on drain timeout, keeps pause active, does not stop node" sh -c "[ $rc = 2 ] && grep -q 'remains paused' '$work/up_drain' && [ -f '$uroot/state/pause' ] && [ \"\$(cat '$uroot/engine/version')\" = 1 ]"
	rm -f -- "$uroot/state/pause"
	echo '{"in_flight": 0, "uds_rows": []}' > "$uroot/data/stub-ctrl.json"
	"$here/node.sh" upgrade --root "$uroot" --packages "$work/v2/packages" --bin-dir "$work/stub-bin" --keep-previous --drain-timeout 15 --health-timeout 20 > "$work/up_ok" 2>&1; rc=$?
	ok "upgrade --keep-previous succeeds, isolates state/last-good and clears pending" sh -c "[ $rc = 0 ] && [ \"\$(cat '$uroot/engine/version')\" = 2 ] && [ -f '$uroot/state/last-good/complete' ] && [ ! -e '$uroot/state/before-upgrade/complete' ] && [ -d '$uroot/engine.last-good' ] && [ ! -e '$uroot/state/pause' ]"
	[ "$rc" = 0 ] || tail -40 "$work/up_ok"
	"$here/node.sh" downgrade --root "$uroot" --drain-timeout 15 --health-timeout 20 > "$work/down_ok" 2>&1; rc=$?
	ok "downgrade restores v1 and clears state/last-good" sh -c "[ $rc = 0 ] && [ \"\$(cat '$uroot/engine/version')\" = 1 ] && [ ! -e '$uroot/state/last-good' ] && [ ! -e '$uroot/engine.last-good' ]"
	[ "$rc" = 0 ] || tail -40 "$work/down_ok"
	echo '{"in_flight": 0, "uds_rows": [], "fail_readyz_version": "2"}' > "$uroot/data/stub-ctrl.json"
	"$here/node.sh" upgrade --root "$uroot" --packages "$work/v2/packages" --bin-dir "$work/stub-bin" --drain-timeout 15 --health-timeout 4 > "$work/up_health_fail" 2>&1; rc=$?
	ok "upgrade auto-rolls back and restarts v1 on post-start /readyz failure" sh -c "[ $rc = 1 ] && [ \"\$(cat '$uroot/engine/version')\" = 1 ] && grep -q 'Restarted the previous working version' '$work/up_health_fail'"
	"$here/node.sh" stop --root "$uroot" --force > /dev/null 2>&1
	"$here/node.sh" rollback --root "$uroot" --purge-weights --force > /dev/null 2>&1
fi
PATH=$unset_gpu
echo "work files: $work"
exit $bad
