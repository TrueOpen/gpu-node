"""An invented model and an invented chain, for the tests. Nothing in the installer knows them.

    python3 tests/world.py <folder>      writes the files, serves them on 127.0.0.1 and prints the port

The answers of the chain follow <folder>/chain.json, read at every request, so
that a shell script can change what is registered.
"""
import datetime
import email.utils
import hashlib
import http.server
import io
import json
import os
import pathlib
import struct
import sys
import tarfile
import time

OPERATOR = "trueopen1sxpus493lvtkrfceu3axf9pcw6xezzukka9d95"
CARD = "NVIDIA RTX PRO 6000 Blackwell Server Edition"
CHAIN_MODEL = "ab" * 32
ENV_CLASS = "cd" * 32

INSTALL = """#!/bin/sh
# Two steps, so that an interruption in between can be tested.
set -eu
[ "$1" = "$(cd "$(dirname "$0")/.." && pwd)" ] || exit 3
env | grep ^TRUEOPEN_ENGINE_ | sort > "$TRUEOPEN_ENGINE_CACHE/install-variables"
echo "stub: step 1"; echo x >> "$TRUEOPEN_ENGINE_CACHE/step-1"; touch "$1/step-1"
[ ! -e "$TRUEOPEN_ENGINE_CACHE/interrupt" ] && [ ! -e /var/tmp/trueopen-stub-interrupt ] || exit 1
echo "stub: step 2"; touch "$1/ready"
"""
START = """#!/usr/bin/env python3
import http.server, os, sys
data = os.environ["TRUEOPEN_ENGINE_DATA"]
code = os.path.join(data, "exit-code")
if os.path.exists(code):
    sys.exit(int(open(code).read()))
open(os.path.join(data, "start-variables"), "w").write("\\n".join(f"{k}={v}" for k, v in sorted(os.environ.items())))
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_): pass
    def do_GET(self):
        self.send_response(200 if self.path == "/alive" else 404); self.send_header("Content-Length", "0"); self.end_headers()
host, port = os.environ["TRUEOPEN_ENGINE_LISTEN"].split(":")
http.server.HTTPServer((host, int(port)), H).serve_forever()
"""
SELFTEST = """#!/bin/sh
set -eu
[ "$(id -u)" != 0 ] || exit 3
[ -e "$(dirname "$0")/../ready" ] || exit 3
echo run >> "$TRUEOPEN_ENGINE_DATA/selftests"
mkdir -p "/dev/shm/trueopen-stub-$TRUEOPEN_ENGINE_ID"; echo order > "/dev/shm/trueopen-stub-$TRUEOPEN_ENGINE_ID/order"
[ ! -e "$TRUEOPEN_ENGINE_DATA/selftest-code" ] || exit "$(cat "$TRUEOPEN_ENGINE_DATA/selftest-code")"
[ -z "${TRUEOPEN_ENGINE_SELFTEST:-}" ] || [ "$(cat "$TRUEOPEN_ENGINE_SELFTEST"/*.txt)" = "a red ball" ] || exit 1
echo '{"passed": true, "cases": [{"id": "ball", "measures": {"error-ppm": 12}}]}'
"""


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def tar(files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as archive:
        for name, body in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.uid, info.gid = len(body), 0o777 if name.startswith("bin/") else 0o666, 1234, 1234
            archive.addfile(info, io.BytesIO(body))
    return out.getvalue()


def engine(needs=None, version="1"):
    files = {"bin/install": INSTALL.encode(), "bin/start": START.encode(), "bin/selftest": SELFTEST.encode(), "version": version.encode()}
    if needs is not None:
        files["engine.json"] = json.dumps(needs).encode()
    return tar(files)


def build(folder, base):
    """The files of an invented model under `folder`, served at `base`: package, registration, engine, weights, test input."""
    folder = pathlib.Path(folder)
    weights = {"parts/one.bin": b"1" * 3000, "parts/two.bin": b"2" * 5000}
    extra = {"guard.bin": b"g" * 100}
    registry = json.dumps({"format": "ivc-registry-1", "env_class_id": ENV_CLASS, "env_class": {"gpu": {"name": CARD, "memory_total_mib": 97887}},
                           "models": {"ember": {"files": {name: [len(raw), sha(raw)] for name, raw in weights.items()}}}, "model_ids": {"ember": "ef" * 32}}).encode()
    manifest = json.dumps({"manifest_version": 4, "runtime_requirements": {"runtime_class": "CAUSAL_LM_PREFILL_LOGPROBS_V1"}, "ivc_registry": {"registry_sha256": "0x" + sha(registry), "env_class_id": ENV_CLASS, "entry": "ember"}}).encode()
    package, request = engine({"format": 1, "one_card_visible": True, "shm_min_gb": 0}), b"a red ball"
    files = {"registry.json": registry, "manifest.json": manifest, "engine.tar.gz": package, "tests/ball.txt": request}
    files.update({"weights/acme/ember/resolve/" + "1" * 40 + "/files/" + name: raw for name, raw in weights.items()})
    files.update({"weights/acme/guard/resolve/" + "2" * 40 + "/" + name: raw for name, raw in extra.items()})
    for name, raw in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    data = {
        "format": 1, "id": "ember-hologram", "label": "Hologram, Ember", "lifecycle": {"state": "open"},
        "components": [  # licences are set below
            {"id": "net", "role": "model", "repo": "acme/ember", "revision": "1" * 40, "path_prefix": "files/", "registered_files": ["parts/*"], "extra_files": []},
            {"id": "guard", "role": "safety", "repo": "acme/guard", "revision": "2" * 40, "path_prefix": "", "registered_files": [], "extra_files": [{"path": "guard.bin", "sha256": sha(extra["guard.bin"])}]}],
        "engine": {
            "name": "ember-engine", "publisher": "Acme", "on_withdrawal": "stop_now",
            "packages": [{"version": "1", "url": base + "/engine.tar.gz", "sha256": sha(package), "published_on": "2026-12-01", "env_class_ids": [ENV_CLASS], "chain_model_ids": None, "withdrawn": None}],
            "connection": {"protocol": "mm7-loopback", "link": "mutual_tls_tunnel", "credentials": ["loopback"], "node_data_listener": True, "health": {"path": "/alive", "passes": "HTTP 200."}}},
        "needs": {"os": "linux", "arch": "x86_64", "driver_min": "570.26", "ram_gb": 1, "disk_gb": 1, "ram_disk_basis": "planned"},
        "variants": [{"id": "ember-small", "label": "Hologram, Ember small", "profile_kind": "llm_text_v1", "task_type": "HOLOGRAM_GENERATION", "input_media_types": ["text/plain"],
                      "output_media_type": "model/gltf-binary", "max_opening_bytes": 100663296, "limits": {}}],
        "cards": [{"id": "pro", "gpu_name": CARD, "vram_mib": [96000, 99500]}],
        "support": [{"card": "pro", "variant": "ember-small", "network": "trueopen-testnet-1", "profile_version": 1, "chain_model_id": CHAIN_MODEL, "manifest_url": base + "/manifest.json", "manifest_sha256": sha(manifest),
                     "registry_url": base + "/registry.json", "registry_sha256": sha(registry), "registry_entry": "ember", "env_class_id": ENV_CLASS, "min_price_bid": 77, "cpu_model": None,
                     "registered": True, "calibrated": True, "cross_host_checked": True, "onboarding": "open", "ask_first_reason": None, "free_vram_mib": 50000}],
        "safety": {}, "privacy": {"telemetry_env": {"DO_NOT_TRACK": "1"}},
        "self_test": {"cases": [{"id": "ball", "variant": "ember-small", "request": {"path": "tests/ball.txt", "sha256": sha(request)}, "inputs": [], "pass_if": [{"measure": "error-ppm", "op": "le", "value": 50}]}]}}
    licence = {"name": "Acme-1.0", "text_url": "https://acme.example/licence", "status": "verified", "sources": [{"url": "https://acme.example/page", "says": "Acme-1.0", "read_on": "2026-12-01"}],
               "terms": {"commercial_use": True, "revenue_limit_usd": 1000000, "forbidden_regions": ["XX"], "redistribution": True, "attribution": True, "use_restrictions": None, "pass_on_restrictions": False}}
    for component in data["components"]:
        component["licence"] = licence
    data["engine"]["licences"] = [{"covers": "the engine", "licence": licence}]
    write(folder, data)
    return data


def manifest_hash(raw):
    domain = b"TRUEOPEN_MODEL_MANIFEST_V4"
    return sha(b"TRUEOPEN_FRAME_V1" + struct.pack(">I", len(domain)) + domain + struct.pack(">Q", len(raw)) + raw)


def write(folder, data):
    path = pathlib.Path(folder, "packages", data["id"] + ".json")
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(data))


class Chain(http.server.BaseHTTPRequestHandler):
    """Answers like a chain node and a file server; the class attributes are the scenario."""
    height, age, clock, bond, support, env = 1000, 1.0, 0.0, None, None, {}
    account, service, price = 404, "", "0uusdc"
    stakeless, support_min, material_rule, min_bond = False, "1000000", 0, "100000000"
    block_time, manifest, rules = 0.5, None, {"v1_protocol_enabled": True, "upload_window_blocks": "225", "anchor_late_window_blocks": "172800", "anchor_timeout_free_count": 2,
                                              "anchor_timeout_rolling_window_blocks": "1209600", "anchor_timeout_slash_bps": 500, "late_unsubmitted_slash_tier1_bps": 5000,
                                              "late_unsubmitted_window_blocks": "5184000", "transition_cheat_jail_tier1_blocks": "172800", "transition_cheat_slash_tier1_bps": 500,
                                              "transition_cheat_slash_tier2_bps": 2000, "transition_cheat_slash_tier3_bps": 10000, "cheat_rolling_window_blocks": "5184000"}
    down = False
    files = {}
    folder = served = ""

    def log_message(self, *_):
        pass

    def date_time_string(self, timestamp=None):
        return email.utils.formatdate(time.time() + self.clock, usegmt=True)

    def answer(self, path):
        base = f"http://127.0.0.1:{self.server.server_port}"
        stamp = datetime.datetime.fromtimestamp(time.time() + self.clock - self.age, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.123456789Z")
        if path == "/status":
            return {"result": {"node_info": {"network": "trueopen-testnet-1"}, "sync_info": {"latest_block_height": str(self.height), "latest_block_time": stamp, "catching_up": False}}}
        if path.endswith("/hub/v1/params"):
            return {"params": {"service": {"service_bond_min_initial": {"atomic_units": self.min_bond}, "worker_bond_order_value_multiple": 400, "worker_bond_floor_by_tier": []},
                               "epoch": {"epoch_length_blocks": "300"}, "dispatch_weight": {"stakeless_admission": self.stakeless}}}
        if path.endswith("/task/v1/params"):
            return {"params": {"verification": {**self.rules, "material_lock_rule": self.material_rule}}}
        if path.endswith("/builders"):
            return {"builders": [{"builder_address": OPERATOR}]}
        if "/service_descriptor/PARTICIPANT_TYPE_BUILDER/" in path:
            return {"descriptor": {"endpoints": [{"endpoint_kind": "SERVICE_ENDPOINT_KIND_NEXUS_GRPC", "uri": base.replace("http:", "https:")}]}}
        if "/hub/v1/model/" in path:
            return {"model": {"support_min_stake": self.support_min}}
        if "/hub/v1/profile/" in path:
            return {"profile": {"min_stake": "0", "resource_tier": 0, "manifest_hash": "0x" + (self.manifest or manifest_hash(pathlib.Path(self.served, "manifest.json").read_bytes()))}}
        if path.startswith("/block?height="):
            height = int(path.split("=")[1])
            then = datetime.datetime.fromtimestamp(time.time() + self.clock - self.age - (self.height - height) * self.block_time, datetime.timezone.utc)
            return {"result": {"block": {"header": {"height": str(height), "time": then.strftime("%Y-%m-%dT%H:%M:%S.0Z")}}}}
        if "/node/v1beta1/config" in path:
            return {"minimum_gas_price": self.price}
        if "/cortex_node/" in path:
            return self.service and {"node": {"current_service_address": self.service}}
        if "/service_bond/" in path:
            return self.bond and {"bond": self.bond}
        if "/model_support/" in path:
            return self.support and {"support": self.support}
        if "/operator_env_class/" in path:
            return self.env
        return None

    def do_GET(self):
        path, ranged = self.path, self.headers.get("Range")
        state = pathlib.Path(self.folder, "chain.json") if self.folder else None
        if state and state.exists():
            for key, value in json.loads(state.read_text()).items():
                setattr(self, key, value)
        body = self.files.get(path)
        disk = pathlib.Path(self.folder, *path.split("/")) if self.folder else None
        if body is None and disk and disk.is_file():
            body = disk.read_bytes()
        if body is not None:
            start = int(ranged[6:-1]) if ranged else 0
            self.send_response(206 if ranged else 200)
            self.send_header("Content-Length", str(len(body) - start))
            self.end_headers()
            self.wfile.write(body[start:])
            return
        if self.down:
            self.send_response(503)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        found = self.answer(path)
        body = json.dumps(found or {}).encode()
        self.send_response(self.account if "/accounts/" in path else 404 if found is None or found == "" else 200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main(folder):
    Chain.folder = Chain.served = folder
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Chain)
    base = f"http://127.0.0.1:{server.server_port}"
    build(folder, base)
    net = {"format": 1, "chain_id": "trueopen-testnet-1", "rpc_endpoint": base, "rest_endpoint": base,
           "packages": [{"url": f"{base}/packages/ember-hologram.json", "sha256": sha(pathlib.Path(folder, "packages", "ember-hologram.json").read_bytes())}]}
    pathlib.Path(folder, "net.json").write_text(json.dumps(net))
    pathlib.Path(folder, "port").write_text(str(server.server_port))
    server.serve_forever()


if __name__ == "__main__":
    main(os.path.abspath(sys.argv[1]))
