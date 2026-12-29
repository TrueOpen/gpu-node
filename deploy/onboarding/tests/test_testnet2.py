"""Unit tests for trueopen-testnet-2 network config and manifest_hash domain framing."""
import hashlib
import http.server
import json
import pathlib
import struct
import sys
import tempfile
import threading
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]

import world  # noqa: E402
from onboard import doctor, hostinfo, packages, table as tables  # noqa: E402

PRO = {"index": 0, "name": "NVIDIA RTX PRO 6000 Blackwell Server Edition", "vram_mib": 97887, "free_mib": 97000, "driver": "595.112.07", "cuda": "13.0"}
TESTNET2_SPKI = "69a5f408c1a03ce2f79deb428dc5fd19fdd836a5fb5257d56f31fc7b9be3ea5b"


def _frame(domain: bytes, raw: bytes) -> str:
    return hashlib.sha256(b"TRUEOPEN_FRAME_V1" + struct.pack(">I", len(domain)) + domain + struct.pack(">Q", len(raw)) + raw).hexdigest()


class Testnet2Test(unittest.TestCase):
    def test_trueopen_testnet_2_network_file_loads_cleanly(self):
        net = tables.load_network(str(HERE.parent / "networks" / "trueopen-testnet-2.json"))
        self.assertEqual(net["format"], 1)
        self.assertEqual(net["chain_id"], "trueopen-testnet-2")
        self.assertEqual(net["address_prefix"], "trueopen")
        self.assertEqual(net["fee_denom"], "uusdc")
        self.assertEqual(net["rpc_endpoint"], "https://testnet-rpc.trueopen.ai")
        self.assertEqual(net["rest_endpoint"], "https://testnet-rest.trueopen.ai")
        self.assertEqual(net["node_tls_pubkey_hash"], TESTNET2_SPKI)
        self.assertEqual(net["packages"], [])

    def test_manifest_hash_selects_domain_and_fails_closed(self):
        diff_raw = json.dumps({
            "manifest_version": 1,
            "runtime_requirements": {"runtime_class": "DIFFUSION_STEP_SAMPLE_V1"},
            "ivc_registry": {"registry_sha256": "0x" + "11" * 32, "env_class_id": "22" * 32, "entry": "demo"},
        }, separators=(",", ":"), sort_keys=True).encode("utf-8")
        self.assertEqual(packages.manifest_hash(diff_raw), _frame(b"TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1", diff_raw))
        self.assertNotEqual(packages.manifest_hash(diff_raw), _frame(b"TRUEOPEN_MODEL_MANIFEST_V4", diff_raw))

        v4_raw = json.dumps({
            "manifest_version": 4,
            "runtime_requirements": {"runtime_class": "CAUSAL_LM_PREFILL_LOGPROBS_V1"},
            "identity": {"profile_version": 1},
        }, separators=(",", ":"), sort_keys=True).encode("utf-8")
        self.assertEqual(packages.manifest_hash(v4_raw), _frame(b"TRUEOPEN_MODEL_MANIFEST_V4", v4_raw))
        self.assertNotEqual(packages.manifest_hash(v4_raw), _frame(b"TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1", v4_raw))

        # Fail-closed on missing, unknown, non-int, malformed, or cross-domain manifests.
        bad_payloads = [
            b"{}",
            b"[]",
            b"not-json",
            b'{"manifest_version":2}',
            b'{"manifest_version":99}',
            b'{"manifest_version":"1"}',
            b'{"manifest_version":true}',
            b'{"manifest_version":1,"runtime_requirements":{"runtime_class":"CAUSAL_LM_PREFILL_LOGPROBS_V1"}}',
            b'{"manifest_version":4,"runtime_requirements":{"runtime_class":"DIFFUSION_STEP_SAMPLE_V1"}}',
            b'{"manifest_version":1,"runtime_requirements":"bad"}',
        ]
        for raw in bad_payloads:
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    packages.manifest_hash(raw)

    def test_check_on_chain_accepts_v1_diffusion_and_fails_closed_on_wrong_or_unknown(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)

        class Handler(world.Chain):
            files, folder, served = {}, tmp.name, tmp.name

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{srv.server_port}"
        pkg = world.build(tmp.name, url)

        # Rewrite manifest.json with manifest_version=1 + DIFFUSION_STEP_SAMPLE_V1
        # and publish its TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1 hash on the mock chain.
        reg_sha = world.sha(pathlib.Path(tmp.name, "registry.json").read_bytes())
        v1_manifest = json.dumps({
            "manifest_version": 1,
            "runtime_requirements": {"runtime_class": "DIFFUSION_STEP_SAMPLE_V1"},
            "ivc_registry": {"registry_sha256": "0x" + reg_sha, "env_class_id": world.ENV_CLASS, "entry": "ember"},
        }).encode("utf-8")
        pathlib.Path(tmp.name, "manifest.json").write_bytes(v1_manifest)
        pkg["support"][0]["manifest_sha256"] = world.sha(v1_manifest)
        pkg["support"][0]["network"] = "trueopen-testnet-2"
        Handler.manifest = _frame(b"TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1", v1_manifest)

        cat = packages.Catalog()
        cat.add("ember.json", json.dumps(pkg).encode("utf-8"), tmp.name)
        net = {"chain_id": "trueopen-testnet-2", "rpc_endpoint": url, "rest_endpoint": url}
        target = doctor.Target(table=cat.table, root=tmp.name, models=["ember-small"], net=net, installing=True)
        with mock.patch.object(hostinfo, "gpus", return_value=[PRO]), mock.patch.object(hostinfo, "cpu_model", return_value="Some CPU"):
            rows = doctor.check_on_chain(target)
        self.assertEqual([r.level for r in rows], [doctor.PASS])

        # If the chain has the wrong (V4) hash instead of V1, check_on_chain MUST fail.
        Handler.manifest = _frame(b"TRUEOPEN_MODEL_MANIFEST_V4", v1_manifest)
        with mock.patch.object(hostinfo, "gpus", return_value=[PRO]), mock.patch.object(hostinfo, "cpu_model", return_value="Some CPU"):
            bad_rows = doctor.check_on_chain(target)
        self.assertEqual([r.level for r in bad_rows], [doctor.FAIL])
        self.assertIn("manifest_hash", bad_rows[0].en)

        # Unknown manifest_version MUST fail-closed inside doctor.check_on_chain.
        v2_manifest = json.dumps({
            "manifest_version": 2,
            "ivc_registry": {"registry_sha256": "0x" + reg_sha, "env_class_id": world.ENV_CLASS, "entry": "ember"},
        }).encode("utf-8")
        pathlib.Path(tmp.name, "manifest.json").write_bytes(v2_manifest)
        pkg["support"][0]["manifest_sha256"] = world.sha(v2_manifest)
        cat2 = packages.Catalog()
        cat2.add("ember.json", json.dumps(pkg).encode("utf-8"), tmp.name)
        target2 = doctor.Target(table=cat2.table, root=tmp.name, models=["ember-small"], net=net, installing=True)
        with mock.patch.object(hostinfo, "gpus", return_value=[PRO]), mock.patch.object(hostinfo, "cpu_model", return_value="Some CPU"):
            unk_rows = doctor.check_on_chain(target2)
        self.assertEqual([r.level for r in unk_rows], [doctor.FAIL])
        self.assertIn("unsupported manifest_version", unk_rows[0].en)


if __name__ == "__main__":
    unittest.main()
