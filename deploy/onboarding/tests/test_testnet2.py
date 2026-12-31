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
from onboard import chain as chainmod, doctor, hostinfo, install, journal as journalmod, packages, plan, porttest, table as tables  # noqa: E402

PRO = {"index": 0, "name": "NVIDIA RTX PRO 6000 Blackwell Server Edition", "vram_mib": 97887, "free_mib": 97000, "driver": "595.112.07", "cuda": "13.0"}
TESTNET2_SPKI = "69a5f408c1a03ce2f79deb428dc5fd19fdd836a5fb5257d56f31fc7b9be3ea5b"
RELEASE_BASE = "https://github.com/TrueOpen/gpu-node/releases/download/v0.1.0-testnet.1/"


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
        for name in ("cortexd", "cortexctl"):
            src = install.source_of(net, "programs", name)
            self.assertEqual(src["url"], f"{RELEASE_BASE}{name}-linux-amd64")
            self.assertRegex(src["sha256"], r"^[0-9a-f]{64}$")

    def test_no_bond_waived_bond_terms_plan_and_doctor(self):
        model_hex = "e5" * 32
        op = "trueopen1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq5q9v4k"
        svc = "trueopen1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq000001"
        rows = [{"model": "demo-v1", "chain_model_id": model_hex, "profile_version": 1, "env_class_id": "aa" * 32}]
        net = {"chain_id": "trueopen-testnet-2", "fee_denom": "uusdc", "rpc_endpoint": "https://rpc.example", "rest_endpoint": "https://rest.example"}
        tier3_floor = 238_100_000  # 238.10 USDC

        def make_chain_json(waived_units: int, rule: int, registered: bool = False, active_bond: int = 0):
            def fake_json(_self, url: str):
                if url.endswith("/TrueOpen/hub/v1/params"):
                    return {"params": {
                        "service": {
                            "service_bond_min_initial": {"atomic_units": "1000000"},
                            "worker_bond_floor_by_tier": [{"resource_tier": 3, "min_bond": {"atomic_units": str(tier3_floor)}}],
                            "worker_bond_order_value_multiple": 10,
                        },
                        "dispatch_weight": {"stakeless_admission": False},
                        "no_bond": {"admission_check_rule": rule, "waived_bond": {"atomic_units": str(waived_units)}},
                        "epoch": {"epoch_length_blocks": "720"},
                    }}
                if f"/TrueOpen/hub/v1/model/0x{model_hex}" in url:
                    return {"model": {"support_min_stake": "1000000", "pending_support_min_stake": "0"}}
                if f"/TrueOpen/hub/v1/profile/0x{model_hex}/1" in url:
                    return {"profile": {"min_stake": "1000000", "resource_tier": 3}}
                if url.endswith("/status"):
                    return {"result": {"node_info": {"network": "trueopen-testnet-2"},
                                       "sync_info": {"latest_block_height": "1440", "latest_block_time": "2026-12-31T00:00:00Z", "catching_up": False}}}
                if "/TrueOpen/hub/v1/cortex_node/" in url:
                    return {"node": {"current_service_address": svc}} if registered else None
                if "/TrueOpen/hub/v1/service_bond/" in url:
                    return {"bond": {"active_bond": str(active_bond), "effective_active_bond": str(active_bond),
                                     "effective_bond_epoch": "2", "status": "SERVICE_BOND_STATUS_REGISTERED",
                                     "role_lock": "SERVICE_ROLE_LOCK_V1_WORKER"}} if registered else None
                if "/TrueOpen/task/v1/operator_env_class/" in url:
                    return {"declared": registered, "allowed_for_model": registered, "state": {"env_class_id": "aa" * 32}} if registered else {}
                if "/TrueOpen/hub/v1/model_support/" in url:
                    return {"support": {"declared_support": registered, "support_fresh_until_epoch": "10"}} if registered else None
                if "/cosmos/auth/v1beta1/accounts/" in url:
                    return {"account": {}} if registered else None
                if "/cosmos/base/node/v1beta1/config" in url:
                    return {"minimum_gas_price": "0.005uusdc"}
                if url.endswith("/TrueOpen/task/v1/params"):
                    return {"params": {"verification": {
                        "v1_protocol_enabled": True, "upload_window_blocks": 100, "anchor_late_window_blocks": 200,
                        "anchor_timeout_rolling_window_blocks": 1000, "transition_cheat_jail_tier1_blocks": 1000,
                        "late_unsubmitted_window_blocks": 1000, "cheat_rolling_window_blocks": 1000,
                        "anchor_timeout_free_count": 1, "anchor_timeout_slash_bps": 100,
                        "late_unsubmitted_slash_tier1_bps": 500, "transition_cheat_slash_tier1_bps": 500,
                        "transition_cheat_slash_tier2_bps": 2000, "transition_cheat_slash_tier3_bps": 10000,
                    }}}
                return None
            return fake_json

        reg = {"service_address": svc, "stake_service_action": json.dumps({"register": {"service_pubkey": "AA=="}})}

        # 1) Full waiver (like live trueopen-testnet-2: 100,000 USDC waived_bond + admission_check_rule=1)
        with mock.patch.object(chainmod.Chain, "json", make_chain_json(100_000_000_000, 1)):
            terms = chainmod.Chain(net).terms(rows)
            self.assertEqual(terms["min_bond"], 0)
            self.assertEqual(terms["running_bond"], 0)
            self.assertEqual(terms["waived_bond"], 100_000_000_000)
            self.assertEqual(terms["admission_check_rule"], 1)

            with tempfile.TemporaryDirectory() as td:
                pathlib.Path(td, "keys").mkdir()
                pathlib.Path(td, "state").mkdir()
                pathlib.Path(td, "transactions").mkdir()
                pathlib.Path(td, "keys", "registration.json").write_text(json.dumps(reg))
                cfg = {"root": td, "net": net, "operator": op, "rows": rows, "public_host": "203.0.113.7", "public_port": 18464, "ports": {"keys": 18464}}
                j = journalmod.Journal(td)

                # Must still refuse writing 1-register.json before port-test passes.
                plan.next_steps(cfg, 0, j)
                self.assertFalse(pathlib.Path(td, "transactions", plan.REGISTER).exists())

                # Once port-test is proven, bond=0 writes 1-register.json with MsgStakeService(0) + MsgDeclareModelSupport in one tx.
                with mock.patch.object(porttest, "proven", return_value=True):
                    plan.next_steps(cfg, 0, j)
                tx_path = pathlib.Path(td, "transactions", plan.REGISTER)
                self.assertTrue(tx_path.exists())
                self.assertFalse(pathlib.Path(td, "transactions", plan.DECLARE).exists())
                tx = json.loads(tx_path.read_text())
                types = [m["@type"] for m in tx["body"]["messages"]]
                self.assertIn("/hub.v1.MsgStakeService", types)
                self.assertIn("/hub.v1.MsgDeclareModelSupport", types)
                stake_msg = next(m for m in tx["body"]["messages"] if m["@type"] == "/hub.v1.MsgStakeService")
                self.assertEqual(stake_msg["action"]["register"]["amount"]["atomic_units"], "0")

        # Registered node with active_bond=0 passes doctor bond check under full waiver.
        with mock.patch.object(chainmod.Chain, "json", make_chain_json(100_000_000_000, 1, registered=True, active_bond=0)):
            chk = doctor.check_registration(net, op, svc, rows)
            bond_row = next(r for r in chk if r.name == "bond")
            self.assertEqual(bond_row.level, doctor.PASS)

        # 2) Partial waiver (100 USDC waived vs 238.10 USDC floor -> still requires 138.10 USDC)
        with mock.patch.object(chainmod.Chain, "json", make_chain_json(100_000_000, 1)):
            terms = chainmod.Chain(net).terms(rows)
            self.assertEqual(terms["min_bond"], tier3_floor - 100_000_000)
            self.assertEqual(terms["running_bond"], tier3_floor - 100_000_000)
            with tempfile.TemporaryDirectory() as td:
                pathlib.Path(td, "keys").mkdir()
                pathlib.Path(td, "state").mkdir()
                pathlib.Path(td, "transactions").mkdir()
                pathlib.Path(td, "keys", "registration.json").write_text(json.dumps(reg))
                cfg = {"root": td, "net": net, "operator": op, "rows": rows, "public_host": "203.0.113.7", "public_port": 18464, "ports": {"keys": 18464}}
                j = journalmod.Journal(td)
                with mock.patch.object(porttest, "proven", return_value=True):
                    plan.next_steps(cfg, 0, j)
                    self.assertFalse(pathlib.Path(td, "transactions", plan.REGISTER).exists())
                    with self.assertRaises(plan.Refused):
                        plan.next_steps(cfg, 50_000_000, j)
        with mock.patch.object(chainmod.Chain, "json", make_chain_json(100_000_000, 1, registered=True, active_bond=0)):
            chk = doctor.check_registration(net, op, svc, rows)
            bond_row = next(r for r in chk if r.name == "bond")
            self.assertEqual(bond_row.level, doctor.WARN)

        # 3) Zero waiver (even if admission_check_rule=1, fail-closed: full 238.10 USDC required; model support deferred to next epoch)
        for rule in (0, 1):
            with mock.patch.object(chainmod.Chain, "json", make_chain_json(0, rule)):
                terms = chainmod.Chain(net).terms(rows)
                self.assertEqual(terms["min_bond"], tier3_floor)
                self.assertEqual(terms["running_bond"], tier3_floor)
                now, later, facts = plan.missing({"net": net, "operator": op, "rows": rows}, reg, tier3_floor)
                self.assertEqual(facts["lacking"], tier3_floor)
                self.assertEqual([m["@type"] for m in later], ["/hub.v1.MsgDeclareModelSupport"])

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
