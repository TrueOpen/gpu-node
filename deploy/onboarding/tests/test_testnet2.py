"""Unit tests for trueopen-testnet-2 network config and manifest_hash domain framing."""
from fractions import Fraction
import hashlib
import http.server
import json
import os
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
RELEASE_BASE = "https://github.com/TrueOpen/gpu-node/releases/download/v0.1.0-testnet.2/"
RELEASE_SHA256 = {
    "cortexd": "47e9bfd9edbd85fe1669410b2f3ef3acdeeca9442a676fd338edbd4cb237e51f",
    "cortexctl": "7e3ffe18ddb47d4972f6f77473656a52e957ecb04ac248f4c6292f8cc2dfe379",
}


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
            self.assertEqual(src["sha256"], RELEASE_SHA256[name])
        self.assertNotIn("outbound_relay", net)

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

    def test_first_tx_gas_limit_within_chain_cap_and_faucet_budget(self):
        op = "trueopen1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq5q9v4k"
        svc = "trueopen1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq000001"
        reg = {"service_address": svc, "stake_service_action": json.dumps({"register": {"service_pubkey": "AA=="}})}
        net = {"chain_id": "trueopen-testnet-2", "fee_denom": "uusdc", "rpc_endpoint": "https://rpc.example", "rest_endpoint": "https://rest.example"}
        m1, m2 = "e5" * 32, "e1" * 32
        row1 = {"model": "demo-480p", "chain_model_id": m1, "profile_version": 1, "env_class_id": "aa" * 32}
        row2 = {"model": "demo-720p", "chain_model_id": m2, "profile_version": 1, "env_class_id": "aa" * 32}

        def make_chain(waived_units: int, gas_price_str: str, registered: bool = False):
            def fake_json(_self, url: str):
                if url.endswith("/TrueOpen/hub/v1/params"):
                    return {"params": {
                        "service": {
                            "service_bond_min_initial": {"atomic_units": "1000000"},
                            "worker_bond_floor_by_tier": [{"resource_tier": 3, "min_bond": {"atomic_units": "238100000"}}],
                            "worker_bond_order_value_multiple": 10,
                        },
                        "dispatch_weight": {"stakeless_admission": False},
                        "no_bond": {"admission_check_rule": 1, "waived_bond": {"atomic_units": str(waived_units)}},
                        "epoch": {"epoch_length_blocks": "720"},
                    }}
                if "/TrueOpen/hub/v1/model/0x" in url:
                    return {"model": {"support_min_stake": "1000000", "pending_support_min_stake": "0"}}
                if "/TrueOpen/hub/v1/profile/0x" in url:
                    return {"profile": {"min_stake": "1000000", "resource_tier": 3}}
                if url.endswith("/status"):
                    return {"result": {"node_info": {"network": "trueopen-testnet-2"},
                                       "sync_info": {"latest_block_height": "1440", "latest_block_time": "2026-12-31T00:00:00Z", "catching_up": False}}}
                if "/TrueOpen/hub/v1/cortex_node/" in url:
                    return {"node": {"current_service_address": svc}} if registered else None
                if "/TrueOpen/hub/v1/service_bond/" in url:
                    return {"bond": {"active_bond": "0", "effective_active_bond": "0", "effective_bond_epoch": "2",
                                     "status": "SERVICE_BOND_STATUS_REGISTERED", "role_lock": "SERVICE_ROLE_LOCK_V1_WORKER"}} if registered else None
                if "/TrueOpen/task/v1/operator_env_class/" in url:
                    return {}
                if "/TrueOpen/hub/v1/model_support/" in url:
                    return None
                if "/cosmos/auth/v1beta1/accounts/" in url:
                    return {"account": {}} if registered else None
                if "/cosmos/base/node/v1beta1/config" in url:
                    return {"minimum_gas_price": gas_price_str}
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

        # 1) Unregistered 5-msg 0-bond single-tx: gas_limit in (443_217, 950_000] and fee fits inside 5 USDC faucet.
        for price_str, expected_fee in (("0.005uusdc", 4500), ("0.025uusdc", 22500)):
            with mock.patch.object(chainmod.Chain, "json", make_chain(100_000_000_000, price_str)):
                with tempfile.TemporaryDirectory() as td:
                    for d in ("keys", "state", "transactions"):
                        pathlib.Path(td, d).mkdir()
                    pathlib.Path(td, "keys", "registration.json").write_text(json.dumps(reg))
                    cfg = {"root": td, "net": net, "operator": op, "rows": [row1], "public_host": "203.0.113.7", "public_port": 18464, "ports": {"keys": 18464}}
                    with mock.patch.object(porttest, "proven", return_value=True):
                        plan.next_steps(cfg, 0, journalmod.Journal(td))
                    tx = json.loads(pathlib.Path(td, "transactions", plan.REGISTER).read_text())
                    self.assertEqual(len(tx["body"]["messages"]), 5)
                    gas_limit = int(tx["auth_info"]["fee"]["gas_limit"])
                    self.assertGreater(gas_limit, 443_217)
                    self.assertLessEqual(gas_limit, plan.FIRST_TX_MAX_GAS)
                    self.assertLess(gas_limit, 1_000_000)
                    self.assertEqual(gas_limit, 900_000)
                    fee = plan.fee_of(tx)
                    self.assertEqual(fee, expected_fee)
                    self.assertLess(plan.SERVICE_FUNDS + fee, 5_000_000)

        # 2) Unregistered 2-model 7-msg 0-bond single-tx: capped at FIRST_TX_MAX_GAS (950,000 < 1,000,000).
        with mock.patch.object(chainmod.Chain, "json", make_chain(100_000_000_000, "0.025uusdc")):
            with tempfile.TemporaryDirectory() as td:
                for d in ("keys", "state", "transactions"):
                    pathlib.Path(td, d).mkdir()
                pathlib.Path(td, "keys", "registration.json").write_text(json.dumps(reg))
                cfg = {"root": td, "net": net, "operator": op, "rows": [row1, row2], "public_host": "203.0.113.7", "public_port": 18464, "ports": {"keys": 18464}}
                with mock.patch.object(porttest, "proven", return_value=True):
                    plan.next_steps(cfg, 0, journalmod.Journal(td))
                tx = json.loads(pathlib.Path(td, "transactions", plan.REGISTER).read_text())
                self.assertEqual(len(tx["body"]["messages"]), 7)
                self.assertEqual(int(tx["auth_info"]["fee"]["gas_limit"]), plan.FIRST_TX_MAX_GAS)
                self.assertLess(int(tx["auth_info"]["fee"]["gas_limit"]), 1_000_000)

        # 3) Legacy normal bond path (4-msg 1-register + 1-msg 2-declare-models): both under 1,000,000 with >2.5x headroom.
        with mock.patch.object(chainmod.Chain, "json", make_chain(0, "0.005uusdc")):
            with tempfile.TemporaryDirectory() as td:
                for d in ("keys", "state", "transactions"):
                    pathlib.Path(td, d).mkdir()
                pathlib.Path(td, "keys", "registration.json").write_text(json.dumps(reg))
                cfg = {"root": td, "net": net, "operator": op, "rows": [row1], "public_host": "203.0.113.7", "public_port": 18464, "ports": {"keys": 18464}}
                with mock.patch.object(porttest, "proven", return_value=True):
                    plan.next_steps(cfg, 238_100_000, journalmod.Journal(td))
                reg_tx = json.loads(pathlib.Path(td, "transactions", plan.REGISTER).read_text())
                dec_tx = json.loads(pathlib.Path(td, "transactions", plan.DECLARE).read_text())
                self.assertEqual(len(reg_tx["body"]["messages"]), 4)
                self.assertEqual(int(reg_tx["auth_info"]["fee"]["gas_limit"]), 750_000)
                self.assertEqual(len(dec_tx["body"]["messages"]), 1)
                self.assertEqual(int(dec_tx["auth_info"]["fee"]["gas_limit"]), 300_000)

        # 4) Already-registered account (sequence > 0) declaring many models is NOT capped at FIRST_TX_MAX_GAS.
        many_rows = [{"model": f"m{i}", "chain_model_id": f"{i:064x}", "profile_version": 1, "env_class_id": "aa" * 32} for i in range(4)]
        with mock.patch.object(chainmod.Chain, "json", make_chain(100_000_000_000, "0.005uusdc", registered=True)):
            with tempfile.TemporaryDirectory() as td:
                for d in ("keys", "state", "transactions"):
                    pathlib.Path(td, d).mkdir()
                pathlib.Path(td, "keys", "registration.json").write_text(json.dumps(reg))
                cfg = {"root": td, "net": net, "operator": op, "rows": many_rows, "public_host": "203.0.113.7", "public_port": 18464, "ports": {"keys": 18464}}
                plan.next_steps(cfg, 0, journalmod.Journal(td))
                tx = json.loads(pathlib.Path(td, "transactions", plan.REGISTER).read_text())
                self.assertEqual(len(tx["body"]["messages"]), 8)
                self.assertGreater(int(tx["auth_info"]["fee"]["gas_limit"]), plan.FIRST_TX_MAX_GAS)

        # Direct unsigned_tx check with Fraction gas price.
        tx_direct = plan.unsigned_tx([{"@type": "/a"}] * 5, "uusdc", Fraction("0.025"), max_gas=plan.FIRST_TX_MAX_GAS)
        self.assertEqual(int(tx_direct["auth_info"]["fee"]["gas_limit"]), 900_000)
        self.assertEqual(plan.fee_of(tx_direct), 22_500)

    def test_disk_latency_walks_to_existing_dir_stays_linked_and_cleans_up(self):
        with tempfile.TemporaryDirectory() as td:
            nested = os.path.join(td, "does-not-exist", "deep", "node-root")
            self.assertEqual(hostinfo.existing_parent(nested), os.path.abspath(td))

            # Regular file and broken symlink must also walk up to the enclosing existing directory.
            regular_file = os.path.join(td, "plain-file")
            pathlib.Path(regular_file).write_text("x")
            self.assertEqual(hostinfo.existing_parent(regular_file), os.path.abspath(td))
            broken_link = os.path.join(td, "dangling")
            os.symlink(os.path.join(td, "missing-target"), broken_link)
            self.assertEqual(hostinfo.existing_parent(broken_link), os.path.abspath(td))

            # Verify the probe file stays linked during os.fsync (preventing ENOENT on FUSE mounts) and is removed afterwards.
            real_fsync = os.fsync
            seen_linked = []

            def spy_fsync(fd: int) -> None:
                probes = [n for n in os.listdir(td) if n.startswith(".trueopen-fsync-")]
                seen_linked.append(len(probes) == 1)
                real_fsync(fd)

            with mock.patch.object(os, "fsync", side_effect=spy_fsync):
                res = hostinfo.fsync_latency_ms(nested, count=3, size=64)
            self.assertEqual(len(seen_linked), 3)
            self.assertTrue(all(seen_linked), "probe file must remain linked during fsync")
            self.assertGreaterEqual(res["p50"], 0.0)
            self.assertEqual([n for n in os.listdir(td) if n.startswith(".trueopen-fsync-")], [])
            self.assertFalse(os.path.exists(os.path.join(td, "does-not-exist")))

            # doctor.check_resources succeeds cleanly on non-existent nested --root and leaves no temp file.
            table = {"models": [{"id": "demo", "needs": {"disk_gb": 1, "ram_gb": 1}}]}
            target = doctor.Target(table=table, root=nested, models=["demo"])
            with mock.patch.object(hostinfo, "cpu_quota", return_value=(8, 8.0)), \
                 mock.patch.object(hostinfo, "ram_gb", return_value=64.0), \
                 mock.patch.object(hostinfo, "disk_free_gb", return_value=200.0):
                rows = doctor.check_resources(target)
            lat_row = next(r for r in rows if r.name == "disk-latency")
            self.assertIn(lat_row.level, (doctor.PASS, doctor.WARN))
            self.assertEqual([n for n in os.listdir(td) if n.startswith(".trueopen-fsync-")], [])

    def test_gateway_reachability_partial_online_warns_zero_online_fails(self):
        net = {"chain_id": "trueopen-testnet-2", "rpc_endpoint": "https://rpc.example:443", "rest_endpoint": "https://rest.example:443"}
        target = doctor.Target(table={"models": []}, root="/tmp", models=[], net=net)
        seven_builders = [{"address": f"b{i}", "uri": f"https://198.51.100.{i}:8080"} for i in range(1, 8)]
        live_hosts = {"rpc.example", "rest.example", "198.51.100.3", "198.51.100.4", "198.51.100.7"}

        def run_net(builders, reachable_hosts):
            def fake_probe(host, _port, **_kw):
                if host in reachable_hosts:
                    return {"median_ms": 50.0, "failed": 0, "count": 10}
                return {"median_ms": None, "failed": 10, "count": 10}

            with mock.patch.object(hostinfo, "tcp_probe", side_effect=fake_probe), \
                 mock.patch.object(chainmod.Chain, "status", return_value={"chain_id": "trueopen-testnet-2", "height": 1000, "block_age_s": 1.0, "catching_up": False}), \
                 mock.patch.object(chainmod.Chain, "server_time_offset", return_value=0.0), \
                 mock.patch.object(chainmod.Chain, "builders", return_value=builders):
                return [r for r in doctor.check_network(target) if r.name == "gateway"]

        # 1) 3/7 Builders reachable -> 3 PASS, 4 WARN (non-blocking), 0 FAIL.
        gw_rows = run_net(seven_builders, live_hosts)
        self.assertEqual(len(gw_rows), 7)
        self.assertEqual(sum(1 for r in gw_rows if r.level == doctor.PASS), 3)
        self.assertEqual(sum(1 for r in gw_rows if r.level == doctor.WARN), 4)
        self.assertEqual(sum(1 for r in gw_rows if r.level == doctor.FAIL), 0)
        self.assertTrue(all("other gateways are reachable" in r.en for r in gw_rows if r.level == doctor.WARN))

        # 2) 0/7 Builders reachable -> all 7 FAIL (hard blocking).
        gw_rows = run_net(seven_builders, {"rpc.example", "rest.example"})
        self.assertEqual(len(gw_rows), 7)
        self.assertEqual(sum(1 for r in gw_rows if r.level == doctor.FAIL), 7)

        # 3) 1/1 single Builder offline -> FAIL (hard blocking).
        gw_rows = run_net([{"address": "b1", "uri": "https://198.51.100.1:8080"}], {"rpc.example", "rest.example"})
        self.assertEqual([r.level for r in gw_rows], [doctor.FAIL])

        # 4) Builders exist on chain but NONE published a URI -> FAIL (zero reachable must hard-fail).
        gw_rows = run_net([{"address": "b1", "uri": ""}, {"address": "b2", "uri": ""}], {"rpc.example", "rest.example"})
        self.assertTrue(any(r.level == doctor.FAIL for r in gw_rows))

        # 5) Chain lists zero builders -> FAIL.
        gw_rows = run_net([], {"rpc.example", "rest.example"})
        self.assertEqual([r.level for r in gw_rows], [doctor.FAIL])


if __name__ == "__main__":
    unittest.main()
