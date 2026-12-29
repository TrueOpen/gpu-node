"""Unit tests for pure-manifest openai-local onboarding (v1.1 gaps 1-6 + Q3 security gates)."""
from __future__ import annotations

import hashlib
import http.server
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
ONBOARD_ROOT = HERE.parent
ENGINE_DIR = ONBOARD_ROOT / "engines" / "openai-local"
sys.path[:0] = [str(ONBOARD_ROOT), str(HERE)]

import world  # noqa: E402
from onboard import connection, doctor, engine, fetch, hostinfo, install, packages, plan, rollout, services, table as tables, upgrade  # noqa: E402
from onboard.journal import Journal  # noqa: E402
from onboard.ui import Refused  # noqa: E402

PRO = {"index": 0, "name": "NVIDIA RTX PRO 6000 Blackwell Server Edition", "vram_mib": 97887, "free_mib": 97000, "driver": "595.112.07", "cuda": "13.0"}
MODEL_HEX = "75" * 32
REV_HEX = "017b9c7af6b5689d5dd426a76e0bc077eb5ca20a"
PINNED_IMAGE = "docker.io/vllm/vllm-openai@sha256:a4a4c0437bf7240089da5f08aa370c4aee17ae5290f7a3b468825ee26c4c3a6b"


def _load_module(name: str, path: pathlib.Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _frame_v4(raw: bytes) -> str:
    dom = b"TRUEOPEN_MODEL_MANIFEST_V4"
    return hashlib.sha256(b"TRUEOPEN_FRAME_V1" + struct.pack(">I", len(dom)) + dom + struct.pack(">Q", len(raw)) + raw).hexdigest()


def _text_manifest(repo_id: str = "Acme/Prose-7B-FP8", revision: str = REV_HEX, profile_version: int = 1, model_hex: str = MODEL_HEX,
                   files: list | None = None, repo_type: str = "model") -> bytes:
    doc = {
        "manifest_version": 4,
        "identity": {"model_id": "0x" + model_hex, "profile_version": profile_version, "display_name": "Prose 7B FP8"},
        "source": {"provider": "HUGGINGFACE", "repo_id": repo_id, "repo_type": repo_type, "revision": revision},
        "runtime_requirements": {"runtime_class": "CAUSAL_LM_PREFILL_LOGPROBS_V1", "required_top_k": 20},
        "artifacts": {
            "files": files if files is not None else [
                {"path": "tokenizer.json", "size_bytes": 12, "digest": "sha256:" + world.sha(b'{"tok":true}')},
                {"path": "model.safetensors", "size_bytes": 16, "digest": "sha256:" + world.sha(b"0" * 16)},
            ]
        },
    }
    return json.dumps(doc, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _text_package(base_url: str, manifest_raw: bytes, eng_tar: bytes, *, profile_version: int = 1, calibrated: bool = True,
                  card_id: str | None = "pro", max_concurrency: int = 1) -> dict:
    licence = {
        "name": "Apache-2.0", "text_url": "https://acme.example/apache2", "status": "verified",
        "sources": [{"url": "https://acme.example/src", "says": "Apache-2.0", "read_on": "2026-12-28"}],
        "terms": {"commercial_use": True, "revenue_limit_usd": None, "forbidden_regions": [], "redistribution": True,
                  "attribution": True, "use_restrictions": None, "pass_on_restrictions": False},
    }
    return {
        "format": 1, "id": "acme-prose-text", "label": "Text, Prose 7B FP8",
        "lifecycle": {"state": "open"},
        "components": [{
            "id": "model", "role": "model", "repo": "Acme/Prose-7B-FP8", "revision": REV_HEX,
            "path_prefix": "", "registered_files": ["*"], "extra_files": [], "licence": licence,
        }],
        "engine": {
            "name": "openai-local", "publisher": "TrueOpen", "on_withdrawal": "stop_now",
            "packages": [{
                "version": "1", "url": base_url + "/engine.tar.gz", "sha256": world.sha(eng_tar),
                "published_on": "2026-12-29", "env_class_ids": None, "chain_model_ids": [MODEL_HEX], "withdrawn": None,
            }],
            "connection": {
                "protocol": "openai-local", "link": "plain_loopback", "credentials": ["api_key"],
                "node_data_listener": False, "health": {"path": "/health", "passes": "HTTP 200."},
            },
            "licences": [{"covers": "engine", "licence": licence}],
        },
        "needs": {"os": "linux", "arch": "x86_64", "driver_min": "570.26", "ram_gb": 1, "disk_gb": 1, "ram_disk_basis": "measured"},
        "variants": [{
            "id": "prose-7b-text", "label": "Text, Prose 7B FP8", "profile_kind": "llm_text_v1",
            "task_type": "TEXT_GENERATION", "input_media_types": ["text/plain"],
            "output_media_type": "text/plain", "max_opening_bytes": 100663296, "limits": {},
        }],
        "cards": [{"id": "pro", "gpu_name": PRO["name"], "vram_mib": [96000, 99500]}] if card_id else [],
        "support": [{
            "card": card_id, "variant": "prose-7b-text", "network": "trueopen-testnet-2",
            "profile_version": profile_version, "chain_model_id": MODEL_HEX,
            "manifest_url": base_url + "/manifest.canonical.json", "manifest_sha256": world.sha(manifest_raw),
            "registry_url": None, "registry_sha256": None, "registry_entry": None, "env_class_id": None,
            "min_price_bid": 10, "cpu_model": None, "registered": True, "calibrated": calibrated,
            "cross_host_checked": True, "onboarding": "open", "ask_first_reason": None, "free_vram_mib": 40000,
        }],
        "safety": {},
        "privacy": {"telemetry_env": {"HF_HUB_OFFLINE": "1", "DO_NOT_TRACK": "1"}},
        "self_test": None,
    }


class OpenAILocalOnboardingTest(unittest.TestCase):
    def test_openai_local_protocol_and_node_config(self):
        conn = {"protocol": "openai-local", "link": "plain_loopback", "credentials": ["api_key"],
                "node_data_listener": False, "health": {"path": "/health", "passes": "HTTP 200."}}
        self.assertEqual(connection.check(conn)["protocol"], "openai-local")
        self.assertEqual(connection.target(conn), connection.MODEL_MANAGEMENT)
        self.assertFalse(connection.tunnelled(conn))

        # Reject tunnel or data listener on openai-local
        with self.assertRaises(Refused):
            connection.check({**conn, "link": "mutual_tls_tunnel"})
        with self.assertRaises(Refused):
            connection.check({**conn, "node_data_listener": True})
        with self.assertRaises(Refused):
            connection.model_management_settings(conn, "/opt/node", {"engine": 18000}, max_concurrency=0)
        with self.assertRaises(Refused):
            fetch.read_declaration(json.dumps({"format": 1, "max_concurrency": 0}).encode())

        cfg = {
            "root": "/opt/node", "engine": "openai-local", "operator": world.OPERATOR,
            "net": {"chain_id": "trueopen-testnet-2", "rpc_endpoint": "https://rpc.example", "rest_endpoint": "https://rest.example", "fee_denom": "uusdc"},
            "rows": [{"chain_model_id": MODEL_HEX, "profile_version": 1, "profile_kind": "llm_text_v1", "min_price_bid": 10,
                      "registry_sha256": None, "registry_url": None, "registry_entry": None, "env_class_id": None}],
            "connection": conn, "builders": [world.OPERATOR],
            "ports": {"engine": 18000, "tunnel": 18001, "health": 18002, "data": 18003, "keys": 18004, "engine_aux": 18005},
            "public_host": "1.2.3.4", "public_port": 18004, "max_opening_bytes": 100663296, "max_concurrency": 4,
        }
        node_cfg = install.node_config(cfg, "")
        self.assertNotIn("diffusion", node_cfg)
        self.assertEqual(node_cfg["model_management"]["transport"], "local")
        self.assertEqual(node_cfg["model_management"]["endpoint"], "http://127.0.0.1:18000")
        self.assertEqual(node_cfg["model_management"]["max_concurrency"], 4)
        self.assertEqual(node_cfg["model_management"]["api_key_file"], "/opt/node/secrets/api_key")
        # Gap 3: cache_dir MUST be preserved alongside hf_hub_cache
        self.assertEqual(node_cfg["model_manifest"]["cache_dir"], "/opt/node/data/manifests")
        self.assertEqual(node_cfg["model_manifest"]["hf_hub_cache"], "/opt/node/weights/hf-hub")
        self.assertEqual(node_cfg["local_identity"]["supported_model_profiles"], [f"{MODEL_HEX}@1=llm_text_v1"])

    def test_gap1_table_rows_for_refuses_uncalibrated_or_null_card(self):
        mraw = _text_manifest()
        eng = world.engine({"format": 1})
        cat_uncal = packages.Catalog()
        cat_uncal.add("p.json", json.dumps(_text_package("https://ex.invalid", mraw, eng, calibrated=False)).encode())
        card = tables.card_for(cat_uncal.table, PRO["name"], PRO["vram_mib"])
        self.assertEqual(tables.rows_for(cat_uncal.table, card, "trueopen-testnet-2"), [])

        cat_nocard = packages.Catalog()
        cat_nocard.add("p.json", json.dumps(_text_package("https://ex.invalid", mraw, eng, calibrated=True, card_id=None)).encode())
        self.assertIsNone(tables.card_for(cat_nocard.table, PRO["name"], PRO["vram_mib"]))
        self.assertEqual(tables.rows_for(cat_nocard.table, None, "trueopen-testnet-2"), [])

    def test_gap2_selftest_state_and_groups_include_manifest_and_profile_version(self):
        m1 = _text_manifest(profile_version=1)
        m2 = _text_manifest(profile_version=2)
        eng = world.engine({"format": 1})
        row1 = {
            "model": "prose-7b-text", "package": "acme-prose-text", "chain_model_id": MODEL_HEX,
            "manifest_sha256": world.sha(m1), "profile_version": 1,
            "registry_sha256": None, "registry_entry": None, "registry_url": None, "env_class_id": None,
        }
        row2_sha = {**row1, "manifest_sha256": world.sha(m2)}
        row2_ver = {**row1, "profile_version": 2}
        base_cfg = {"root": "/opt/node", "gpu": 0, "engine_package": {"sha256": world.sha(eng)}, "rows": [row1]}
        with mock.patch.object(hostinfo, "gpus", return_value=[PRO]):
            _, h1 = engine._state(base_cfg)
            _, h2 = engine._state({**base_cfg, "rows": [row2_sha]})
            _, h3 = engine._state({**base_cfg, "rows": [row2_ver]})
        self.assertNotEqual(h1, h2)
        self.assertNotEqual(h1, h3)

        # doctor.groups() separates pure-manifest rows with distinct manifest_sha256/profile_version
        pkg = _text_package("https://ex.invalid", m1, eng, profile_version=1)
        pkg["variants"].append({**pkg["variants"][0], "id": "prose-7b-text-v2"})
        pkg["support"].append({**pkg["support"][0], "variant": "prose-7b-text-v2", "profile_version": 2, "manifest_sha256": world.sha(m2)})
        cat = packages.Catalog()
        cat.add("p.json", json.dumps(pkg).encode())
        target = doctor.Target(table=cat.table, root="/opt/node", models=[], net={"chain_id": "trueopen-testnet-2"})
        with mock.patch.object(hostinfo, "gpus", return_value=[PRO]), mock.patch.object(hostinfo, "cpu_model", return_value=""):
            grps = doctor.groups(target)
        self.assertEqual(len(grps), 2)

    def test_gap3_manifest_weight_items_validation_and_symlink_refusal(self):
        mraw = _text_manifest()
        eng = world.engine({"format": 1})
        pkg = _text_package("https://ex.invalid", mraw, eng)
        cat = packages.Catalog()
        cat.add("p.json", json.dumps(pkg).encode())
        row = cat.table["support"][0]
        items, msrc = packages.manifest_weight_items(cat.table, row, json.loads(mraw))
        self.assertEqual(msrc["model_root"], "hf-hub/models--Acme--Prose-7B-FP8")
        self.assertEqual(msrc["revision"], REV_HEX)
        self.assertEqual(items[0].dest, f"hf-hub/models--Acme--Prose-7B-FP8/snapshots/{REV_HEX}/tokenizer.json")

        # Write refs/main and verify content; refuse symlink target
        with tempfile.TemporaryDirectory() as tmp:
            packages.write_hf_ref(tmp, msrc["model_root"], REV_HEX)
            ref = pathlib.Path(tmp, msrc["model_root"], "refs", "main")
            self.assertEqual(ref.read_text().strip(), REV_HEX)
            evil = pathlib.Path(tmp, "evil")
            evil.mkdir()
            sym = pathlib.Path(tmp, "hf-hub", "link")
            sym.symlink_to(evil)
            with self.assertRaises(Refused):
                fetch.assert_no_symlinks(tmp, "hf-hub/link/file.bin")

        # Reject unsafe repo_id, revision, repo_type, path, digest
        for bad_kwargs in (
            {"repo_id": "../escape/model"},
            {"repo_id": "Acme/Prose..Bad"},
            {"repo_id": "no-slash"},
            {"revision": "main"},
            {"revision": "A" * 40},
            {"repo_type": "dataset"},
            {"files": [{"path": "../etc/passwd", "size_bytes": 1, "digest": "sha256:" + "a" * 64}]},
            {"files": [{"path": "ok.bin", "size_bytes": 1, "digest": "md5:" + "a" * 32}]},
        ):
            with self.subTest(bad=bad_kwargs):
                bad_doc = json.loads(_text_manifest(**bad_kwargs))
                with self.assertRaises(Refused):
                    packages.manifest_weight_items(cat.table, row, bad_doc)

    def test_on_chain_and_plan_skip_env_class_for_pure_manifest(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)

        class Handler(world.Chain):
            files, folder, served = {}, tmp.name, tmp.name

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{srv.server_port}"

        mraw = _text_manifest()
        pathlib.Path(tmp.name, "manifest.canonical.json").write_bytes(mraw)
        eng = world.engine({"format": 1})
        pathlib.Path(tmp.name, "engine.tar.gz").write_bytes(eng)
        pkg = _text_package(url, mraw, eng)
        cat = packages.Catalog()
        cat.add("prose.json", json.dumps(pkg).encode(), tmp.name)
        Handler.manifest = _frame_v4(mraw)
        net = {"chain_id": "trueopen-testnet-2", "rpc_endpoint": url, "rest_endpoint": url}

        target = doctor.Target(table=cat.table, root=tmp.name, models=["prose-7b-text"], net=net, installing=True)
        with mock.patch.object(hostinfo, "gpus", return_value=[PRO]), mock.patch.object(hostinfo, "cpu_model", return_value=""):
            rows = doctor.check_on_chain(target)
        self.assertEqual([r.level for r in rows], [doctor.PASS])

        # Wrong manifest_hash fails
        Handler.manifest = "0" * 64
        with mock.patch.object(hostinfo, "gpus", return_value=[PRO]), mock.patch.object(hostinfo, "cpu_model", return_value=""):
            bad = doctor.check_on_chain(target)
        self.assertEqual([r.level for r in bad], [doctor.FAIL])
        self.assertIn("manifest_hash", bad[0].en)
        Handler.manifest = _frame_v4(mraw)

        # plan.missing() emits NO MsgDeclareOperatorEnvClass when env_class_id is None
        cfg = {"net": net, "operator": world.OPERATOR, "rows": cat.table["support"]}
        reg = {"service_address": "trueopen1serviceaddress0000000000000000000000", "stake_service_action": json.dumps({"register": {}})}
        now, later, _ = plan.missing(cfg, reg, 200_000_000)
        types = [m["@type"] for m in now + later]
        self.assertNotIn("/task.v1.MsgDeclareOperatorEnvClass", types)
        self.assertIn("/hub.v1.MsgDeclareModelSupport", types)

        # doctor.check_registration() skips env-class check cleanly when env_class_id is None
        Handler.account = 200
        Handler.service = reg["service_address"]
        Handler.bond = {"active_bond": "5000000000", "role_lock": "SERVICE_ROLE_LOCK_V1_WORKER"}
        Handler.support = {"declared_support": True, "support_fresh_until_epoch": "999"}
        reg_rows = doctor.check_registration(net, world.OPERATOR, reg["service_address"], cat.table["support"])
        self.assertNotIn("env-class", [r.name for r in reg_rows])
        self.assertTrue(all(r.level == doctor.PASS for r in reg_rows), reg_rows)

    def test_gap4_rollout_resolve_plan_detects_manifest_only_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            m1 = _text_manifest(profile_version=1)
            m2 = _text_manifest(profile_version=2)
            eng = world.engine({"format": 1})
            pkg1 = _text_package("https://ex.invalid", m1, eng, profile_version=1)
            pkg2 = _text_package("https://ex.invalid", m2, eng, profile_version=2)
            pkg_dir = pathlib.Path(tmp, "v2")
            pkg_dir.mkdir()
            (pkg_dir / "acme-prose-text.json").write_text(json.dumps(pkg2))
            bin_dir = pathlib.Path(tmp, "bin")
            bin_dir.mkdir()
            for name in ("cortexd", "cortexctl"):
                (bin_dir / name).write_bytes(b"bin")
            root = pathlib.Path(tmp, "root")
            (root / "bin").mkdir(parents=True)
            for name in ("cortexd", "cortexctl"):
                (root / "bin" / name).write_bytes(b"bin")
            cat1 = packages.Catalog()
            cat1.add("acme-prose-text.json", json.dumps(pkg1).encode())
            cfg = {
                "root": str(root), "package": "acme-prose-text", "gpu": 0,
                "ports": {"engine": 18000, "tunnel": 18001, "health": 18002, "data": 18003, "keys": 18004, "engine_aux": 18005},
                "net": {"chain_id": "trueopen-testnet-2", "rpc_endpoint": "https://rpc.example", "rest_endpoint": "https://rest.example"},
                "engine_package": pkg1["engine"]["packages"][0],
                "rows": cat1.table["support"],
            }
            with mock.patch.object(hostinfo, "gpus", return_value=[PRO]), mock.patch.object(hostinfo, "cpu_model", return_value=""):
                up = rollout.resolve_plan(cfg, packages_dir=str(pkg_dir))
            self.assertTrue(up.has_changes)
            self.assertIn("manifest", up.changes)
            self.assertFalse(up.env_class_changed)

    def test_gap5_engine_cases_handles_null_registry_url(self):
        mraw = _text_manifest()
        eng = world.engine({"format": 1})
        pkg = _text_package("https://ex.invalid", mraw, eng)
        cat = packages.Catalog()
        cat.add("p.json", json.dumps(pkg).encode())
        cfg = {"root": "/tmp", "rows": cat.table["support"]}
        self.assertEqual(engine._cases(cfg, cat.table["packages"]["acme-prose-text"], mock.Mock()), [])

    def test_q3_container_runtime_doctor_and_route_b_privilege_isolation(self):
        t = doctor.Target(table={}, root="/opt/node", models=[], engine_needs={"container_runtime": True})
        with mock.patch.object(hostinfo, "container_runtime_status", return_value={"available": False, "kind": "", "rootless": False, "nvidia_toolkit": False, "detail": "missing"}):
            rows = doctor.check_container_runtime(t)
        self.assertEqual([r.level for r in rows], [doctor.FAIL])

        with mock.patch.object(hostinfo, "container_runtime_status", return_value={"available": True, "kind": "podman", "rootless": True, "nvidia_toolkit": True, "detail": "podman"}):
            rows = doctor.check_container_runtime(t)
        self.assertEqual([r.level for r in rows], [doctor.PASS])

        with mock.patch.object(hostinfo, "container_runtime_status", return_value={"available": True, "kind": "docker", "rootless": False, "nvidia_toolkit": True, "detail": "docker (rootful)"}):
            rows = doctor.check_container_runtime(t)
        self.assertEqual([r.level for r in rows], [doctor.WARN])

        # Route A vs Route B systemd unit user isolation
        conn = {"protocol": "openai-local", "link": "plain_loopback", "credentials": ["api_key"], "node_data_listener": False, "health": {"path": "/health", "passes": "HTTP 200."}}
        cfg = {
            "root": "/opt/node", "instance": "node-12345678", "user": "trueopen", "container_runtime": True,
            "connection": conn, "telemetry_env": {}, "gpu": 0,
            "net": {"rest_endpoint": "https://rest.example"},
            "ports": {"engine": 18000, "tunnel": 18001, "health": 18002, "data": 18003, "keys": 18004, "engine_aux": 18005},
            "rows": [{"chain_model_id": MODEL_HEX, "registry_entry": None}],
        }
        with mock.patch.object(hostinfo, "container_runtime_status", return_value={"available": True, "kind": "podman", "rootless": True, "nvidia_toolkit": True, "detail": "podman"}):
            specs_a = install.service_specs(cfg)
        self.assertNotIn("run_as_root_container_wrapper", specs_a[0])
        self.assertTrue(specs_a[0]["container_rootless"])
        self.assertIn(f"{cfg['root']}/run", specs_a[0]["writable"])
        unit_a = services.unit_text(cfg, specs_a[0])
        self.assertIn("User=trueopen\n", unit_a)
        self.assertNotIn("NoNewPrivileges=true", unit_a)

        fake_pw = mock.Mock(pw_uid=999, pw_gid=999)
        with mock.patch.object(hostinfo, "container_runtime_status", return_value={"available": True, "kind": "docker", "rootless": False, "nvidia_toolkit": True, "detail": "docker"}), \
             mock.patch("pwd.getpwnam", return_value=fake_pw):
            specs_b = install.service_specs(cfg)
        self.assertTrue(specs_b[0]["run_as_root_container_wrapper"])
        self.assertEqual(specs_b[0]["env"]["TRUEOPEN_ENGINE_CONTAINER_UID"], "999")
        unit_b = services.unit_text(cfg, specs_b[0])
        self.assertIn("User=root\n", unit_b)
        self.assertIn("NoNewPrivileges=true", unit_b)

        # P1-1: hostinfo detects rootless podman for trueopen when install.sh runs as root via /etc/subuid + /etc/subgid
        with tempfile.TemporaryDirectory() as fake_root:
            etc = pathlib.Path(fake_root, "etc")
            etc.mkdir()
            (etc / "subuid").write_text("trueopen:100000:65536\n")
            (etc / "subgid").write_text("trueopen:100000:65536\n")
            cdi = etc / "cdi"
            cdi.mkdir()
            (cdi / "nvidia.yaml").write_text("cdiVersion: 0.5.0\n")
            with mock.patch.object(hostinfo, "ROOT", pathlib.Path(fake_root)), \
                 mock.patch("shutil.which", side_effect=lambda x: "/usr/bin/podman" if x == "podman" else None), \
                 mock.patch.object(hostinfo, "run", return_value=(0, "podman version 5.0.0")), \
                 mock.patch("os.geteuid", return_value=0):
                st = hostinfo.container_runtime_status("trueopen")
            self.assertTrue(st["available"])
            self.assertEqual(st["kind"], "podman")
            self.assertTrue(st["rootless"])
            self.assertTrue(st["nvidia_toolkit"])

        # P1-1 (r2): _prepare_safe_runtime_dir refuses symlinked run/engine-rt without calling os.chown/os.fchown
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp, "node")
            (root / "run").mkdir(parents=True)
            victim = pathlib.Path(tmp, "victim")
            victim.mkdir()
            (root / "run" / "engine-rt").symlink_to(victim)
            with mock.patch("os.geteuid", return_value=0), \
                 mock.patch("os.chown") as m_chown, \
                 mock.patch("os.fchown") as m_fchown:
                with self.assertRaisesRegex(Refused, "symlink"):
                    engine._prepare_safe_runtime_dir(str(root), 999, 999)
                m_chown.assert_not_called()
                m_fchown.assert_not_called()
            # Clean directory succeeds using O_NOFOLLOW + fchown/fchmod (never os.chown)
            (root / "run" / "engine-rt").unlink()
            with mock.patch("os.geteuid", return_value=0), \
                 mock.patch("os.chown") as m_chown, \
                 mock.patch("os.fchown") as m_fchown, \
                 mock.patch("os.fchmod") as m_fchmod:
                got = engine._prepare_safe_runtime_dir(str(root), 999, 999)
                self.assertEqual(got, str(root / "run" / "engine-rt"))
                m_chown.assert_not_called()
                m_fchown.assert_called_once()
                m_fchmod.assert_called_once()

    def test_cross_revision_upgrade_undo_and_downgrade_restore_hf_refs_main(self):
        rev1 = REV_HEX
        rev2 = "1" * 40
        model_root = "hf-hub/models--Acme--Prose-7B-FP8"
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp, "node")
            for sub in ("bin", "etc", "lib", "registry", "state", "engine", "weights"):
                (root / sub).mkdir(parents=True, exist_ok=True)
            eng_sha = "a" * 64
            (root / "engine" / ".installed").write_text(eng_sha)
            cfg1 = {
                "root": str(root), "systemd": False, "user": "trueopen", "instance": "node-1",
                "engine_package": {"version": "1", "sha256": eng_sha},
                "manifest_source": {"model_root": model_root, "revision": rev1, "repo_id": "Acme/Prose-7B-FP8"},
                "services": [], "rows": [{"registry_sha256": None, "registry_entry": None, "chain_model_id": MODEL_HEX}],
            }
            (root / "state" / "install.json").write_text(json.dumps(cfg1))
            packages.write_hf_ref(str(root / "weights"), model_root, rev1)
            ref_file = root / "weights" / model_root / "refs" / "main"
            self.assertEqual(ref_file.read_text().strip(), rev1)

            # Simulate in-flight upgrade advancing refs/main to rev2, then undo() restoring rev1
            upgrade.begin(str(root), force=True)
            packages.write_hf_ref(str(root / "weights"), model_root, rev2)
            self.assertEqual(ref_file.read_text().strip(), rev2)
            upgrade.undo(str(root), Journal(str(root)))
            self.assertEqual(ref_file.read_text().strip(), rev1)

            # Simulate --keep-previous save_last_good() + downgrade restore_last_good() restoring rev1
            upgrade.begin(str(root), force=True)
            packages.write_hf_ref(str(root / "weights"), model_root, rev2)
            cfg2 = {**cfg1, "manifest_source": {"model_root": model_root, "revision": rev2, "repo_id": "Acme/Prose-7B-FP8"}}
            (root / "state" / "install.json").write_text(json.dumps(cfg2))
            upgrade.save_last_good(str(root), Journal(str(root)))
            self.assertEqual(ref_file.read_text().strip(), rev2)
            upgrade.restore_last_good(str(root), Journal(str(root)))
            self.assertEqual(ref_file.read_text().strip(), rev1)


class OpenAILocalEnginePackageTest(unittest.TestCase):
    def setUp(self):
        self.common = _load_module("openai_local_common", ENGINE_DIR / "bin" / "common.py")
        self.selftest = _load_module("openai_local_selftest", ENGINE_DIR / "bin" / "selftest")
        self.builder = _load_module("openai_local_build", ENGINE_DIR / "build.py")

    def test_gate1_immutable_digest_only_and_post_pull_verify(self):
        cfg = self.common.load_image_config(ENGINE_DIR)
        self.assertEqual(cfg["image"], PINNED_IMAGE)
        for bad in (
            "docker.io/vllm/vllm-openai:v0.31.0",
            "vllm/vllm-openai:latest",
            "docker.io/vllm/vllm-openai:v0.31.0@sha256:" + "a" * 64,
            "docker.io/vllm/vllm-openai@sha256:short",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(self.common.EngineConfigError):
                    self.common.validate_image_ref(bad)

        ok_proc = mock.Mock(returncode=0, stdout=json.dumps([PINNED_IMAGE]) + '\n"sha256:' + "0" * 64 + '"\n', stderr="")
        with mock.patch("subprocess.run", return_value=ok_proc):
            self.common.verify_pulled_digest("podman", PINNED_IMAGE)

        bad_proc = mock.Mock(returncode=0, stdout=json.dumps(["docker.io/vllm/vllm-openai@sha256:" + "f" * 64]) + '\n"sha256:' + "0" * 64 + '"\n', stderr="")
        with mock.patch("subprocess.run", return_value=bad_proc):
            with self.assertRaises(self.common.EngineConfigError):
                self.common.verify_pulled_digest("podman", PINNED_IMAGE)

    def test_gate2_and_gate5_hardened_run_args_and_no_secret_on_argv(self):
        with tempfile.TemporaryDirectory() as tmp:
            hf = pathlib.Path(tmp, "hf-hub")
            snap = hf / "models--Qwen--Qwen3.8-27B-FP8" / "snapshots" / REV_HEX
            snap.mkdir(parents=True)
            data = pathlib.Path(tmp, "data")
            data.mkdir()
            secret_val = "super-secret-api-key-1234567890"
            key_file = pathlib.Path(tmp, "api_key")
            key_file.write_text(secret_val)
            os.chmod(key_file, 0o600)

            uid_str = str(os.getuid() or 999)
            gid_str = str(os.getgid() or 999)
            env = {
                "TRUEOPEN_ENGINE_ID": "a1b2c3d4e5f6",
                "TRUEOPEN_ENGINE_SERVED_MODEL": "Qwen/Qwen3.8-27B-FP8",
                "TRUEOPEN_ENGINE_HF_HUB_CACHE": str(hf),
                "TRUEOPEN_ENGINE_MODEL_DIR": str(snap),
                "TRUEOPEN_ENGINE_DATA": str(data),
                "TRUEOPEN_ENGINE_API_KEY_FILE": str(key_file),
                "CUDA_VISIBLE_DEVICES": "0",
                "TRUEOPEN_ENGINE_CONTAINER_UID": uid_str,
                "TRUEOPEN_ENGINE_CONTAINER_GID": gid_str,
            }
            cfg = self.common.load_image_config(ENGINE_DIR)
            args = self.common.build_run_args("docker", False, cfg, env, "127.0.0.1:18000", "trueopen-engine-a1b2c3d4e5f6")
            joined = " ".join(args)
            self.assertNotIn(secret_val, joined)  # API key MUST NEVER appear on host CLI argv
            self.assertIn("--pull=never", args)
            self.assertIn("127.0.0.1:18000:18000", args)
            self.assertIn("--cap-drop=ALL", args)
            self.assertIn("--security-opt=no-new-privileges", args)
            self.assertIn("--read-only", args)
            self.assertNotIn("--privileged", args)
            self.assertNotIn("--network=host", args)
            self.assertNotIn("-d", args)
            self.assertIn(f"{hf}:/weights/hf-hub:ro", args)
            self.assertIn(f"{key_file}:/run/secrets/api_key:ro", args)
            self.assertIn("HOME=/cache/home", args)
            self.assertIn("TMPDIR=/cache/tmp", args)
            self.assertIn("CUDA_DEVICE_ORDER=PCI_BUS_ID", args)
            self.assertIn("HF_HUB_OFFLINE=1", args)
            self.assertIn("VLLM_NO_USAGE_STATS=1", args)
            self.assertIn("DO_NOT_TRACK=1", args)
            self.assertIn("HF_HUB_DISABLE_TELEMETRY=1", args)
            self.assertIn("--no-enable-log-requests", joined)
            self.assertNotIn("--disable-log-requests", joined)
            self.assertIn(f"--model /weights/hf-hub/models--Qwen--Qwen3.8-27B-FP8/snapshots/{REV_HEX}", joined)
            self.assertIn("--served-model-name Qwen/Qwen3.8-27B-FP8", joined)
            self.assertIn("--logprobs-mode raw_logprobs", joined)
            self.assertIn("--max-logprobs 20", joined)
            self.assertIn("--user", args)
            self.assertIn(f"{uid_str}:{gid_str}", args)

            # P0-2: POSIX /bin/sh inner command MUST fail closed when secret file is missing or empty (never launches unauthenticated)
            inner_cmd = args[-1]
            self.assertIn('set -eu; VLLM_API_KEY="$(tr -d "\\r\\n" < /run/secrets/api_key)"; [ -n "$VLLM_API_KEY" ]; export VLLM_API_KEY; exec ', inner_cmd)
            test_missing = inner_cmd.replace("/run/secrets/api_key", os.path.join(tmp, "no-such-secret")).split("exec ", 1)[0] + "echo LEAKED"
            p_miss = subprocess.run(["/bin/sh", "-c", test_missing], capture_output=True, text=True)
            self.assertNotEqual(p_miss.returncode, 0)
            self.assertNotIn("LEAKED", p_miss.stdout)
            empty_key = pathlib.Path(tmp, "empty_key")
            empty_key.write_text("\n")
            test_empty = inner_cmd.replace("/run/secrets/api_key", str(empty_key)).split("exec ", 1)[0] + "echo LEAKED"
            p_empty = subprocess.run(["/bin/sh", "-c", test_empty], capture_output=True, text=True)
            self.assertNotEqual(p_empty.returncode, 0)
            self.assertNotIn("LEAKED", p_empty.stdout)

            # P1-2: Rootless Docker MUST NOT pass --user <host_uid>:<host_gid> (RootlessKit maps container UID 0 to service user)
            self.assertEqual(self.common.container_user_args("/usr/bin/docker", True, env), [])
            self.assertEqual(self.common.container_user_args("/usr/bin/podman", True, env), ["--userns=keep-id"])
            self.assertEqual(self.common.container_user_args("/usr/bin/docker", False, env), ["--user", f"{uid_str}:{gid_str}"])

            # Reject TRUEOPEN_ENGINE_MODEL_DIR outside TRUEOPEN_ENGINE_HF_HUB_CACHE
            with self.assertRaises(self.common.EngineConfigError):
                self.common.build_run_args("docker", False, cfg, {**env, "TRUEOPEN_ENGINE_MODEL_DIR": tmp}, "127.0.0.1:18000", "trueopen-engine-a1b2c3d4e5f6")

            # P1-1: Rootful podman (euid == 0) is rejected cleanly (Route B = rootful Docker only)
            podman_root = mock.Mock(returncode=0, stdout="false\n", stderr="")
            with mock.patch("shutil.which", side_effect=lambda x: "/usr/bin/podman" if x == "podman" else None), \
                 mock.patch("subprocess.run", return_value=podman_root), \
                 mock.patch("os.geteuid", return_value=0):
                with self.assertRaises(self.common.EngineConfigError):
                    self.common.detect_runtime({"TRUEOPEN_CONTAINER_RUNTIME": "podman"})

            # P0-1: Reject symlinked parent directory for API key file
            sec_real = pathlib.Path(tmp, "sec-real")
            sec_real.mkdir(mode=0o700)
            sec_file = sec_real / "api_key"
            sec_file.write_text(secret_val)
            os.chmod(sec_file, 0o600)
            sec_link = pathlib.Path(tmp, "sec-link")
            sec_link.symlink_to(sec_real)
            with self.assertRaises(self.common.EngineConfigError):
                self.common.validate_secret_file(str(sec_link / "api_key"), env)

            # P1-3: cleanup_container catches TimeoutExpired cleanly without raising
            with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired(["docker", "rm"], 30)):
                self.common.cleanup_container("docker", "trueopen-engine-a1b2c3d4e5f6")

            # Reject 0.0.0.0 host listen
            with self.assertRaises(self.common.EngineConfigError):
                self.common.build_run_args("docker", False, cfg, env, "0.0.0.0:18000", "trueopen-engine-a1b2c3d4e5f6")

            # Reject world-readable 0644 API key file
            os.chmod(key_file, 0o644)
            with self.assertRaises(self.common.EngineConfigError):
                self.common.build_run_args("docker", False, cfg, env, "127.0.0.1:18000", "trueopen-engine-a1b2c3d4e5f6")
            os.chmod(key_file, 0o600)

            # Reject missing API key file cleanly with EngineConfigError (exit 3), not uncaught FileNotFoundError
            with self.assertRaises(self.common.EngineConfigError):
                self.common.validate_secret_file(os.path.join(tmp, "does-not-exist"))

            # P1-1: Reject symlinked container-cache, container-cache/home, and container-cache/tmp without calling chown/fchown
            victim = pathlib.Path(tmp, "victim-root-dir")
            victim.mkdir()
            for rel_link in ("container-cache", "container-cache/home", "container-cache/tmp"):
                with self.subTest(symlink=rel_link):
                    d_case = pathlib.Path(tmp, "case-" + rel_link.replace("/", "_"))
                    d_case.mkdir()
                    link_path = d_case / rel_link
                    link_path.parent.mkdir(parents=True, exist_ok=True)
                    link_path.symlink_to(victim)
                    with mock.patch("os.geteuid", return_value=0), \
                         mock.patch("os.chown") as m_chown, \
                         mock.patch("os.fchown") as m_fchown:
                        with self.assertRaisesRegex(self.common.EngineConfigError, "symlink"):
                            self.common.build_run_args("docker", False, cfg, {**env, "TRUEOPEN_ENGINE_DATA": str(d_case)}, "127.0.0.1:18000", "trueopen-engine-a1b2c3d4e5f6")
                        m_chown.assert_not_called()
                        m_fchown.assert_not_called()

            # Under Route B (euid == 0), clean cache dirs use O_NOFOLLOW + fchown (never os.chown)
            d_clean = pathlib.Path(tmp, "case-route-b-clean")
            d_clean.mkdir()
            with mock.patch("os.geteuid", return_value=0), \
                 mock.patch("os.chown") as m_chown, \
                 mock.patch("os.fchown") as m_fchown:
                self.common.build_run_args("docker", False, cfg, {**env, "TRUEOPEN_ENGINE_DATA": str(d_clean)}, "127.0.0.1:18000", "trueopen-engine-a1b2c3d4e5f6")
                m_chown.assert_not_called()
                self.assertEqual(m_fchown.call_count, 3)

            # Route B refuses missing or zero UID/GID
            with self.assertRaises(self.common.EngineConfigError):
                self.common.build_run_args("docker", False, cfg, {**env, "TRUEOPEN_ENGINE_CONTAINER_UID": "0"}, "127.0.0.1:18000", "trueopen-engine-a1b2c3d4e5f6")

            # Non-root user on rootful docker is refused (never add trueopen to host docker group)
            rootful_info = mock.Mock(returncode=0, stdout='["name=seccomp"]', stderr="")
            with mock.patch("shutil.which", side_effect=lambda x: "/usr/bin/docker" if x == "docker" else None), \
                 mock.patch("subprocess.run", return_value=rootful_info), \
                 mock.patch("os.geteuid", return_value=1000):
                with self.assertRaises(self.common.EngineConfigError):
                    self.common.detect_runtime({})

    def test_gap6_selftest_completions_metrics_and_exit_codes_0_2_4(self):
        state = {
            "model": "Qwen/Qwen3.8-27B-FP8", "health_code": 200, "metrics_code": 200,
            "enforce_auth": True, "include_prompt_lp": True, "logprob": -0.1,
            "top_key": "101", "seen_auth": [], "seen_payloads": [],
        }
        expected_key = "tok-secret-key"

        class MockOpenAI(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_): pass

            def do_GET(self):
                if self.path == "/health":
                    self.send_response(state["health_code"]); self.send_header("Content-Length", "0"); self.end_headers()
                elif self.path == "/metrics":
                    body = b"# HELP vllm_num_requests_running\nvllm_num_requests_running 0\n"
                    self.send_response(state["metrics_code"]); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
                elif self.path == "/v1/models":
                    auth = self.headers.get("Authorization")
                    if state["enforce_auth"] and auth != f"Bearer {expected_key}":
                        self.send_response(401); self.send_header("Content-Length", "0"); self.end_headers(); return
                    if auth:
                        state["seen_auth"].append(auth)
                    body = json.dumps({"data": [{"id": state["model"]}]}).encode()
                    self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
                else:
                    self.send_response(404); self.end_headers()

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode())
                state["seen_payloads"].append(req)
                state["seen_auth"].append(self.headers.get("Authorization"))
                choice = {
                    "text": " Paris",
                    "token_ids": [101, 202],
                    "logprobs": {"token_logprobs": [state["logprob"], -0.2], "top_logprobs": [{state["top_key"]: state["logprob"]}, {"202": -0.2}]},
                    "prompt_logprobs": [None, {"10": -1.5}] if state["include_prompt_lp"] else None,
                }
                body = json.dumps({"choices": [choice]}, allow_nan=True).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockOpenAI)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_port}"

        with tempfile.TemporaryDirectory() as tmp:
            missing_ref = pathlib.Path(tmp, "absent.json")
            # Missing reference -> exit 4 (fail-closed)
            rc4, rep4 = self.selftest.run_probes(base, "Qwen/Qwen3.8-27B-FP8", expected_key, missing_ref)
            self.assertEqual(rc4, 4)
            self.assertIsNone(rep4)
            self.assertTrue(all(a == f"Bearer {expected_key}" for a in state["seen_auth"]))
            self.assertEqual(state["seen_payloads"][0]["prompt_logprobs"], 20)
            self.assertTrue(state["seen_payloads"][0]["return_tokens_as_token_ids"])
            self.assertTrue(state["seen_payloads"][0]["return_token_ids"])

            # Matching reference -> exit 0 with JSON report
            ref = pathlib.Path(tmp, "selftest-reference.json")
            ref.write_text(json.dumps({
                "max_abs_logprob_diff": 0.05,
                "cases": [
                    {"id": "probe-1", "token_ids": [101, 202], "token_logprobs": [-0.1, -0.2]},
                    {"id": "probe-2", "token_ids": [101, 202], "token_logprobs": [-0.1, -0.2]},
                ],
            }))
            rc0, rep0 = self.selftest.run_probes(base, "Qwen/Qwen3.8-27B-FP8", expected_key, ref)
            self.assertEqual(rc0, 0)
            self.assertTrue(rep0["passed"])

            # Nit 2: /health failure -> exit 2; unauth /v1/models returning 200 -> exit 2
            state["health_code"] = 503
            self.assertEqual(self.selftest.run_probes(base, "Qwen/Qwen3.8-27B-FP8", expected_key, ref)[0], 2)
            state["health_code"] = 200
            state["enforce_auth"] = False
            self.assertEqual(self.selftest.run_probes(base, "Qwen/Qwen3.8-27B-FP8", expected_key, ref)[0], 2)
            state["enforce_auth"] = True

            # Wrong served model -> exit 2
            state["model"] = "wrong-alias"
            self.assertEqual(self.selftest.run_probes(base, "Qwen/Qwen3.8-27B-FP8", expected_key, ref)[0], 2)
            state["model"] = "Qwen/Qwen3.8-27B-FP8"

            # /metrics HTTP 500 -> exit 2 (Gap 6)
            state["metrics_code"] = 500
            self.assertEqual(self.selftest.run_probes(base, "Qwen/Qwen3.8-27B-FP8", expected_key, ref)[0], 2)
            state["metrics_code"] = 200

            # Missing prompt_logprobs -> exit 2
            state["include_prompt_lp"] = False
            self.assertEqual(self.selftest.run_probes(base, "Qwen/Qwen3.8-27B-FP8", expected_key, ref)[0], 2)
            state["include_prompt_lp"] = True

            # P1-4: NaN or None logprob -> exit 2 (NEVER silent 0 or unhandled TypeError)
            state["logprob"] = float("nan")
            self.assertEqual(self.selftest.run_probes(base, "Qwen/Qwen3.8-27B-FP8", expected_key, ref)[0], 2)
            state["logprob"] = None
            self.assertEqual(self.selftest.run_probes(base, "Qwen/Qwen3.8-27B-FP8", expected_key, ref)[0], 2)
            state["logprob"] = -0.1

            # P1-4: invalid token_id key format -> exit 2
            state["top_key"] = "not-a-token-id"
            self.assertEqual(self.selftest.run_probes(base, "Qwen/Qwen3.8-27B-FP8", expected_key, ref)[0], 2)
            state["top_key"] = "101"

            # P1-4: manifest verification_thresholds (FP_1E6) mean limit enforced
            m_file = pathlib.Path(tmp, "manifest.canonical.json")
            m_file.write_text(json.dumps({"verification_thresholds": {"pass_mean_abs_logprob_diff_max": 10000}}))  # 0.01
            state["logprob"] = -0.13  # diff = 0.03 (<= 0.05 max, but mean = 0.015 > 0.01 manifest mean!)
            self.assertEqual(self.selftest.run_probes(base, "Qwen/Qwen3.8-27B-FP8", expected_key, ref, str(m_file))[0], 2)
            state["logprob"] = -0.1

            # Exceeding max logprob threshold -> exit 2
            state["logprob"] = -0.9
            self.assertEqual(self.selftest.run_probes(base, "Qwen/Qwen3.8-27B-FP8", expected_key, ref)[0], 2)

    def test_reproducible_engine_package_tarball(self):
        with tempfile.TemporaryDirectory() as tmp:
            t1 = pathlib.Path(tmp, "a.tar.gz")
            t2 = pathlib.Path(tmp, "b.tar.gz")
            s1 = self.builder.build(t1)
            s2 = self.builder.build(t2)
            self.assertEqual(s1, s2)
            needs = fetch.declaration_of(str(t1))
            self.assertEqual(needs["container_runtime"], True)
            self.assertEqual(needs["max_concurrency"], 1)

        # P1-3 & Nit 1: verify signal registration before Popen in bin/start and container stdout->stderr + post-cleanup JSON in bin/selftest
        start_src = (ENGINE_DIR / "bin" / "start").read_text(encoding="utf-8")
        self.assertLess(start_src.index("signal.signal(signal.SIGTERM"), start_src.index("subprocess.Popen("))
        selftest_src = (ENGINE_DIR / "bin" / "selftest").read_text(encoding="utf-8")
        self.assertLess(selftest_src.index("signal.signal(signal.SIGTERM"), selftest_src.index("subprocess.Popen("))
        self.assertIn("stdout=sys.stderr", selftest_src)
        self.assertLess(selftest_src.index("common.cleanup_container(runtime, name)\n        if child.poll()"), selftest_src.rindex("print(json.dumps(report)"))


if __name__ == "__main__":
    unittest.main()
