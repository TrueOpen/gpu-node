"""Unit tests without a GPU, root or outside network: python3 -m unittest discover -s deploy/onboarding/tests
They serve invented files on 127.0.0.1; tests/offline.sh runs them in a container without a network."""
import contextlib
import copy
import hashlib
import http.server
import io
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]

import world  # noqa: E402
from onboard import chain, cli, connection, doctor, engine, fetch, gate, hostinfo, install, journal, packages, plan, porttest, services, table as tables  # noqa: E402
from onboard.ui import Refused  # noqa: E402

PRO = {"index": 0, "name": "NVIDIA RTX PRO 6000 Blackwell Server Edition", "vram_mib": 97887, "free_mib": 97000, "driver": "595.112.07", "cuda": "13.0"}
EMBER = "ember-small"
OPERATOR = world.OPERATOR
SERVICE = "trueopen1" + "p" * 38


def levels(rows, name):
    return [r.level for r in rows if r.name == name]


def quiet():
    return redirect_stdout(io.StringIO())


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

        class Handler(world.Chain):
            files, folder, served = {}, self.tmp, self.tmp

        self.handler = Handler
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.net = {"chain_id": "trueopen-testnet-1", "rpc_endpoint": self.url, "rest_endpoint": self.url}
        self.package = world.build(self.tmp, self.url)
        self.root = os.path.join(self.tmp, "root")

    @property
    def table(self):
        """The invented model, as self.package describes it now."""
        catalog = packages.Catalog()
        catalog.add("ember.json", json.dumps(self.package).encode(), self.tmp)
        self.assertEqual(catalog.table["refused"], [])
        return catalog.table

    def target(self, **kw):
        return doctor.Target(**{"table": kw.pop("table", None) or self.table, "root": self.tmp, "models": [], "net": self.net, **kw})

    def gpu(self, rows, cpu="Some CPU"):
        for name, value in (("gpus", rows), ("cpu_model", cpu)):
            p = mock.patch.object(hostinfo, name, return_value=value)
            p.start()
            self.addCleanup(p.stop)


class PackageTest(Case):
    def refused(self, change):
        data = copy.deepcopy(self.package)
        change(data)
        with self.assertRaises(Refused) as got:
            packages.parse("x.json", json.dumps(data).encode())
        return got.exception.en

    def test_unknown_format_is_refused_and_does_not_block_others(self):
        self.assertIn("format 2", self.refused(lambda d: d.update(format=2)))
        folder = os.path.join(self.tmp, "packages")
        world.write(self.tmp, {**self.package, "format": 2, "id": "later"})
        table = packages.load(folder)
        self.assertEqual(([m["id"] for m in table["models"]], len(table["refused"])), ([EMBER], 1))
        with self.assertRaises(Refused) as got:
            tables.model(table, "later-model")
        self.assertIn("format 2", got.exception.en)

    def test_malformed_packages(self):
        self.assertIn("state", self.refused(lambda d: d["lifecycle"].update(state="great")))
        self.assertIn("id", self.refused(lambda d: d["variants"][0].update(id="../x")))
        self.assertIn("Unsafe", self.refused(lambda d: d["components"][1]["extra_files"][0].update(path="../../etc/passwd")))
        self.assertIn("env_class_id", self.refused(lambda d: d["support"][0].update(env_class_id="short")))
        self.assertIn("connection", self.refused(lambda d: d["engine"].pop("connection")))
        with self.assertRaises(Refused):
            packages.parse("x.json", b"[1]")

    def test_by_address_and_hash(self):
        source = {"url": self.url + "/packages/ember-hologram.json", "sha256": world.sha(pathlib.Path(self.tmp, "packages", "ember-hologram.json").read_bytes())}
        self.assertEqual([m["id"] for m in packages.load("", [source])["models"]], [EMBER])
        table = packages.load("", [{**source, "sha256": "0" * 64}])
        self.assertEqual((table["models"], len(table["refused"])), ([], 1))
        with self.assertRaises(Refused):
            packages.load("", [])

    def test_name_must_match_exactly(self):
        self.assertIsNotNone(tables.card_for(self.table, PRO["name"], 97887))
        for name in ("NVIDIA RTX PRO 6000 Blackwell Workstation Edition", "NVIDIA RTX PRO 6000 Blackwell Max-Q Workstation Edition"):
            self.assertIsNone(tables.card_for(self.table, name, 97887))
        self.assertIsNone(tables.card_for(self.table, PRO["name"], 48000))

    def test_newest_profile_version_wins(self):
        self.package["support"].append({**self.package["support"][0], "profile_version": 3, "chain_model_id": "99" * 32})
        self.assertEqual([r["profile_version"] for r in self.table["support"]], [3])

    def test_newest_engine_package_that_is_not_withdrawn(self):
        first = self.package["engine"]["packages"][0]
        newer = {**first, "version": "2", "sha256": "2" * 64, "published_on": "2026-12-02"}
        gone = {**first, "version": "3", "sha256": "3" * 64, "published_on": "2026-12-03", "withdrawn": {"on": "2026-12-04", "reason": "wrong frames"}}
        other = {**first, "version": "4", "sha256": "4" * 64, "published_on": "2026-12-05", "env_class_ids": ["ee" * 32]}
        self.package["engine"]["packages"] = [newer, first, gone, other]
        self.assertEqual(packages.engine_package(self.table, self.table["support"][0])[0]["version"], "2")
        self.package["engine"]["packages"] = [gone]
        package, _, why = packages.engine_package(self.table, self.table["support"][0])
        self.assertIsNone(package)
        self.assertIn("wrong frames", why)

    def test_every_registered_file_has_one_source(self):
        registry = json.loads(pathlib.Path(self.tmp, "registry.json").read_text())["models"]["ember"]
        items = packages.weight_items(self.table, self.table["support"][0], registry)
        self.assertEqual([(i.repo, i.repo_path, i.dest) for i in items],
                         [("acme/ember", "files/parts/one.bin", "parts/one.bin"), ("acme/ember", "files/parts/two.bin", "parts/two.bin"), ("acme/guard", "guard.bin", "extra/guard/guard.bin")])
        for bad in ({"files": {"stray.bin": [1, "0" * 64]}}, {"files": {"parts/../../x": [1, "0" * 64]}}):
            with self.assertRaises(Refused):
                packages.weight_items(self.table, self.table["support"][0], bad)

    def test_example_network_file_is_refused(self):
        with self.assertRaises(Refused) as got:
            tables.load_network(str(HERE.parent / "networks" / "testnet.example.json"))
        self.assertIn("rpc_endpoint", got.exception.en)


class ConnectionTest(Case):
    PORTS = {k: 100 + v for k, v in install.PORTS.items()}

    def plain(self, **kw):
        return {"protocol": "ivc-service", "link": "plain_loopback", "credentials": [], "node_data_listener": True, "health": {"path": "/h", "passes": "HTTP 200."}, **kw}

    def test_unknown_or_impossible_is_refused(self):
        for change, word in (({"protocol": "warp"}, "warp"), ({"link": "mutual_tls_tunnel"}, "plain_loopback"), ({"link": None}, "link"), ({"credentials": ["badge"]}, "badge"),
                             ({"node_data_listener": False}, "node_data_listener"), ({"health": None}, "health")):
            with self.assertRaises(Refused) as got:
                connection.check(self.plain(**change))
            self.assertIn(word, got.exception.en)

    def test_settings_follow_the_connection(self):
        plain = connection.node_settings(connection.check(self.plain()), "/r", self.PORTS, "", 5)
        self.assertEqual(plain, {"service_url": "http://127.0.0.1:100", "data_listen": "127.0.0.1:103", "data_public_base_url": "http://127.0.0.1:103"})
        mine = self.package["engine"]["connection"]
        tunnel = connection.node_settings(connection.check(mine), "/r", self.PORTS, "p" * 64, 100663296)
        self.assertEqual((tunnel["service_url"], tunnel["data_listen"], tunnel["mm7_loopback_secret_file"], tunnel["mm7_max_stage_bundle_bytes"]),
                         ("https://127.0.0.1:101", "127.0.0.1:103", "/r/secrets/loopback", 150994944))
        self.assertNotIn("mm7_bearer_token_file", tunnel)

    def test_services_follow_the_connection(self):
        cfg = {"root": "/r", "ports": self.PORTS, "connection": self.plain(), "rows": self.table["support"], "gpu": 0, "net": self.net, "telemetry_env": {}}
        self.assertEqual([(s["name"], s["after"]) for s in install.service_specs(cfg)], [("engine", []), ("gate", []), ("node", ["gate", "engine"])])
        cfg["connection"] = self.package["engine"]["connection"]
        self.assertEqual([(s["name"], s["after"]) for s in install.service_specs(cfg)], [("engine", []), ("tunnel", ["engine"]), ("gate", []), ("node", ["gate", "tunnel"])])

    def test_no_word_about_a_medium_or_a_model_in_the_code(self):
        for path in (HERE.parent / "onboard").glob("*.py"):
            code = path.read_text().lower()
            for word in ("video", "speech", "wan2", "illustrious", "comfy", "vllm"):
                self.assertNotIn(word, code, path.name)


class DoctorTest(Case):
    def test_no_gpu_fails(self):
        self.gpu([])
        self.assertEqual(levels(doctor.check_gpu(self.target()), "gpu"), ["fail"])

    def test_unsupported_card_fails(self):
        self.gpu([{**PRO, "name": "NVIDIA GeForce RTX 3090", "vram_mib": 24576}])
        self.assertEqual(levels(doctor.check_gpu(self.target()), "gpu-support"), ["fail"])

    def test_registered_card_passes(self):
        self.gpu([PRO])
        rows = doctor.check_gpu(self.target(models=[EMBER]))
        self.assertEqual({r.level for r in rows}, {"pass"}, rows)

    def test_old_driver_and_used_memory_fail(self):
        self.gpu([{**PRO, "driver": "565.57.01", "free_mib": 40000}])
        rows = doctor.check_gpu(self.target(models=[EMBER]))
        self.assertEqual(levels(rows, "driver") + levels(rows, "vram"), ["fail", "fail"])

    def test_registered_cpu(self):
        self.package["support"][0]["cpu_model"] = "Good CPU"
        self.gpu([PRO], cpu="Other CPU")
        self.assertEqual(levels(doctor.check_gpu(self.target(models=[EMBER])), "cpu-model"), ["fail"])
        self.gpu([PRO], cpu="Good CPU")
        self.assertEqual(levels(doctor.check_gpu(self.target(models=[EMBER])), "cpu-model"), [])

    def test_ask_first_and_testnet_need_the_owners_word(self):
        self.gpu([PRO])
        self.package["support"][0].update(onboarding="ask_first", ask_first_reason="Not compared yet.")
        self.package["lifecycle"]["state"] = "testnet"
        rows = doctor.check_gpu(self.target(models=[EMBER]))
        self.assertEqual(levels(rows, "ask-first"), ["fail", "fail"])
        self.assertIn("Not compared yet.", " ".join(r.en for r in rows))
        self.assertEqual(levels(doctor.check_gpu(self.target(models=[EMBER], accept_ask_first=True)), "ask-first"), ["warn", "warn"])

    def test_nothing_helps_with_a_draft_or_a_retired_package(self):
        self.gpu([PRO])
        for state in ("draft", "retired"):
            self.package["lifecycle"]["state"] = state
            self.assertEqual(levels(doctor.check_gpu(self.target(models=[EMBER], accept_ask_first=True)), "package-state"), ["fail"])

    def test_withdrawn_engine_is_refused_even_with_the_owners_word(self):
        self.gpu([PRO])
        self.package["engine"]["packages"][0]["withdrawn"] = {"on": "2026-12-04", "reason": "wrong frames"}
        rows = doctor.check_engine(self.target(models=[EMBER], accept_ask_first=True))
        self.assertEqual(levels(rows, "engine-package"), ["fail"])
        self.package["engine"]["packages"] = None
        self.assertEqual(levels(doctor.check_engine(self.target(models=[EMBER])), "engine-package"), ["fail"])

    def test_unknown_protocol(self):
        self.gpu([PRO])
        self.package["engine"]["connection"]["protocol"] = "warp"
        rows = doctor.check_engine(self.target(models=[EMBER]))
        self.assertEqual(levels(rows, "connection"), ["fail"])

    def test_exact_memory_when_the_registration_is_exact(self):
        self.gpu([{**PRO, "vram_mib": 97251}])
        self.assertEqual(levels(doctor.check_gpu(self.target(models=[EMBER])), "gpu-memory"), ["fail"])
        torch_sees = {"env_class": {"gpu": {"total_memory_mib": 97249}}}
        self.assertEqual(packages.registered_card(torch_sees), (None, None))
        self.assertEqual(packages.registered_card({"env_class": {"hardware": {"total_vram_mib_range": [1, 2]}}}), (None, [1, 2]))

    def test_two_cards_only_where_the_engine_allows(self):
        self.gpu([PRO, {**PRO, "index": 1}])
        target = self.target(models=[EMBER])
        self.assertEqual({r.level for r in doctor.check_engine(target)}, {"pass"})
        self.assertEqual(levels(doctor.check_gpu(target), "gpu-count"), ["fail"])
        target.engine_needs = {}
        self.assertEqual(levels(doctor.check_gpu(target), "gpu-count"), ["warn"])

    def test_a_new_registration_is_fetched_although_an_old_one_is_installed(self):
        os.makedirs(os.path.join(self.root, "registry"))
        pathlib.Path(self.root, "registry", "registry.json").write_text("{}")
        target = self.target(root=self.root, installed=True)
        self.assertIn("models", doctor.registry_of(target, self.table["support"][0]))

    def test_what_was_fetched_before_counts_as_room(self):
        os.makedirs(os.path.join(self.root, "weights"))
        pathlib.Path(self.root, "weights", "a").write_bytes(b"x" * 3000000)
        self.package["needs"]["disk_gb"] = 1
        for size, want in ((0.0, "fail"), (0.999, "pass")):
            with mock.patch.object(hostinfo, "disk_free_gb", return_value=size):
                self.assertEqual(levels(doctor.check_resources(self.target(root=self.root, models=[EMBER])), "disk"), [want])

    def test_engine_needs_that_are_not_known_are_refused(self):
        for needs in ({"format": 1, "quantum": True}, {"format": 2}, {"format": 1, "shm_min_gb": "4"}):
            with self.assertRaises(Refused):
                fetch.declaration(world.engine(needs))
        self.assertEqual(fetch.declaration(world.engine()), {})
        with self.assertRaises(Refused):
            fetch.declaration(b"no archive")

    def test_shared_memory_and_swap(self):
        target = self.target()
        for size, needs, want in ((64, {}, "pass"), (4, {}, "warn"), (4, {"shm_min_gb": 16}, "fail")):
            target.engine_needs = needs
            with mock.patch.object(hostinfo, "disk_total_gb", return_value=size), mock.patch.object(hostinfo, "mount_type", return_value="tmpfs"):
                self.assertEqual(levels(doctor.check_memory_disk(target), "shm"), [want])
        for needs, want in (({}, "warn"), ({"swap_off": True}, "fail")):
            target.engine_needs = needs
            with mock.patch.object(hostinfo, "swap_on", return_value=True):
                self.assertEqual(levels(doctor.check_memory_disk(target), "swap"), [want])

    def test_public_port(self):
        with socket_free() as port:
            target = self.target(public_host="x.example", public_port=port, ports=(0, 0, 0, 0, port))
            for address, want in (("10.0.0.5", "not a public address"), ("8.8.8.8", "did not come back")):
                with mock.patch.object(doctor.socket, "getaddrinfo", return_value=[(0, 0, 0, "", (address, port))]), mock.patch.object(doctor, "loop_test", return_value=False):
                    self.assertIn(want, doctor.check_public_port(target).en)
            with mock.patch.object(doctor.socket, "getaddrinfo", return_value=[(0, 0, 0, "", ("8.8.8.8", port))]):
                with mock.patch.object(doctor, "loop_test", return_value=True):
                    row = doctor.check_public_port(target)
                    self.assertEqual(row.level, "warn")  # it is never called proven
                    self.assertIn("from outside was not tested", row.en)
                with mock.patch.object(doctor, "own_addresses", return_value=["8.8.8.8"]):
                    self.assertIn("not tested", doctor.check_public_port(target).en)
        self.assertTrue(doctor.loop_test(port, "127.0.0.1", port))
        self.assertFalse(doctor.loop_test(port, "127.0.0.1", self.server.server_port, wait_s=1))

    def test_only_open_choice_is_taken(self):
        self.gpu([PRO])
        target = self.target()
        doctor.settle_models(target)
        self.assertEqual(target.models, [EMBER])
        self.package["lifecycle"]["state"] = "testnet"
        target = self.target()
        doctor.settle_models(target)
        self.assertEqual(target.models, [])
        with self.assertRaises(Refused):
            install.pick_rows(target)

    def test_models_of_two_environments_do_not_go_together(self):
        self.gpu([PRO])
        self.package["variants"].append({**self.package["variants"][0], "id": "ember-large"})
        second = {**self.package["support"][0], "variant": "ember-large", "chain_model_id": "77" * 32}
        self.package["support"].append(second)
        self.assertEqual(len(install.pick_rows(self.target(models=[EMBER, "ember-large"]))), 2)
        second["env_class_id"] = "66" * 32
        with self.assertRaises(Refused):
            install.pick_rows(self.target(models=[EMBER, "ember-large"]))

    def test_verdict_fits_one_screen_and_says_what_blocks(self):
        self.gpu([PRO])
        for change, word in ((lambda: None, "can take orders"), (lambda: self.package["engine"].update(packages=None), "Not now")):
            change()
            target, out = self.target(models=[EMBER], public_host="8.8.8.8"), io.StringIO()
            rows = doctor.check_engine(target) + doctor.check_gpu(target)
            with redirect_stdout(out):
                doctor.verdict(target, rows)
            self.assertRegex(out.getvalue(), word)
            self.assertIn("100 USDC", out.getvalue())
            self.assertLess(len(out.getvalue().splitlines()), 20)

    def test_network_rows(self):
        rows = doctor.check_network(self.target())
        self.assertEqual({r.level for r in rows}, {"pass"}, rows)
        self.handler.age = 120
        self.assertEqual(levels(doctor.check_network(self.target()), "chain-fresh"), ["fail"])

    def test_wrong_local_clock_is_not_blamed_on_the_node(self):
        self.handler.clock = -300
        rows = doctor.check_network(self.target())
        self.assertEqual((levels(rows, "clock"), levels(rows, "chain-fresh")), (["fail"], ["pass"]))

    def test_registration(self):
        row = {"model": EMBER, "chain_model_id": "a" * 64, "env_class_id": "b" * 64, "profile_version": 1}
        self.assertEqual(levels(doctor.check_registration(self.net, OPERATOR, SERVICE, [row]), "bond"), ["fail"])
        self.assertEqual(levels(doctor.check_registration(self.net, OPERATOR, SERVICE, [row]), "service-account"), ["fail"])
        self.handler.account = 200
        self.handler.bond = {"active_bond": "5000000000", "dispatch_paused": False}
        self.handler.service, self.handler.support = SERVICE, {"declared_support": True, "support_active": False, "support_fresh_until_epoch": "9"}
        self.handler.env = {"declared": True, "allowed_for_model": True, "state": {"env_class_id": "b" * 64}}
        self.assertEqual({r.level for r in doctor.check_registration(self.net, OPERATOR, SERVICE, [row])}, {"pass"})
        self.handler.material_rule = 1
        self.assertEqual(levels(doctor.check_registration(self.net, OPERATOR, SERVICE, [row]), "material-endpoint"), ["warn"])
        self.handler.service = "trueopen1other"
        self.assertEqual(levels(doctor.check_registration(self.net, OPERATOR, SERVICE, [row]), "service-key"), ["fail"])
        self.handler.env = {"declared": True, "allowed_for_model": True, "state": {"env_class_id": "c" * 64}}
        self.assertEqual(levels(doctor.check_registration(self.net, OPERATOR, SERVICE, [row]), "env-class"), ["fail"])

    def test_a_failed_account_query_is_not_a_missing_account(self):
        self.handler.account = 503
        rows = doctor.check_registration(self.net, OPERATOR, SERVICE, [])
        self.assertEqual((levels(rows, "service-account"), levels(rows, "registration")), ([], ["fail"]))


class FetchTest(Case):
    def test_resume_and_hash(self):
        body = os.urandom(300000)
        self.handler.files["/f"] = body
        dest, sha = os.path.join(self.tmp, "f"), hashlib.sha256(body).hexdigest()
        pathlib.Path(dest + ".part").write_bytes(body[:1000])
        with redirect_stdout(io.StringIO()):
            self.assertTrue(fetch.download(self.url + "/f", dest, sha))
            self.assertFalse(fetch.download(self.url + "/f", dest, sha))
        self.assertEqual(pathlib.Path(dest).read_bytes(), body)

    def test_wrong_hash_is_never_kept(self):
        self.handler.files["/f"] = b"other"
        folder = os.path.join(self.tmp, "empty")
        dest = os.path.join(folder, "f")
        with redirect_stdout(io.StringIO()), self.assertRaises(Refused):
            fetch.download(self.url + "/f", dest, "0" * 64)
        self.assertEqual(os.listdir(folder), [])

    def test_unsafe_archive(self):
        archive = os.path.join(self.tmp, "a.tgz")
        with tarfile.open(archive, "w:gz") as tar:
            info = tarfile.TarInfo("../outside")
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
        with self.assertRaises(Refused):
            fetch.unpack(archive, os.path.join(self.tmp, "out"))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "outside")))

    def test_a_connection_that_ends_early_is_continued(self):
        body, sent = os.urandom(50000), []
        dest = os.path.join(self.tmp, "f")

        class Short(world.Chain):
            def do_GET(self):
                start = int((self.headers.get("Range") or "bytes=0-")[6:-1])
                sent.append(start)
                self.send_response(206 if start else 200)
                self.send_header("Content-Length", str(len(body) - start))
                self.end_headers()
                self.wfile.write(body[start:start + 30000])

        self.server.RequestHandlerClass = Short
        with quiet(), mock.patch.object(fetch.time, "sleep"):
            fetch.download(self.url + "/f", dest, hashlib.sha256(body).hexdigest())
        self.assertEqual(sent, [0, 30000])

    def test_progress_is_shown(self):
        out = io.StringIO()
        body = b"x" * (3 << 20)
        source = mock.Mock(headers={"Content-Length": str(len(body))}, read=io.BytesIO(body).read)
        with redirect_stdout(out), mock.patch.object(fetch, "PROGRESS_S", 0.0):
            fetch.copy_shown(source, io.BytesIO(), 0, "big")
        self.assertIn("big: ", out.getvalue())

    def test_unpacked_files_belong_to_root_only(self):
        archive = pathlib.Path(self.tmp, "a.tgz")
        archive.write_bytes(world.engine())
        with mock.patch.object(tarfile.TarFile, "chown", lambda *a: None):
            fetch.unpack(str(archive), os.path.join(self.tmp, "out"))
        self.assertEqual(os.stat(os.path.join(self.tmp, "out", "bin", "start")).st_mode & 0o777, 0o755)


@contextlib.contextmanager
def socket_free():
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    yield port


class EngineTest(Case):
    """bin/install, versions and the self-test, as whoever runs the tests."""

    def setUp(self):
        super().setUp()
        import pwd
        self.me = pwd.getpwuid(os.getuid())
        for folder in ("data/engine", "state", "cache", "weights", "registry"):
            os.makedirs(os.path.join(self.root, folder))
        self.journal = journal.Journal(self.root)
        package = self.package["engine"]["packages"][0]
        self.cfg = {"root": self.root, "engine": "ember-engine", "engine_package": package, "user": self.me.pw_name, "gpu": 0, "card": "c", "rows": self.table["support"], "net": self.net,
                    "ports": {k: v for k, v in install.PORTS.items()}, "telemetry_env": {"DO_NOT_TRACK": "1"}}
        self.maker = {"data": self.package, "base": self.tmp}

    def do(self):
        with quiet():
            archive = engine.fetch_package(self.cfg)
            engine.install(self.cfg, archive, self.journal)
        return archive

    def test_install_gets_its_variables_and_a_cache(self):
        self.assertEqual(self.do().needs["one_card_visible"], True)
        given = pathlib.Path(self.root, "cache", "engine", "install-variables").read_text()
        for name in ("WEIGHTS", "REGISTRY", "LISTEN", "AUX_LISTEN", "CACHE", "ID"):
            self.assertIn(f"TRUEOPEN_ENGINE_{name}=", given)
        self.assertFalse(any("THREADS" in key for key in engine.variables(self.cfg)))
        self.assertEqual(engine.variables(self.cfg)["DO_NOT_TRACK"], "1")

    def test_interrupted_install_goes_on_and_a_finished_one_is_left_alone(self):
        cache = pathlib.Path(self.root, "cache", "engine")
        cache.mkdir()
        (cache / "interrupt").touch()
        with self.assertRaises(Refused):
            self.do()
        kept = pathlib.Path(self.root, "engine", "step-1").stat().st_ino
        (cache / "interrupt").unlink()
        self.assertEqual(self.do().path, "")
        self.assertEqual(pathlib.Path(self.root, "engine", "step-1").stat().st_ino, kept)
        self.do()
        self.assertEqual((cache / "step-1").read_text(), "x\nx\n")

    def test_another_version_replaces_it_and_the_old_one_can_come_back(self):
        self.do()
        old = self.cfg["engine_package"]
        raw = world.engine(version="2")
        pathlib.Path(self.tmp, "two.tgz").write_bytes(raw)
        self.cfg["engine_package"] = {**old, "version": "2", "url": self.url + "/two.tgz", "sha256": world.sha(raw)}
        self.do()
        version = pathlib.Path(self.root, "engine", "version")
        self.assertEqual(version.read_text(), "2")
        self.cfg["engine_package"] = old
        self.do()
        self.assertEqual(version.read_text(), "1")
        self.assertEqual(pathlib.Path(self.root, "cache", "engine", "step-1").read_text(), "x\nx\n")

    def test_package_without_a_self_test_program(self):
        raw = world.tar({"bin/install": b"x", "bin/start": b"x"})
        pathlib.Path(self.tmp, "engine.tar.gz").write_bytes(raw)
        self.cfg["engine_package"] = {**self.cfg["engine_package"], "sha256": world.sha(raw)}
        with self.assertRaises(Refused) as got:
            self.do()
        self.assertIn("bin/selftest", got.exception.en)
        self.assertFalse(os.path.exists(os.path.join(self.root, "engine")))

    def run_test(self, code=0, report='{"cases": [{"id": "ball", "measures": {"error-ppm": 12}}]}'):
        path = pathlib.Path(self.root, "engine", "bin", "selftest")
        path.write_text(f"#!/bin/sh\necho log\necho '{report}'\nexit {code}\n")
        out = io.StringIO()
        with redirect_stdout(out), mock.patch.object(engine.subprocess, "Popen", unprivileged):
            return engine.selftest(self.cfg, self.maker), out.getvalue()

    def test_only_a_pass_is_a_pass(self):
        self.gpu([PRO])
        self.do()
        for code, word in ((1, "exit code 1"), (2, "not the registered one"), (3, "settings"), (4, "not a pass")):
            passed, said = self.run_test(code)
            self.assertFalse(passed or engine.tested(self.cfg))
            self.assertIn(word, said)
        for report in ('{"cases": [{"id": "ball", "measures": {"error-ppm": 51}}]}', '{"passed": true}', "no json"):
            self.assertFalse(self.run_test(0, report)[0])
        self.assertTrue(self.run_test()[0] and engine.tested(self.cfg))
        self.gpu([{**PRO, "name": "another"}])
        self.assertFalse(engine.tested(self.cfg))

    def test_shared_memory_of_this_node_only(self):
        shm, mine = pathlib.Path(self.tmp, "shm"), engine.engine_id(self.root)
        for name in (f"trueopen-stub-{mine}", "trueopen-stub-000000000000", f"other-{mine}"):
            (shm / name).mkdir(parents=True)
        (shm / f"trueopen-link-{mine}").symlink_to(self.tmp)
        engine.remove_shared_memory(mine, self.me.pw_name, str(shm))
        self.assertEqual(sorted(p.name for p in shm.iterdir()), sorted(["trueopen-stub-000000000000", f"other-{mine}", f"trueopen-link-{mine}"]))


REAL_POPEN = subprocess.Popen


def unprivileged(args, **kw):
    for key in ("user", "group", "extra_groups"):
        kw.pop(key, None)
    return REAL_POPEN(args, **kw)


class PlanCase(Case):
    def setUp(self):
        super().setUp()
        self.cfg = {"root": self.root, "operator": OPERATOR, "net": self.net, "rows": self.table["support"], "public_host": "h", "public_port": 1, "ports": {"keys": 1}}
        os.makedirs(os.path.join(self.root, "keys"))
        action = {"register": {"service_pubkey": "cHVi", "service_key_proof": "cHJvb2Y=", "amount": {"atomic_units": "<ATOMIC_UNITS>"}}}
        os.makedirs(os.path.join(self.root, "state"))
        self.prove()
        pathlib.Path(self.root, "keys", "registration.json").write_text(json.dumps({"service_address": SERVICE, "stake_service_action": json.dumps(action)}))

    def prove(self, cfg=None):
        porttest._file(self.root).write_text(json.dumps({"what": porttest._what(cfg or self.cfg), "at": int(time.time())}))

    def steps(self, bond=0):
        out = io.StringIO()
        with redirect_stdout(out):
            plan.next_steps(self.cfg, bond, journal.Journal(self.root))
        folder = pathlib.Path(self.root, "transactions")
        files = {p.name: json.loads(p.read_text()) for p in folder.glob("*.json")}
        return {name: [m["@type"].rsplit(".", 1)[-1] for m in tx["body"]["messages"]] for name, tx in files.items()}, files, out.getvalue()

    def registered(self, **bond):
        """The chain knows this node; epoch 10."""
        self.handler.service, self.handler.account, self.handler.height = SERVICE, 200, 3000
        self.handler.bond = {"active_bond": "5000000000", "effective_bond_epoch": "4", "role_lock": plan.WORKER, **bond}
        self.handler.env = {"declared": True, "allowed_for_model": True, "state": {"env_class_id": world.ENV_CLASS}}
        self.handler.support = {"declared_support": True, "support_active": False, "support_fresh_until_epoch": "12"}


class PlanTest(PlanCase):
    ALL = ["MsgStakeService", "MsgSwitchServiceRoleLock", "MsgDeclareOperatorEnvClass", "MsgSend"]

    def test_no_amount_no_file(self):
        kinds, _, said = self.steps()
        self.assertEqual(kinds, {})
        self.assertIn("100 USDC", said)
        self.assertIn("1/400", said)

    def test_two_transactions_because_a_bond_counts_from_the_next_epoch(self):
        self.handler.price = "0.005uusdc"
        kinds, files, said = self.steps(5000 * 10**6)
        self.assertEqual(kinds, {plan.REGISTER: self.ALL, plan.DECLARE: ["MsgDeclareModelSupport"]})
        first = files[plan.REGISTER]
        self.assertEqual(first["body"]["messages"][0]["action"]["register"]["amount"]["atomic_units"], "5000000000")
        fee = first["auth_info"]["fee"]
        self.assertEqual(int(fee["amount"][0]["amount"]), int(fee["gas_limit"]) * 5 // 1000)
        self.assertIn("block 1200", said)
        self.assertIn("5,001 USDC", said)

    def test_one_transaction_where_the_chain_allows(self):
        for change in ({"stakeless": True}, {"support_min": "0"}):
            for key, value in change.items():
                setattr(self.handler, key, value)
            self.assertEqual(self.steps(5000 * 10**6)[0], {plan.REGISTER: self.ALL + ["MsgDeclareModelSupport"]})
            self.handler.stakeless, self.handler.support_min = False, "1000000"

    def test_only_what_is_missing(self):
        self.handler.service, self.handler.account = SERVICE, 200
        self.handler.bond = {"active_bond": "5000000000", "effective_bond_epoch": "4", "role_lock": plan.WORKER}
        self.handler.env = {"state": {"env_class_id": world.ENV_CLASS}}
        self.assertEqual(self.steps()[0], {plan.DECLARE: ["MsgDeclareModelSupport"]})
        self.handler.height = 1200
        self.assertEqual(self.steps()[0], {plan.REGISTER: ["MsgDeclareModelSupport"]})
        self.handler.support = {"declared_support": True, "support_active": False, "support_fresh_until_epoch": "5"}
        kinds, _, said = self.steps()
        self.assertEqual(kinds, {})
        self.assertIn("nothing to sign", said)

    def test_refusals(self):
        with self.assertRaises(Refused):
            self.steps(99 * 10**6)
        self.handler.service = "trueopen1other"
        with self.assertRaises(Refused):
            self.steps(5000 * 10**6)

    def test_amounts(self):
        self.assertEqual([cli.usdc_units(x) for x in ("", "5000", "0.5", "1.000001")], [0, 5000000000, 500000, 1000001])
        for bad in ("-1", "0", "1e3", "1.0000001", "x"):
            with self.assertRaises(Refused):
                cli.usdc_units(bad)


class GateTest(Case):
    def test_hysteresis(self):
        g = gate.Hysteresis()
        self.assertEqual([g.feed(x) for x in (True, True, True, True, False, True, False, False, True)], [False, False, False, True, True, True, True, False, False])

    def test_lag_against_second_node(self):
        self.assertEqual(gate.look(self.net)[0], True)

        class Ahead(self.handler):
            height = 1000 + doctor.NODE_LAG_BLOCKS

        other = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Ahead)
        self.addCleanup(other.server_close)
        self.addCleanup(other.shutdown)
        threading.Thread(target=other.serve_forever, daemon=True).start()
        self.assertEqual(gate.look({**self.net, "second_rpc_endpoint": f"http://127.0.0.1:{other.server_port}"})[0], False)


class JournalTest(Case):
    def test_a_unit_that_is_no_longer_needed_is_removed(self):
        j, gone = journal.Journal(self.tmp), []
        j.add("unit", name="trueopen-x-tunnel.service")
        j.add("unit", name="trueopen-x-ram.service")
        manager = services.Systemd({"instance": "x", "services": [], "root": self.tmp})
        with mock.patch.object(services, "UNIT_DIR", self.tmp), mock.patch.object(manager, "ctl"), mock.patch.object(manager, "remove", gone.append):
            manager.install(j)
        self.assertEqual(gone, ["trueopen-x-tunnel.service"])

    def test_rollback_restores_and_keeps_keys(self):
        old, new, keys = (os.path.join(self.tmp, n) for n in ("old", "new", "keys"))
        pathlib.Path(old).write_text("before")
        os.mkdir(keys)
        j = journal.Journal(self.tmp)
        j.add("keys", path=keys)
        j.write(old, "after 1")
        j.write(old, "after 2")
        j.write(new, "x")
        with redirect_stdout(io.StringIO()):
            journal.Journal(self.tmp).rollback(None)
        self.assertEqual(pathlib.Path(old).read_text(), "before")
        self.assertFalse(os.path.exists(new))
        self.assertTrue(os.path.isdir(keys))


class UnitTest(Case):
    def test_unit_text(self):
        cfg = {"instance": "x", "user": "trueopen", "root": "/opt/x"}
        text = services.unit_text(cfg, {"name": "node", "argv": ["/opt/x/bin/cortexd", "-config", "/opt/x/etc/a"], "env": {"A": "1"}, "after": ["gate"], "writable": ["/opt/x/data"], "final_exits": [2, 3]})
        for line in ("User=trueopen", "RestartPreventExitStatus=2 3", 'ExecStart="/opt/x/bin/cortexd" "-config" "/opt/x/etc/a"', "Requires=trueopen-x-ram.service", 'Environment="A=1"'):
            self.assertIn(line, text)


if __name__ == "__main__":
    unittest.main()
