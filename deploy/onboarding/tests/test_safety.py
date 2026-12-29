"""Cases in which an owner could lose files, money or orders. Same fixtures as test_onboard.py."""
import io
import json
import os
import pathlib
import socket
import subprocess
import sys
import tarfile
import threading
import time
from contextlib import redirect_stdout
from unittest import mock

import test_onboard as base
import world
from onboard import cli, doctor, engine, fetch, hostinfo, install, journal, packages, plan, porttest, services, upgrade
from onboard.ui import Refused

EMBER, SERVICE, PRO, quiet, levels = base.EMBER, base.SERVICE, base.PRO, base.quiet, base.levels


class RootTest(base.Case):
    def test_a_folder_with_other_things_is_refused(self):
        os.makedirs(self.root)
        journal.require_own(self.root)
        os.mkdir(os.path.join(self.root, "lost+found"))
        journal.require_own(self.root)
        os.mkdir(os.path.join(self.root, "state"))  # stopped before the first note
        journal.require_own(self.root)
        pathlib.Path(self.root, "cache").mkdir()
        with self.assertRaises(Refused) as got:
            journal.require_own(self.root)
        self.assertIn("cache", got.exception.en)
        self.assertEqual(sorted(os.listdir(self.root)), ["cache", "lost+found", "state"])

    def test_a_folder_that_is_not_in_the_record_is_refused(self):
        j = journal.Journal(self.root)
        j.add("tree", path=os.path.join(self.root, "bin"))
        os.makedirs(os.path.join(self.root, "bin"))
        journal.require_own(self.root)
        os.symlink(self.tmp, os.path.join(self.root, "log"))
        with self.assertRaises(Refused):
            journal.require_own(self.root)

    def test_the_record_is_written_before_the_folders(self):
        for name, _, _ in install.FOLDERS:
            self.assertIn(name.split("/")[0], {**journal.LAYOUT, "state": ""})

    def test_install_asks_first(self):
        os.makedirs(os.path.join(self.root, "log"))
        with self.assertRaises(Refused) as got:
            cli.run(cli.parser().parse_args(["install", "--root", self.root, "--operator", base.OPERATOR, "--packages", "/nowhere"]))
        self.assertIn("log", got.exception.en)

    def test_two_roots_with_the_same_last_part(self):
        units = os.path.join(self.tmp, "units")
        os.mkdir(units)

        def cfg(root, port=1):
            return {"root": root, "instance": services.instance_of(root), "user": "trueopen", "ports": {"engine": port}, "services": [
                {"name": "engine", "argv": [root + "/x"], "env": {"TRUEOPEN_ENGINE_LISTEN": f"127.0.0.1:{port}"}, "after": [], "writable": [root]}]}

        a, b = (os.path.join(self.tmp, d, "node") for d in ("one", "two"))
        with mock.patch.object(services, "UNIT_DIR", units), mock.patch.object(services.Systemd, "ctl", lambda *x: ""), mock.patch.object(hostinfo, "run", lambda *x, **k: (0, "")):
            services.require_free(cfg(a))
            services.Systemd(cfg(a)).install(journal.Journal(a))
            services.require_free(cfg(a))
            first = sorted(os.listdir(units))
            with self.assertRaises(Refused) as got:
                services.require_free(cfg(b))
            self.assertIn("--port-base", got.exception.en)
            services.require_free(cfg(b, 10))
            services.Systemd(cfg(b, 10)).install(journal.Journal(b))
            self.assertEqual(len(os.listdir(units)), 4)
            with self.assertRaises(Refused) as got:
                services.require_free({**cfg(b, 20), "instance": cfg(a)["instance"], "root": b})
            self.assertIn("another node", got.exception.en)
            with quiet():
                journal.Journal(b).rollback(services.Systemd(cfg(b, 10)))
            self.assertEqual(sorted(os.listdir(units)), first)
            # A unit of the same name that another node wrote since is left alone.
            text = pathlib.Path(units, first[0]).read_text().replace(services.root_mark(a), services.root_mark(b))
            pathlib.Path(units, first[0]).write_text(text)
            with quiet():
                journal.Journal(a).rollback(services.Systemd(cfg(a)))
            self.assertEqual(os.listdir(units), [first[0]])


class PackageTest(base.Case):
    def test_draft_and_retired_are_never_installed(self):
        self.gpu([PRO])
        for state in ("draft", "retired"):
            self.package["lifecycle"]["state"] = state
            for installing, want in ((True, "fail"), (False, "warn")):
                rows = doctor.check_gpu(self.target(models=[EMBER], installed=True, installing=installing, accept_ask_first=True))
                self.assertEqual(levels(rows, "package-state"), [want], (state, installing))

    def test_a_wrong_comparison_sign_and_other_marks(self):
        for change in ({"op": "=<"}, {"value": "50"}, {"value": True}):
            data = json.loads(json.dumps(self.package))
            data["self_test"]["cases"][0]["pass_if"][0].update(change)
            with self.assertRaises(Refused, msg=change):
                packages.parse("x", json.dumps(data).encode())

    def test_addresses_have_to_be_https(self):
        for url in ("http://acme.example/r.json", "/etc/passwd", "http://127.0.0.1.example.org/r.json", "http://localhost.example.org/x", "https:///x", "ftp://127.0.0.1/x"):
            data = json.loads(json.dumps(self.package))
            data["support"][0]["registry_url"] = url
            with self.assertRaises(Refused, msg=url):
                packages.parse("x", json.dumps(data).encode())

    def test_a_missing_file_is_said_in_words(self):
        gone = {"url": self.url + "/gone.tgz", "sha256": "0" * 64}
        for get in (lambda: fetch.fetch_or_copy(gone, os.path.join(self.tmp, "x"), "engine"), lambda: fetch.small(gone, "engine", 100)):
            with self.assertRaises(Refused) as got:
                get()
            self.assertIn("404", got.exception.en)

    def test_a_folder_of_packages_comes_with_a_warning(self):
        self.gpu([PRO])
        self.assertEqual(levels(doctor.check_engine(self.target(models=[EMBER], folder="/x")), "package-source"), ["warn"])
        self.assertEqual(levels(doctor.check_engine(self.target(models=[EMBER])), "package-source"), [])

    def test_licences_are_shown_and_agreed_to(self):
        self.gpu([PRO])
        target = self.target(models=[EMBER], root=self.root)
        rows = doctor.check_licences(target)
        self.assertEqual([r.level for r in rows], ["fail"])
        for word in ("Acme-1.0", "commercial use: yes", "1000000 USD", "XX", "https://acme.example/licence", "net, guard, the engine"):
            self.assertIn(word, rows[0].en)
        target.accept_licences = True
        self.assertEqual([r.level for r in doctor.check_licences(target)], ["pass"])
        # Agreed to before: not asked again, until a licence changes.
        os.makedirs(os.path.join(self.root, "state"))
        pathlib.Path(doctor.accepted_file(self.root)).write_text(packages.licence_mark(self.package))
        self.assertEqual([r.level for r in doctor.check_licences(self.target(models=[EMBER], root=self.root))], ["pass"])
        self.package["components"][0]["licence"]["terms"]["forbidden_regions"].append("YY")
        self.assertEqual([r.level for r in doctor.check_licences(self.target(models=[EMBER], root=self.root))], ["fail"])
        self.package["components"][0]["licence"]["terms"]["commercial_use"] = False
        self.assertEqual([r.level for r in doctor.check_licences(self.target(models=[EMBER], root=self.root, accept_licences=True))], ["fail"])

    def test_the_package_is_compared_with_the_chain(self):
        self.gpu([PRO])
        self.assertEqual([r.level for r in doctor.check_on_chain(self.target(models=[EMBER]))], ["pass"])
        self.handler.manifest = "0" * 64
        rows = doctor.check_on_chain(self.target(models=[EMBER]))
        self.assertEqual([r.level for r in rows], ["fail"])
        self.assertIn("manifest_hash", rows[0].en)
        self.handler.manifest = None
        self.package["support"][0]["registry_sha256"] = "1" * 64
        self.assertIn("registry_sha256", doctor.check_on_chain(self.target(models=[EMBER]))[0].en)

    def test_the_manifest_hash_is_the_chains(self):
        # From internal/codec: frame, length of the domain, domain, length of the body, body.
        v4 = b'{"manifest_version":4}'
        v1 = b'{"manifest_version":1}'
        self.assertEqual(packages.manifest_hash(v4), world.sha(b"TRUEOPEN_FRAME_V1\0\0\0\x1aTRUEOPEN_MODEL_MANIFEST_V4" + len(v4).to_bytes(8, "big") + v4))
        self.assertEqual(packages.manifest_hash(v1), world.sha(b"TRUEOPEN_FRAME_V1\0\0\0$TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1" + len(v1).to_bytes(8, "big") + v1))
        with self.assertRaises(ValueError):
            packages.manifest_hash(b"{}")

    def test_notice_of_a_withdrawn_engine(self):
        cfg = {"package": "ember-hologram", "engine_package": self.package["engine"]["packages"][0]}

        def said():
            world.write(self.tmp, self.package)
            out = io.StringIO()
            with redirect_stdout(out), mock.patch.object(packages, "REGISTRY", self.url):
                cli.public_notice(cfg)
            return out.getvalue()

        self.assertEqual(said(), "")
        self.package["engine"]["packages"][0]["withdrawn"] = {"on": "2026-12-04", "reason": "wrong frames"}
        self.package["lifecycle"]["state"] = "retired"
        text = said()
        for word in ("wrong frames", "stop taking orders now", "retired"):
            self.assertIn(word, text)
        self.package["format"] = 2
        self.assertIn("could not be read", said())


class ArchiveTest(base.Case):
    def archive(self, *entries):
        path = os.path.join(self.tmp, "a.tgz")
        with tarfile.open(path, "w:gz") as tar:
            for name, kind, value in entries:
                info = tarfile.TarInfo(name)
                if kind == "link":
                    info.type, info.linkname = tarfile.SYMTYPE, value
                elif kind == "dir":
                    info.type, info.mode = tarfile.DIRTYPE, 0o755
                else:
                    info.size = len(value)
                tar.addfile(info, io.BytesIO(value) if kind == "file" else None)
        return path

    def test_links_that_lead_outside_together(self):
        path = self.archive(("d/e", "dir", 0), ("d/e/L", "link", "../.."), ("out", "link", "d/e/L/../.."), ("out/escaped", "file", b"x"))
        os.makedirs(os.path.join(self.tmp, "x", "y"))
        with self.assertRaises(Refused):
            fetch.unpack(path, os.path.join(self.tmp, "x", "y", "pkg"))
        self.assertEqual(list(pathlib.Path(self.tmp).rglob("escaped")), [])

    def test_links_inside_are_fine(self):
        path = self.archive(("a", "file", b"1"), ("b", "link", "a"), ("c", "dir", 0), ("c/d", "link", "../a"))
        with mock.patch.object(tarfile.TarFile, "chown", lambda *a: None):
            fetch.unpack(path, os.path.join(self.tmp, "pkg"))
        self.assertEqual(pathlib.Path(self.tmp, "pkg", "c", "d").read_text(), "1")

    def test_a_declaration_cannot_hide(self):
        big = json.dumps({"format": 1, "one_card_visible": True}).encode() + b" " * (1 << 20)
        for entry in (("engine.json", "file", big), ("engine.json", "link", "other")):
            with self.assertRaises(Refused):
                fetch.declaration_of(self.archive(("other", "file", b"{}"), entry))


class UpgradeTest(base.EngineTest):
    """The tests of the engine once more would add nothing."""

    def setUp(self):
        super().setUp()
        self.gpu([PRO])
        self.cfg["services"], self.cfg["instance"], self.cfg["systemd"] = [], "x", False
        for name in ("bin", "etc", "lib", "registry"):
            pathlib.Path(self.root, name).mkdir(exist_ok=True)
            pathlib.Path(self.root, name, "f").write_text("old")
        pathlib.Path(self.root, "weights", "w").write_text("old")

    def works(self):
        self.do()
        path, what = engine._state(self.cfg)
        pathlib.Path(path).write_text(what)
        pathlib.Path(self.root, "state", "install.json").write_text(json.dumps(self.cfg))

    def newer(self):
        raw = world.engine(version="2")
        pathlib.Path(self.tmp, "two.tgz").write_bytes(raw)
        return {**self.cfg, "engine_package": {**self.cfg["engine_package"], "version": "2", "url": self.url + "/two.tgz", "sha256": world.sha(raw)}}

    def replace(self, new):
        """What an install does to a working node, up to the self-test."""
        for name in ("bin", "etc", "lib", "registry"):
            pathlib.Path(self.root, name, "f").write_text("new")
        pathlib.Path(self.tmp, "weights-new").write_bytes(b"new")
        item = fetch.Item("acme/ember", "1" * 40, "x", "w", None, world.sha(b"new"))
        with quiet(), mock.patch.object(fetch, "hf_url", lambda *a: self.url + "/weights-new"):
            fetch.fetch_weights([item], os.path.join(self.root, "weights"), os.path.join(self.root, "weights.previous"))
            engine.install(new, engine.fetch_package(new), self.journal)
        pathlib.Path(self.root, "state", "install.json").write_text(json.dumps(new))

    def state(self):
        read = lambda *p: pathlib.Path(self.root, *p).read_text()  # noqa: E731
        return [read(n, "f") for n in ("bin", "etc", "lib", "registry")] + [read("weights", "w"), read("engine", "version"), services.load(self.root)["engine_package"]["version"]]

    def test_back_to_the_version_that_worked(self):
        self.works()
        upgrade.begin(self.root)
        self.replace(self.newer())
        self.assertEqual(self.state(), ["new"] * 5 + ["2", "2"])
        self.assertFalse(engine.tested(services.load(self.root)))
        upgrade.begin(self.root)  # the install run again: what is there now is not what worked
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertTrue(upgrade.undo_and_say(self.root, self.journal))
        self.assertIn("engine 1", out.getvalue())
        self.assertEqual(self.state(), ["old"] * 5 + ["1", "1"])
        self.assertTrue(engine.tested(services.load(self.root)))
        self.assertFalse(upgrade.pending(self.root) or os.path.exists(os.path.join(self.root, "weights.previous")))
        self.assertFalse(upgrade.undo_and_say(self.root, self.journal))

    def test_an_interrupted_way_back_can_be_repeated(self):
        self.works()
        upgrade.begin(self.root)
        self.replace(self.newer())
        with mock.patch.object(services, "manager", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            upgrade.undo(self.root, self.journal)
        self.assertTrue(upgrade.pending(self.root))
        upgrade.undo(self.root, self.journal)
        self.assertEqual(self.state(), ["old"] * 5 + ["1", "1"])

    def test_no_way_back_without_a_version_that_worked(self):
        self.do()
        pathlib.Path(self.root, "state", "install.json").write_text(json.dumps(self.cfg))
        upgrade.begin(self.root)
        self.assertFalse(upgrade.pending(self.root))

    def test_a_third_version_does_not_push_out_the_one_that_worked(self):
        self.works()
        upgrade.begin(self.root)
        new = self.newer()
        self.replace(new)
        raw = world.engine(version="3")
        pathlib.Path(self.tmp, "three.tgz").write_bytes(raw)
        third = {**new, "engine_package": {**new["engine_package"], "version": "3", "url": self.url + "/three.tgz", "sha256": world.sha(raw)}}
        with quiet():
            engine.install(third, engine.fetch_package(third), self.journal)
        upgrade.undo(self.root, self.journal)
        self.assertEqual(self.state()[-2:], ["1", "1"])

    def test_another_driver_needs_another_self_test(self):
        self.works()
        self.assertTrue(engine.tested(self.cfg))
        self.gpu([{**PRO, "driver": "600.1"}])
        self.assertFalse(engine.tested(self.cfg))

    def test_the_owners_shell_is_not_shown_to_the_engine(self):
        path = pathlib.Path(self.root, "cache", "engine", "all-variables")
        with mock.patch.dict(world.__dict__, {"INSTALL": world.INSTALL + 'env > "$TRUEOPEN_ENGINE_CACHE/all-variables"\n'}):
            raw = world.engine({"format": 1})
        pathlib.Path(self.tmp, "engine.tar.gz").write_bytes(raw)
        self.cfg["engine_package"] = {**self.cfg["engine_package"], "sha256": world.sha(raw)}
        with mock.patch.dict(os.environ, {"AWS_SECRET_ACCESS_KEY": "s3cret", "https_proxy": "http://proxy.example:1", "OMP_NUM_THREADS": "4"}):
            self.do()
        given = path.read_text()
        self.assertIn("https_proxy=http://proxy.example:1", given)
        for word in ("s3cret", "OMP_NUM_THREADS"):
            self.assertNotIn(word, given)

    def test_a_model_without_a_reference(self):
        self.do()
        self.package["self_test"] = None
        passed, said = self.run_test()
        self.assertFalse(passed)
        self.assertIn("no reference", said)
        self.package["lifecycle"]["state"] = "testnet"
        passed, said = self.run_test()
        self.assertTrue(passed)
        self.assertIn("only the engine's own verdict", said)

    def test_selftest_final_exit_clears_installed_mark(self):
        self.do()
        mark = pathlib.Path(self.root, "engine", ".installed")
        step = pathlib.Path(self.root, "cache", "engine", "step-1")
        self.assertTrue(mark.exists())
        self.do()
        self.assertEqual(step.read_text(), "x\n")
        for code in engine.FINAL_EXITS:
            self.assertFalse(self.run_test(code)[0])
            self.assertFalse(mark.exists(), code)
            self.do()
            self.assertTrue(mark.exists(), code)
        self.assertEqual(step.read_text(), "x\nx\nx\n")

    def test_repair_engine_reunpacks_and_clears_selftest(self):
        self.works()
        ver = pathlib.Path(self.root, "engine", "version")
        ver.write_text("damaged")
        self.do()
        self.assertEqual(ver.read_text(), "damaged")
        with quiet():
            archive = engine.fetch_package(self.cfg, repair=True)
            engine.install(self.cfg, archive, self.journal, repair=True)
        self.assertEqual(ver.read_text(), "1")
        self.assertFalse(engine.tested(self.cfg))
        self.assertEqual(pathlib.Path(self.root, "cache", "engine", "step-1").read_text(), "x\nx\n")

    def test_selftest_cases_json_schema_and_layout(self):
        self.do()
        extra = b"png-bytes"
        pathlib.Path(self.tmp, "tests", "in.png").write_bytes(extra)
        self.package["self_test"]["cases"][0]["inputs"] = [{"path": "tests/in.png", "sha256": world.sha(extra)}]
        with mock.patch.object(engine.os, "chown", lambda *a: None):
            cases = engine._cases(self.cfg, self.maker, self.me)
        self.assertEqual(len(cases), 1)
        folder = pathlib.Path(self.root, "data", "selftest")
        listing = json.loads((folder / "cases.json").read_text())
        self.assertEqual(listing["format"], 1)
        self.assertEqual(len(listing["cases"]), 1)
        entry = listing["cases"][0]
        self.assertEqual(set(entry), {"id", "entry", "request", "inputs"})
        self.assertEqual((entry["id"], entry["entry"]), ("ball", "ember"))
        self.assertEqual((folder / entry["request"]).read_bytes(), b"a red ball")
        self.assertEqual(len(entry["inputs"]), 1)
        self.assertEqual((folder / entry["inputs"][0]).read_bytes(), extra)
        # Wrong pass_if measure, non-numeric measure, or non-dict report is refused by judge().
        self.assertEqual(engine.judge(cases, {"cases": [{"id": "ball", "measures": {"error-ppm": 12}}]}), [])
        for bad in ({"cases": [{"id": "ball", "measures": {"error-ppm": 51}}]}, {"cases": [{"id": "ball", "measures": {"error-ppm": "12"}}]},
                    {"cases": [{"id": "ball", "measures": {}}]}, {"cases": []}, "not-a-dict"):
            self.assertTrue(engine.judge(cases, bad), bad)


for _name in dir(base.EngineTest):
    if _name.startswith("test_"):
        setattr(UpgradeTest, _name, None)


class MoneyTest(base.PlanCase):
    BOND = 5000 * 10**6

    def test_old_files_go_first_of_all(self):
        self.assertEqual(len(self.steps(self.BOND)[0]), 2)
        self.handler.down = True
        with self.assertRaises(Refused), quiet():
            plan.next_steps(self.cfg, self.BOND, journal.Journal(self.root))
        self.assertEqual(os.listdir(os.path.join(self.root, "transactions")), [])

    def test_an_install_that_stops_at_once_leaves_no_old_file(self):
        self.steps(self.BOND)
        journal.Journal(self.root).add("keys", path=os.path.join(self.root, "keys"))
        journal.Journal(self.root).add("tree", path=os.path.join(self.root, "transactions"))
        with self.assertRaises(Refused):
            cli.run(cli.parser().parse_args(["install", "--root", self.root, "--operator", base.OPERATOR, "--packages", "/nowhere"]))
        self.assertEqual(os.listdir(os.path.join(self.root, "transactions")), [])

    def test_the_fee_has_a_limit_and_is_printed(self):
        self.handler.price = "0.005uusdc"
        _, files, said = self.steps(self.BOND)
        fee = sum(int(f["auth_info"]["fee"]["amount"][0]["amount"]) for f in files.values())
        self.assertIn(f"{doctor.usdc(fee)} for fees", said)
        self.assertEqual(said.count("(auth_info.fee.amount)"), 2)
        self.handler.price = "1000uusdc"
        with self.assertRaises(Refused) as got:
            self.steps(self.BOND)
        self.assertIn("1,500 USDC", got.exception.en)
        self.assertEqual(os.listdir(os.path.join(self.root, "transactions")), [])

    def test_no_bond_or_too_little_is_not_complete(self):
        for active, missing in (("0", "1 USDC"), ("400000", "0.60 USDC")):
            self.registered(active_bond=active)
            kinds, _, said = self.steps()
            self.assertEqual(kinds, {})
            self.assertNotIn("nothing to sign", said)
            self.assertIn(f"{missing} missing", said)
            self.assertIn("--bond <USDC>", said)
            kinds, files, _ = self.steps(10**6)
            self.assertEqual(kinds, {plan.REGISTER: ["MsgStakeService"]})
            self.assertEqual(files[plan.REGISTER]["body"]["messages"][0]["action"], {"top_up": {"amount": {"atomic_units": "1000000"}}})
        with self.assertRaises(Refused):
            self.steps(10**5)

    def test_an_excluded_operator_is_told(self):
        self.registered(active_bond="0", status="SERVICE_BOND_STATUS_TOMBSTONED")
        with self.assertRaises(Refused) as got:
            self.steps(self.BOND)
        self.assertIn("for good", got.exception.en)

    def test_declared_but_no_order_yet(self):
        self.registered()
        self.assertEqual(self.steps()[0], {})
        rows = doctor.check_registration(self.net, base.OPERATOR, SERVICE, self.cfg["rows"])
        self.assertEqual({r.level for r in rows}, {"pass"}, rows)
        self.handler.support["support_fresh_until_epoch"] = "10"
        self.assertEqual(self.steps()[0], {plan.REGISTER: ["MsgDeclareModelSupport"]})
        self.assertEqual(levels(doctor.check_registration(self.net, base.OPERATOR, SERVICE, self.cfg["rows"]), "model-support"), ["warn"])

    def test_a_penalised_node_may_start_to_deliver(self):
        self.registered(active_bond="0", dispatch_paused=True, pause_reasons=9)
        row = next(r for r in doctor.check_registration(self.net, base.OPERATOR, SERVICE, self.cfg["rows"]) if r.name == "bond")
        self.assertEqual(row.level, "warn")
        for word in ("below the required 1 USDC", "late and still awaited", "about to be carried out", "Keep the node running"):
            self.assertIn(word, row.en + row.fix_en)

    def test_penalties_are_the_chains(self):
        said = self.steps(self.BOND)[2]
        for word in ("within 225 blocks (about 2 minutes)", "another 172800 blocks (about 24 hours)", "the first 2 settlement periods within 1209600 blocks (about 7 days) are free", "costs 5% of the bond",
                     "costs 50% of the bond and the income", "costs 100%, and the operator address is excluded for good", "20% the second time"):
            self.assertIn(word, said)
        self.assertLess(said.index("excluded for good"), said.index("noded tx sign"))
        self.handler.rules = {**self.handler.rules, "anchor_timeout_slash_bps": 750, "late_unsubmitted_slash_tier1_bps": 6000}
        said = self.steps(self.BOND)[2]
        self.assertIn("costs 7.5% of the bond", said)
        self.assertIn("costs 60% of the bond", said)
        self.handler.rules = {k: v for k, v in self.handler.rules.items() if k != "late_unsubmitted_slash_tier1_bps"}
        with self.assertRaises(Refused):
            self.steps(self.BOND)
        self.assertEqual(os.listdir(os.path.join(self.root, "transactions")), [])

    def test_no_file_before_the_port_is_proven(self):
        for spoil in (lambda: porttest._file(self.root).unlink(), lambda: self.prove({**self.cfg, "public_host": "other"}),
                      lambda: porttest._file(self.root).write_text(json.dumps({"what": porttest._what(self.cfg), "at": int(time.time()) - 8 * 86400})),
                      lambda: porttest._file(self.root).write_text(json.dumps({"what": porttest._what(self.cfg), "at": int(time.time()) + 9999}))):
            spoil()
            kinds, _, said = self.steps(self.BOND)
            self.assertEqual(kinds, {})
            self.assertIn("port-test --root " + self.root + " --bond 5000", said)
        self.registered()
        self.handler.support = None
        self.assertEqual(self.steps()[0], {plan.REGISTER: ["MsgDeclareModelSupport"]})  # no money, no port test

    def test_what_to_compare_before_signing(self):
        _, files, said = self.steps(self.BOND)
        for word in ("cat 1-register.json", "cat 2-declare-models.json", "MsgStakeService (register): 5,000 USDC", f"MsgSend: 1 USDC -> {SERVICE}", "the only transfer", base.OPERATOR, "SERVICE_ROLE_LOCK_V1_WORKER",
                     world.ENV_CLASS, files[plan.DECLARE]["body"]["messages"][0]["model_id"]):
            self.assertIn(word, said)
        self.assertLess(said.index("cat 1-register.json"), said.index("noded tx sign 1-register.json"))


class StartTest(base.PlanCase):
    """A registered node may owe material: it starts whenever it can."""

    def setUp(self):
        super().setUp()
        pathlib.Path(self.root, "run").mkdir()
        self.started = []
        manager = mock.Mock(status=lambda: {"node": "inactive"}, start=lambda: self.started.append(1))
        self.failed, self.tested = [], True
        for target, name, value in ((services, "manager", lambda cfg: manager), (engine, "tested", lambda cfg: self.tested), (doctor, "failures", lambda *a: self.failed),
                                    (cli, "target_of", lambda cfg: None), (cli, "public_notice", lambda cfg: None)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.pause = pathlib.Path(self.root, "state", "pause")

    def start(self):
        with quiet():
            return cli.start(self.cfg, False)

    def test_new_nodes_need_everything(self):
        for failed, tested in ((["disk"], True), (["bond"], True), ([], False)):
            self.failed, self.tested = failed, tested
            with self.assertRaises(Refused):
                self.start()
        self.assertEqual(self.started, [])

    def test_registered_nodes_start_but_take_nothing_new(self):
        self.registered()
        for failed, tested, paused in (([], True, False), (["disk"], True, True), ([], False, True), (["chain-rpc", "gateway"], True, False)):
            self.pause.unlink(missing_ok=True)
            self.failed, self.tested, self.started = failed, tested, []
            self.assertEqual((self.start(), len(self.started), self.pause.exists()), (0, 1, paused), (failed, tested))
        self.failed = ["ramfs"]
        with self.assertRaises(Refused):
            self.start()

    def test_the_chain_does_not_answer_for_a_moment(self):
        self.registered()
        self.start()
        self.handler.down = True
        self.failed = ["chain", "registration"]
        self.assertEqual((self.start(), len(self.started)), (0, 2))

    def test_an_interrupted_upgrade_goes_back_first(self):
        self.registered()
        pathlib.Path(self.root, "state", "install.json").write_text(json.dumps(self.cfg))
        with mock.patch.object(upgrade, "pending", lambda root: True), mock.patch.object(upgrade, "undo_and_say") as undo:
            self.start()
        undo.assert_called_once()

    def test_no_orders_without_a_self_test(self):
        pathlib.Path(self.root, "state", "install.json").write_text(json.dumps(self.cfg))
        self.pause.touch()
        self.tested = False
        with self.assertRaises(Refused):
            cli.run(cli.parser().parse_args(["resume", "--root", self.root]))
        self.assertTrue(self.pause.exists())

    def test_no_rollback_with_a_bond(self):
        for bond, down in (({"active_bond": "5"}, False), ({"active_bond": "0", "pending_unbonding_total": "5"}, False), (None, True)):
            self.handler.bond, self.handler.down = bond, down
            with self.assertRaises(Refused):
                cli.refuse_with_bond(self.cfg)
        self.handler.bond, self.handler.down = None, False
        cli.refuse_with_bond(self.cfg)


class PortTest(base.PlanCase):
    def setUp(self):
        super().setUp()
        with base.socket_free() as port:
            self.port = port
        self.cfg.update(public_host="203.0.113.9", public_port=80, ports={"keys": self.port})

    def call(self, send=b"GET / HTTP/1.0\r\n\r\n"):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as s:
            s.sendall(send)
            answer = b""
            while True:
                block = s.recv(4096)
                if not block:
                    return answer
                answer += block

    def play(self, typed, minutes=1, seen_as="8.8.4.4", **kw):
        """typed: what the owner enters, given the word that was served."""
        read, write = os.pipe()
        real, served = porttest.Word._answer, []

        def answer(me, peer, address):
            return real(me, peer, seen_as)

        def owner():
            for _ in range(50):
                try:
                    served.append(self.call().rsplit(b"\r\n\r\n", 1)[1].strip().decode())
                    break
                except OSError:
                    time.sleep(0.05)
            os.write(write, "".join(line + "\n" for line in typed(served[0])).encode())
            os.close(write)

        thread = threading.Thread(target=owner)
        out = io.StringIO()
        with os.fdopen(read) as stdin, mock.patch.object(porttest.Word, "_answer", answer), mock.patch.object(sys, "stdin", stdin), redirect_stdout(out):
            thread.start()
            result = porttest.run(self.cfg, minutes, **kw)
            thread.join()
        self.assertTrue(hostinfo.port_free(self.port))  # closed again, whatever happened
        self.assertEqual(result, porttest.proven(self.cfg))
        return result, out.getvalue()

    def test_the_word_proves_it(self):
        self.assertTrue(self.play(lambda word: ["wrong", word.upper()])[0])

    def test_guesses_do_not(self):
        self.assertFalse(self.play(lambda word: ["a", "b", "c", word])[0])
        self.assertFalse(self.play(lambda word: [])[0])

    def test_a_call_from_inside_proves_nothing(self):
        for address in ("192.168.1.5", "127.0.0.1", "100.64.0.9", "203.0.113.9"):
            passed, said = self.play(lambda word: [word], seen_as=address)
            self.assertFalse(passed, address)
            self.assertIn(address, said)
        with mock.patch.object(porttest, "own_addresses", return_value=["8.8.4.4"]):
            self.assertFalse(self.play(lambda word: [word])[0])
        self.assertTrue(self.play(lambda word: [word], seen_as="172.17.0.1", through_gateway=True)[0])

    def test_a_strangers_call_does_not_count_for_the_owner(self):
        served = porttest.Word(self.port)
        self.addCleanup(served.close)
        self.assertNotEqual(served.word_for("8.8.8.8"), served.word_for("192.168.1.5"))

    def test_nothing_else_is_served(self):
        served = porttest.Word(self.port)
        self.addCleanup(served.close)
        answers = {self.call(x) for x in (b"GET / HTTP/1.0\r\n\r\n", b"GET /../../etc/passwd HTTP/1.1\r\n\r\n", b"\x16\x03\x01", b"POST /x HTTP/1.1\r\nContent-Length: 9\r\n\r\nxxxxxxxxx")}
        self.assertEqual(len(answers), 1)
        self.assertRegex(answers.pop().decode(), r"^HTTP/1\.0 200 OK\r\n[^{}]*\r\n\r\n[a-z2-9]{8}\n$")

    def test_it_ends_by_itself(self):
        read, write = os.pipe()
        self.addCleanup(os.close, write)
        begin = time.time()
        with os.fdopen(read) as stdin, mock.patch.object(sys, "stdin", stdin), quiet():
            self.assertFalse(porttest.run(self.cfg, 0.02))
        self.assertLess(time.time() - begin, 5)
        self.assertTrue(hostinfo.port_free(self.port))
        for minutes in ("0", "11"):
            with self.assertRaises(SystemExit), mock.patch.object(sys, "stderr", io.StringIO()):
                cli.parser().parse_args(["port-test", "--minutes", minutes])
