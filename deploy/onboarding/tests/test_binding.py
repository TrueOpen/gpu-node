"""The card, the support table and the registration file must agree."""
import copy
import io
import pathlib
import sys
import unittest
from contextlib import redirect_stderr
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from onboard import binding, doctor, hostinfo, install, table as tables  # noqa: E402
from onboard.ui import Refused  # noqa: E402

PRO, RTX4090 = "NVIDIA RTX PRO 6000 Blackwell Server Edition", "NVIDIA GeForce RTX 4090"


def registration(env, *models):
    return {"env_class": env, "env_class_id": binding.env_class_id(env), "models": {m: {} for m in models}}


class BindingTest(unittest.TestCase):
    def setUp(self):
        self.table = tables.load_table()
        self.cards = {c["id"]: c for c in self.table["cards"]}
        self.registry = registration({"gpu": {"name": PRO}, "torch": "2"}, "m")
        self.row = {"card": "rtx-pro-6000-server", "env_class_id": self.registry["env_class_id"], "registry_entry": "m", "cpu_model": None}

    def check(self, **registry):
        return binding.problems(self.row, self.cards["rtx-pro-6000-server"], {**self.registry, **registry})

    def test_id_is_the_hash_of_the_canonical_text(self):
        # Fixed value: the id must not depend on key order or on this code's version.
        self.assertEqual(binding.env_class_id({"b": 1, "a": "é"}), binding.env_class_id({"a": "é", "b": 1}))
        self.assertEqual(binding.env_class_id({}), "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a")

    def test_matching_registration(self):
        self.assertEqual(self.check(), [])

    def test_another_card_is_refused(self):
        other = registration({"gpu": {"name": RTX4090}, "torch": "2"}, "m")
        self.row["env_class_id"] = other["env_class_id"]
        with self.assertRaises(Refused) as got:
            binding.require([self.row], self.cards["rtx-pro-6000-server"], other)
        self.assertIn(RTX4090, got.exception.en)

    def test_a_changed_card_name_changes_the_id(self):
        env = {"gpu": {"name": RTX4090}, "torch": "2"}
        self.assertNotEqual(binding.env_class_id(env), self.registry["env_class_id"])
        self.assertEqual(len(self.check(env_class=env)), 2)  # the name and the hash

    def test_two_names_in_one_registration_are_refused(self):
        env = {"gpu_name": PRO, "hardware": {"gpu_name": RTX4090}}
        other = registration(env, "m")
        self.row["env_class_id"] = other["env_class_id"]
        self.assertEqual(len(binding.problems(self.row, self.cards["rtx-pro-6000-server"], other)), 1)

    def test_other_differences(self):
        self.assertEqual(len(self.check(env_class_id="0" * 64)), 2)
        self.assertEqual(len(self.check(models={})), 1)
        self.assertEqual(self.check(env_class=None), ["the registration has no env_class"])
        self.row["cpu_model"] = "Some CPU"
        self.assertEqual(len(self.check()), 1)

    def test_models_of_two_classes_do_not_share_an_operator(self):
        with self.assertRaises(Refused) as got:
            binding.require([self.row, {**self.row, "env_class_id": "0" * 64}], self.cards["rtx-pro-6000-server"], self.registry)
        self.assertIn("different environment classes", got.exception.en)


class ChoiceTest(unittest.TestCase):
    """The row comes from the card found in the machine, never from the operator."""

    def rows(self, name, vram, cpu="Some CPU", **kw):
        table = kw.pop("table", None) or tables.load_table()
        gpu = {"index": 0, "name": name, "vram_mib": vram, "free_mib": vram, "driver": "595.1", "cuda": "13.0"}
        target = doctor.Target(**{"table": table, "root": "/x", "models": [], "net": {"chain_id": "trueopen-testnet-1"}, **kw})
        with mock.patch.object(hostinfo, "gpus", return_value=[gpu]), mock.patch.object(hostinfo, "cpu_model", return_value=cpu):
            return install.pick_rows(target)

    def test_server_edition_gets_the_open_models(self):
        rows = self.rows(PRO, 97887)
        self.assertEqual({r["model"] for r in rows}, {"wan2.2-i2v-480p-video", "wan2.2-i2v-720p-video"})
        self.assertEqual(len({r["env_class_id"] for r in rows}), 1)

    def test_one_model_two_cards_two_classes(self):
        image = ["illustrious-xl-2.0-image"]
        a = self.rows(RTX4090, 24564, "AMD EPYC 7443P 24-Core Processor", models=image)
        b = self.rows(PRO, 97887, "Intel(R) Xeon(R) 6960P", models=image)
        self.assertEqual((len(a), len(b)), (1, 1))
        self.assertNotEqual(a[0]["env_class_id"], b[0]["env_class_id"])

    def test_cards_that_are_not_registered_get_nothing(self):
        for name, vram in (("NVIDIA RTX PRO 6000 Blackwell Workstation Edition", 97887), (RTX4090, 48000), ("NVIDIA GeForce RTX 5090", 32607)):
            with self.assertRaises(Refused):
                self.rows(name, vram)

    def test_4090_is_not_open(self):
        with self.assertRaises(Refused):
            self.rows(RTX4090, 24564, "AMD EPYC 7443P 24-Core Processor")

    def test_there_is_no_option_to_name_the_card_or_the_class(self):
        from onboard import cli
        for option in ("--card", "--env-class", "--env-class-id"):
            with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                cli.parser().parse_args(["install", "--operator", "x", option, "y"])


class PageTest(unittest.TestCase):
    def test_pages_are_current(self):
        with redirect_stderr(io.StringIO()) as err:
            self.assertEqual(binding.main(["page", "--check"]), 0, err.getvalue())

    def test_page_follows_the_table(self):
        table = copy.deepcopy(tables.load_table())
        text = binding.page(table, "en")
        self.assertIn(f"| {RTX4090} | 24 GB | Image, Illustrious-XL 2.0 | not open to operators yet |", text)
        self.assertIn(f"| {PRO} | 96 GB | Video, Wan 2.2 image-to-video 480p | open |", text)
        for r in table["support"]:
            r["calibrated"] = False
        self.assertNotIn(f"| {PRO} ", binding.page(table, "en"))


if __name__ == "__main__":
    unittest.main()
