"""An install or upgrade over a working node.

The working state is set aside in state/before-upgrade/ during an in-flight
transaction, and restored automatically if anything fails. When an upgrade
succeeds with --keep-previous, that snapshot is promoted into an isolated
state/last-good/ slot (with engine.last-good and weights.last-good) so
upgrade.pending() returns False and node.sh downgrade can safely restore it
later inside its own full transaction.
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
from typing import Any, Dict, Optional

from . import engine, fetch, packages, services
from .journal import Journal
from .ui import Refused, say

# What an install replaces. The engine and the model files are too large to copy; they are moved aside by those who replace them.
KEPT = ("bin", "etc", "lib", "registry", "state/install.json", "state/selftest", "state/licences-accepted")


def _folder(root: str) -> str:
    return os.path.join(root, "state", "before-upgrade")


def last_good_folder(root: str) -> str:
    return os.path.join(root, "state", "last-good")


def last_good_engine(root: str) -> str:
    return os.path.join(root, "engine.last-good")


def last_good_weights(root: str) -> str:
    return os.path.join(root, "weights.last-good")


def pending(root: str) -> bool:
    """An upgrade or downgrade was begun and neither passed nor undone."""
    return os.path.exists(os.path.join(_folder(root), "complete"))


def has_last_good(root: str) -> bool:
    """A previous working version was kept with --keep-previous and can be downgraded to."""
    folder = last_good_folder(root)
    return os.path.exists(os.path.join(folder, "complete")) and os.path.exists(os.path.join(folder, "state", "install.json"))


def begin(root: str, force: bool = False) -> None:
    """Sets the working state aside. After an interrupted upgrade the older copy is kept: what is there now is half new."""
    if pending(root) or not os.path.exists(os.path.join(root, "state", "install.json")):
        return
    if not force and not engine.tested(services.load(root)):
        return
    folder = _folder(root)
    shutil.rmtree(folder, ignore_errors=True)
    for name in KEPT:
        source, dest = os.path.join(root, name), os.path.join(folder, name)
        if os.path.isdir(source):
            shutil.copytree(source, dest, symlinks=True)
        elif os.path.exists(source):
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.copy2(source, dest)
    pathlib.Path(folder, "complete").touch()


def finish(root: str) -> None:
    """The new version works: the in-flight transaction snapshot is no longer needed."""
    done = os.path.join(_folder(root), "complete")
    if os.path.exists(done):
        os.unlink(done)
    for path in (_folder(root), os.path.join(root, "engine.previous"), os.path.join(root, "weights.previous")):
        shutil.rmtree(path, ignore_errors=True)


def clear_last_good(root: str) -> None:
    """Removes the isolated last-good snapshot created by --keep-previous."""
    done = os.path.join(last_good_folder(root), "complete")
    if os.path.exists(done):
        os.unlink(done)
    for path in (last_good_folder(root), last_good_engine(root), last_good_weights(root),
                 last_good_folder(root) + ".staging", last_good_engine(root) + ".staging", last_good_weights(root) + ".staging"):
        shutil.rmtree(path, ignore_errors=True)


def save_last_good(root: str, journal: Optional[Journal] = None) -> None:
    """Promotes the in-flight before-upgrade snapshot into the isolated last-good slot, then clears pending()."""
    if not pending(root):
        return
    # Invalidate any earlier last-good marker BEFORE mutating engine.last-good / weights.last-good so an
    # interruption mid-swap can never leave has_last_good() True with mismatched state and engine files.
    pathlib.Path(last_good_folder(root), "complete").unlink(missing_ok=True)
    if journal is not None:
        journal.add("tree", path=last_good_engine(root))
        journal.add("tree", path=last_good_weights(root))
    src_state = _folder(root)
    staging = last_good_folder(root) + ".staging"
    shutil.rmtree(staging, ignore_errors=True)
    shutil.copytree(src_state, staging, symlinks=True, ignore=shutil.ignore_patterns("complete"))

    prev_engine, lg_engine = os.path.join(root, "engine.previous"), last_good_engine(root)
    shutil.rmtree(lg_engine, ignore_errors=True)
    if os.path.isdir(prev_engine):
        os.rename(prev_engine, lg_engine)

    prev_weights, lg_weights = os.path.join(root, "weights.previous"), last_good_weights(root)
    shutil.rmtree(lg_weights, ignore_errors=True)
    if os.path.isdir(prev_weights):
        os.rename(prev_weights, lg_weights)

    target_state = last_good_folder(root)
    shutil.rmtree(target_state, ignore_errors=True)
    os.rename(staging, target_state)
    pathlib.Path(target_state, "complete").touch()
    finish(root)


def restore_last_good(root: str, journal: Journal) -> Dict[str, Any]:
    """Installs the saved last-good snapshot into root inside an active upgrade.begin() transaction."""
    if not has_last_good(root):
        raise Refused("No previous version is saved in state/last-good (upgrade must be run with --keep-previous).",
                      "No previous version is saved in state/last-good (upgrade must be run with --keep-previous).")
    folder = last_good_folder(root)
    old = json.loads(pathlib.Path(folder, "state", "install.json").read_text())
    want = old["engine_package"]["sha256"]
    here = os.path.join(root, "engine")
    before = os.path.join(root, "engine.previous")
    lg_eng = last_good_engine(root)
    if fetch.mark(here, ".installed") != want:
        if fetch.mark(lg_eng, ".installed") != want:
            raise Refused("The saved previous engine in engine.last-good is missing or incomplete; cannot downgrade.",
                          "The saved previous engine in engine.last-good is missing or incomplete; cannot downgrade.")
        if fetch.mark(here, ".installed"):
            shutil.rmtree(before, ignore_errors=True)
            os.rename(here, before)
        else:
            shutil.rmtree(here, ignore_errors=True)
        os.rename(lg_eng, here)

    lg_weights = pathlib.Path(last_good_weights(root))
    prev_weights = pathlib.Path(root, "weights.previous")
    moved_weights: list = []
    for path in sorted(lg_weights.rglob("*")) if lg_weights.is_dir() else []:
        if path.is_file():
            rel = path.relative_to(lg_weights)
            dest = pathlib.Path(root, "weights", rel)
            if dest.is_file():
                backup = prev_weights / rel
                backup.parent.mkdir(parents=True, exist_ok=True)
                os.replace(dest, backup)
            dest.parent.mkdir(parents=True, exist_ok=True)
            os.replace(path, dest)
            moved_weights.append(rel.as_posix())
    if moved_weights and os.path.isdir(_folder(root)):
        pathlib.Path(_folder(root), "downgrade-moved-weights.json").write_text(json.dumps(moved_weights))

    for name in KEPT:
        source, dest = os.path.join(folder, name), os.path.join(root, name)
        if os.path.isdir(source):
            shutil.rmtree(dest, ignore_errors=True)
            shutil.copytree(source, dest, symlinks=True)
        elif os.path.exists(source):
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.copy2(source, dest + ".new")
            os.replace(dest + ".new", dest)
    if old.get("manifest_source"):
        msrc = old["manifest_source"]
        packages.write_hf_ref(os.path.join(root, "weights"), msrc["model_root"], msrc["revision"])
    services.manager(old).install(journal)
    return old


def undo(root: str, journal: Journal) -> Optional[Dict[str, Any]]:
    """Back to the state before the upgrade. Can be repeated if it is interrupted; the note goes last."""
    if not pending(root):
        return None
    folder = _folder(root)
    old = json.loads(pathlib.Path(folder, "state", "install.json").read_text())
    if not engine.go_back(old):
        raise Refused("The previous engine is gone, so there is no way back. Install the previous version again.", "The previous engine is gone, so there is no way back. Install the previous version again.")
    aside = pathlib.Path(root, "weights.previous")
    for path in sorted(aside.rglob("*")) if aside.is_dir() else []:
        if path.is_file():
            dest = pathlib.Path(root, "weights", path.relative_to(aside))
            dest.parent.mkdir(parents=True, exist_ok=True)
            os.replace(path, dest)
    for name in KEPT:
        source, dest = os.path.join(folder, name), os.path.join(root, name)
        if os.path.isdir(source):
            shutil.rmtree(dest, ignore_errors=True)
            shutil.copytree(source, dest, symlinks=True)
        elif os.path.exists(source):
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.copy2(source, dest + ".new")
            os.replace(dest + ".new", dest)
    if old.get("manifest_source"):
        msrc = old["manifest_source"]
        packages.write_hf_ref(os.path.join(root, "weights"), msrc["model_root"], msrc["revision"])
    services.manager(old).install(journal)
    finish(root)
    return old


def undo_downgrade(root: str, journal: Journal) -> bool:
    """Rolls back a failed downgrade, preserving engine.last-good / weights.last-good before restoring before-upgrade."""
    if not pending(root):
        return False
    before_install = pathlib.Path(_folder(root), "state", "install.json")
    lg_folder = last_good_folder(root)
    lg_install = pathlib.Path(lg_folder, "state", "install.json")
    if before_install.is_file() and lg_install.is_file():
        before_want = json.loads(before_install.read_text())["engine_package"]["sha256"]
        lg_want = json.loads(lg_install.read_text())["engine_package"]["sha256"]
        here = os.path.join(root, "engine")
        before_eng = os.path.join(root, "engine.previous")
        lg_eng = last_good_engine(root)
        # Only move engine/ back to engine.last-good/ if restore_last_good actually swapped engines.
        if (
            before_want != lg_want
            and fetch.mark(before_eng, ".installed") == before_want
            and not os.path.exists(lg_eng)
            and fetch.mark(here, ".installed") == lg_want
        ):
            os.rename(here, lg_eng)
        moved_file = pathlib.Path(_folder(root), "downgrade-moved-weights.json")
        moved_rels = set(json.loads(moved_file.read_text())) if moved_file.is_file() else set()
        prev_weights = pathlib.Path(root, "weights.previous")
        for path in sorted(prev_weights.rglob("*")) if prev_weights.is_dir() else []:
            if path.is_file():
                moved_rels.add(path.relative_to(prev_weights).as_posix())
        lg_weights = pathlib.Path(last_good_weights(root))
        for rel_str in sorted(moved_rels):
            cur = pathlib.Path(root, "weights", rel_str)
            if cur.is_file():
                back = lg_weights / rel_str
                back.parent.mkdir(parents=True, exist_ok=True)
                os.replace(cur, back)
    return undo_and_say(root, journal)


def undo_and_say(root: str, journal: Journal) -> bool:
    old = undo(root, journal)
    if old is None:
        return False
    say(f"Went back to the version before the upgrade (engine {old['engine_package']['version']}). It has passed its self-test before; start it with ./node.sh start --root {root}.",
        f"Went back to the version before the upgrade (engine {old['engine_package']['version']}). It has passed its self-test before; start it with ./node.sh start --root {root}.", "✓")
    return True
