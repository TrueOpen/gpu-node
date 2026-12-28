"""An install over a working node. The working state is set aside first, and put back if the new one fails its self-test.

A node with a bond must be able to answer for its open orders: it must not be
left with an engine that does not run because somebody tried a newer one.
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
from typing import Any, Dict, Optional

from . import engine, services
from .journal import Journal
from .ui import Refused, say

# What an install replaces. The engine and the model files are too large to copy; they are moved aside by those who replace them.
KEPT = ("bin", "etc", "lib", "registry", "state/install.json", "state/selftest", "state/licences-accepted")


def _folder(root: str) -> str:
    return os.path.join(root, "state", "before-upgrade")


def pending(root: str) -> bool:
    """An upgrade was begun and neither passed nor undone."""
    return os.path.exists(os.path.join(_folder(root), "complete"))


def begin(root: str) -> None:
    """Sets the working state aside. After an interrupted upgrade the older copy is kept: what is there now is half new."""
    if pending(root) or not os.path.exists(os.path.join(root, "state", "install.json")) or not engine.tested(services.load(root)):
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
    """The new version works: the old one is no longer needed."""
    done = os.path.join(_folder(root), "complete")
    if os.path.exists(done):
        os.unlink(done)
    for path in (_folder(root), os.path.join(root, "engine.previous"), os.path.join(root, "weights.previous")):
        shutil.rmtree(path, ignore_errors=True)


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
            shutil.copy2(source, dest + ".new")
            os.replace(dest + ".new", dest)
    services.manager(old).install(journal)
    finish(root)
    return old


def undo_and_say(root: str, journal: Journal) -> bool:
    old = undo(root, journal)
    if old is None:
        return False
    say(f"Went back to the version before the upgrade (engine {old['engine_package']['version']}). It has passed its self-test before; start it with ./node.sh start --root {root}.",
        f"Went back to the version before the upgrade (engine {old['engine_package']['version']}). It has passed its self-test before; start it with ./node.sh start --root {root}.", "✓")
    return True
