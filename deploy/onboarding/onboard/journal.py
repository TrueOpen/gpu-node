"""Records what an install changed, so that it can be undone and run again."""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import time
from typing import Any, Dict, List

from .ui import Refused, say


# Everything an install puts directly under its root. "tree": removed by a rollback; the others are kept, or handled on their own.
LAYOUT = {"bin": "tree", "etc": "tree", "lib": "tree", "registry": "tree", "cache": "tree", "transactions": "tree", "log": "tree", "run": "tree", "secrets": "tree",
          "engine": "tree", "engine.previous": "tree", "engine.last-good": "tree", "engine.unpacking": "tree", "weights.previous": "tree", "weights.last-good": "tree",
          "weights": "weights", "data": "data", "keys": "keys", "ram": "mount"}


def require_own(root: str) -> None:
    """Refuses a folder that holds anything this installer did not make. Nothing is changed.

    An owner may well point --root at a data disk that is in use. What is not in the journal is not ours:
    it is neither used, nor given to another user, nor removed later.
    """
    base = pathlib.Path(root)
    if not base.exists() and not base.is_symlink():
        return
    if not base.is_dir():
        raise Refused(f"{root} is not a folder.", f"{root} is not a folder.")
    entries = Journal(root).entries
    if not entries:
        # lost+found is what an empty, freshly formatted disk holds; an empty state is an install that stopped at its first step.
        first = base / "state"
        started = first.is_dir() and not first.is_symlink() and {p.name for p in first.iterdir()} <= {"journal.tmp"}
        found = sorted(p.name for p in base.iterdir() if p.name != "lost+found" and not (started and p.name == "state"))
        if found:
            raise Refused(f"{root} already holds other things ({', '.join(found[:5])}) and no record of an install. Nothing was changed. Give --root an empty folder, for example {root.rstrip('/')}/trueopen.",
                          f"{root} already holds other things ({', '.join(found[:5])}) and no record of an install. Nothing was changed. Give --root an empty folder, for example {root.rstrip('/')}/trueopen.")
        return
    known = {e["path"] for e in entries if "path" in e}
    strange = [name for name in LAYOUT if os.path.lexists(base / name) and str(base / name) not in known]
    if strange:
        raise Refused(f"{', '.join(strange)} in {root} was not made by this installer. Nothing was changed. Move it away, or use another --root.",
                      f"{', '.join(strange)} in {root} was not made by this installer. Nothing was changed. Move it away, or use another --root.")


class Journal:
    """state/journal.json under the install root: one entry per change, oldest first."""

    def __init__(self, root: str):
        self.root = pathlib.Path(root)
        self.path = self.root / "state" / "journal.json"
        self.entries: List[Dict[str, Any]] = json.loads(self.path.read_text()) if self.path.exists() else []

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.entries, indent=1))
        os.replace(tmp, self.path)

    def add(self, kind: str, **fields: Any) -> None:
        entry = {"kind": kind, **fields}
        if not any({k: v for k, v in e.items() if k != "at"} == entry for e in self.entries):
            self.entries.append({**entry, "at": int(time.time())})
            self._save()

    def write(self, path: str, content: str, mode: int = 0o644) -> bool:
        """Writes a file unless it already has this content. The first version found is kept for rollback."""
        p = pathlib.Path(path)
        if p.exists() and p.read_text() == content:
            os.chmod(p, mode)
            return False
        known = any(e["kind"] == "file" and e["path"] == str(p) for e in self.entries)
        backup = ""
        if p.exists() and not known:
            backup = str(self.root / "state" / "backup" / str(p).strip("/").replace("/", "__"))
            pathlib.Path(backup).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, backup)
        if not known:
            self.add("file", path=str(p), backup=backup)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + ".new")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w") as fh:
            fh.write(content)
        os.chmod(tmp, mode)
        os.replace(tmp, p)
        return True

    def rollback(self, services: Any, purge_weights: bool = False) -> None:
        """Undoes the entries, newest first. Keys are never deleted: a bond may depend on them."""
        kept = []
        for entry in reversed(self.entries):
            kind = entry["kind"]
            if kind == "unit":
                if services.owns(entry["name"]):
                    services.remove(entry["name"])
            elif kind == "file":
                p = pathlib.Path(entry["path"])
                if p.suffix == ".service" and not services.owns(p.name):
                    continue  # another node's by now
                if entry["backup"] and os.path.exists(entry["backup"]):
                    shutil.copy2(entry["backup"], p)
                elif p.exists():
                    p.unlink()
            elif kind == "mount":
                services.unmount(entry["path"])
            elif kind == "tree":
                shutil.rmtree(entry["path"], ignore_errors=True)
            elif kind == "shm":
                from .engine import remove_shared_memory
                for path in remove_shared_memory(entry["id"], entry["user"]):
                    say(f"Order material in memory removed: {path}", f"Order material in memory removed: {path}")
            elif kind == "weights":
                if purge_weights:
                    shutil.rmtree(entry["path"], ignore_errors=True)
                else:
                    kept.append(entry)
            elif kind in ("keys", "data"):
                kept.append(entry)
        self.entries = list(reversed(kept))
        self._save()
        for entry in self.entries:
            if not os.path.exists(entry["path"]):
                continue
            if entry["kind"] == "keys":
                say(f"Keys kept in {entry['path']}. Do not delete them before the bond is withdrawn.", f"Keys kept in {entry['path']}. Do not delete them before the bond is withdrawn.")
            elif entry["kind"] == "data":
                say(f"Order records kept in {entry['path']}. Deleting them while orders are open can be penalised.", f"Order records kept in {entry['path']}. Deleting them while orders are open can be penalised.")
            else:
                say(f"Model files kept in {entry['path']}; add --purge-weights to delete them.", f"Model files kept in {entry['path']}; add --purge-weights to delete them.")
