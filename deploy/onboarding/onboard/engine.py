"""The engine package: fetched, unpacked, installed and tried. engines/README.md is the contract."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import pwd
import shutil
import stat
import subprocess
import sys
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from . import fetch
from .journal import Journal
from .services import BASE_ENV
from .ui import Refused, say

# Exit codes of bin/start, bin/install and bin/selftest after which trying again cannot help:
# 2 this machine or a file is not the registered one, 3 wrong settings or not installed.
FINAL_EXITS = [2, 3]
NOT_COMPARED = 4
# Self-test inputs are named relative to it and pinned by hash.
REGISTRY = "https://raw.githubusercontent.com/TrueOpen/public-model-registry/main"
PARTS = ("bin/install", "bin/start", "bin/selftest")
OPS = {"eq": lambda a, b: a == b, "le": lambda a, b: a <= b, "ge": lambda a, b: a >= b}


class Archive(NamedTuple):
    path: str            # empty if the package is already unpacked
    needs: Dict[str, Any]


def engine_id(root: str) -> str:
    """Ends the name of every directory the engine makes in /dev/shm, so that nothing of another node is ever removed."""
    return hashlib.sha256(os.path.realpath(os.path.join(root, "engine")).encode()).hexdigest()[:12]


def variables(cfg: Dict[str, Any]) -> Dict[str, str]:
    """What the engine's programs are told. No thread counts: they can change the results, so they are the engine's business."""
    root, rows, ports = cfg["root"], cfg["rows"], cfg["ports"]
    return {
        **cfg["telemetry_env"],
        "TRUEOPEN_ENGINE_WEIGHTS": f"{root}/weights", "TRUEOPEN_ENGINE_REGISTRY": f"{root}/registry", "TRUEOPEN_ENGINE_ENTRIES": ",".join(r["registry_entry"] for r in rows),
        "TRUEOPEN_ENGINE_CHAIN_MODEL_IDS": ",".join("0x" + r["chain_model_id"] for r in rows), "TRUEOPEN_ENGINE_LISTEN": f"127.0.0.1:{ports['engine']}",
        "TRUEOPEN_ENGINE_AUX_LISTEN": f"127.0.0.1:{ports['engine_aux']}", "TRUEOPEN_ENGINE_ID": engine_id(root),
        "TRUEOPEN_ENGINE_SECRETS": f"{root}/secrets", "TRUEOPEN_ENGINE_DATA": f"{root}/data/engine", "TRUEOPEN_ENGINE_CHAIN_REST": cfg["net"]["rest_endpoint"],
        "CUDA_VISIBLE_DEVICES": str(cfg["gpu"]), "HOME": f"{root}/data/engine"}


def _folders(cfg: Dict[str, Any]) -> Tuple[str, str, str]:
    root = cfg["root"]
    return os.path.join(root, "engine"), os.path.join(root, "engine.previous"), os.path.join(root, "engine.unpacking")


def fetch_package(cfg: Dict[str, Any]) -> Archive:
    """The package on disk, checked, and what it asks of the machine. Nothing is fetched if it is already unpacked."""
    package, (here, before, _) = cfg["engine_package"], _folders(cfg)
    for folder in (here, before):
        there = fetch.unpacked(folder, package["sha256"])
        if there is not None:
            return Archive("", there)
    archive = os.path.join(cfg["root"], "cache", "engine.tar.gz")
    fetch.fetch_or_copy(package, archive, f"engine {cfg['engine']} {package['version']}")
    return Archive(archive, fetch.declaration_of(archive))


def install(cfg: Dict[str, Any], archive: Archive, journal: Journal) -> None:
    """Always the same directory: an engine may keep the material of open orders under a name made from it.
    An interrupted bin/install continues there. Another version is set aside until the new one has been tried."""
    (here, before, aside), want = _folders(cfg), cfg["engine_package"]["sha256"]
    for folder in (here, before, aside):
        journal.add("tree", path=folder)
    journal.add("shm", id=engine_id(cfg["root"]), user=cfg["user"])
    if fetch.mark(here, ".installed") == want:
        say("The engine is installed.", "The engine is installed.", "✓")
        return
    if fetch.mark(here, ".package") != want:
        back = fetch.mark(before, ".installed") == want
        shutil.rmtree(aside, ignore_errors=True)
        if back:
            os.rename(before, aside)
        if fetch.mark(here, ".installed"):
            shutil.rmtree(before, ignore_errors=True)
            os.rename(here, before)
        shutil.rmtree(here, ignore_errors=True)
        if back:
            os.rename(aside, here)
            say("Back to the engine version that was installed before.", "Back to the engine version that was installed before.", "✓")
            return
        fetch.unpack(archive.path, aside)
        for part in PARTS:
            if not os.access(os.path.join(aside, part), os.X_OK):
                raise Refused(f"The engine package has no executable {part}.", f"The engine package has no executable {part}.")
        pathlib.Path(aside, ".package").write_text(want)
        os.rename(aside, here)
    cache = os.path.join(cfg["root"], "cache", "engine")
    os.makedirs(cache, mode=0o755, exist_ok=True)
    say("Installing the engine; its own progress follows. If it is interrupted, run this again and it continues.", "Installing the engine; its own progress follows. If it is interrupted, run this again and it continues.")
    env = {**os.environ, **variables(cfg), "HOME": cache, "TRUEOPEN_ENGINE_CACHE": cache}
    code = subprocess.run([os.path.join(here, "bin", "install"), here], env=env, stdin=subprocess.DEVNULL).returncode
    if code != 0:
        again_zh, again_en = ("Running it again does not help; settle what it says above first", "Running it again does not help; settle what it says above first") if code in FINAL_EXITS else ("It can simply be run again", "It can simply be run again")
        raise Refused(f"The engine's installation failed (exit code {code}). {again_en}.", f"The engine's installation failed (exit code {code}). {again_en}.")
    pathlib.Path(here, ".installed").write_text(want)
    if archive.path and os.path.exists(archive.path):
        os.unlink(archive.path)
    say("Engine installed.", "Engine installed.", "✓")


def drop_previous(cfg: Dict[str, Any]) -> None:
    if tested(cfg):
        shutil.rmtree(_folders(cfg)[1], ignore_errors=True)


# ---------------------------------------------------------------- the self-test
def _state(cfg: Dict[str, Any]) -> Tuple[str, str]:
    """(file that keeps the result, what the result is valid for)."""
    what = [cfg["engine_package"]["sha256"], cfg["gpu"], [[r["registry_sha256"], r["registry_entry"], r["chain_model_id"]] for r in cfg["rows"]], cfg.get("card", "")]
    return os.path.join(cfg["root"], "state", "selftest"), hashlib.sha256(json.dumps(what).encode()).hexdigest()


def tested(cfg: Dict[str, Any]) -> bool:
    path, what = _state(cfg)
    try:
        return pathlib.Path(path).read_text().strip() == what
    except OSError:
        return False


def _cases(cfg: Dict[str, Any], maker: Dict[str, Any], user: pwd.struct_passwd) -> List[Dict[str, Any]]:
    """The fixed inputs of the package, if it has any, laid out for the engine. Their addresses are relative to the registry."""
    test = maker["data"]["self_test"]
    names = {r["model"] for r in cfg["rows"]}
    cases = [c for c in (test or {}).get("cases", []) if c["variant"] in names]
    if not cases:
        return []
    base = maker["base"] or REGISTRY
    folder = os.path.join(cfg["root"], "data", "selftest")
    shutil.rmtree(folder, ignore_errors=True)
    os.makedirs(folder)
    listing = []
    entries = {r["model"]: r["registry_entry"] for r in cfg["rows"]}
    for case in cases:
        files = []
        for pin in [case["request"], *case["inputs"]]:
            name = pin["sha256"] + os.path.splitext(pin["path"])[1]
            pathlib.Path(folder, name).write_bytes(fetch.small({"url": base.rstrip("/") + "/" + pin["path"], "sha256": pin["sha256"]}, pin["path"], 64 << 20))
            files.append(name)
        listing.append({"id": case["id"], "entry": entries[case["variant"]], "request": files[0], "inputs": files[1:]})
    pathlib.Path(folder, "cases.json").write_text(json.dumps({"format": 1, "cases": listing}, indent=1))
    for item in [folder] + [os.path.join(folder, n) for n in os.listdir(folder)]:
        os.chown(item, user.pw_uid, user.pw_gid)
    return cases


def judge(cases: List[Dict[str, Any]], report: Any) -> List[str]:
    """The package's own pass marks against what the engine measured. Returns what is wrong."""
    measured = {c.get("id"): c.get("measures", {}) for c in report.get("cases", []) if isinstance(c, dict)} if isinstance(report, dict) else {}
    wrong = []
    for case in cases:
        for mark in case["pass_if"]:
            value = measured.get(case["id"], {}).get(mark["measure"])
            if type(value) not in (int, float) or not OPS[mark["op"]](value, mark["value"]):
                wrong.append(f"{case['id']}: {mark['measure']} = {value}, wanted {mark['op']} {mark['value']}")
    return wrong


def selftest(cfg: Dict[str, Any], maker: Dict[str, Any]) -> bool:
    """bin/selftest as the service user, with the variables of bin/start. Only exit code 0 counts as passed."""
    if tested(cfg):
        say("The self-test passed before with this engine, model and card.", "The self-test passed before with this engine, model and card.", "✓")
        return True
    user = pwd.getpwnam(cfg["user"])
    cases = _cases(cfg, maker, user)
    env = {**BASE_ENV, **variables(cfg)}
    if cases:
        env["TRUEOPEN_ENGINE_SELFTEST"] = os.path.join(cfg["root"], "data", "selftest")
    last = ""
    child = subprocess.Popen([os.path.join(cfg["root"], "engine", "bin", "selftest")], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, errors="replace", cwd=cfg["root"],
                             env=env, user=user.pw_uid, group=user.pw_gid, extra_groups=[])
    try:
        for line in child.stdout or ():
            sys.stdout.write("   " + line)
            sys.stdout.flush()
            last = line.strip() or last
        code = child.wait()
        child.stdout.close()  # type: ignore[union-attr]
    except BaseException:
        child.terminate()
        child.wait()
        raise
    wrong: List[str] = []
    if code == 0 and cases:
        try:
            wrong = judge(cases, json.loads(last))
        except ValueError:
            wrong = ["no JSON report on the last line"]
    if code == 0 and not wrong:
        path, what = _state(cfg)
        pathlib.Path(path).write_text(what + "\n")
        say("The self-test passed.", "The self-test passed.", "✓")
        return True
    why: Dict[int, Tuple[str, str]] = {
        0: ("The results miss the marks of the package: " + "; ".join(wrong), "The results miss the marks of the package: " + "; ".join(wrong)),
        2: ("this machine, the engine or a model file is not the registered one", "this machine, the engine or a model file is not the registered one"),
        3: ("the settings are wrong, or the engine is not installed", "the settings are wrong, or the engine is not installed"),
        NOT_COMPARED: ("this machine agrees with itself, but the engine package holds no reference to compare with, which is not a pass; TrueOpen has to publish one that does", "this machine agrees with itself, but the engine package holds no reference to compare with, which is not a pass; TrueOpen has to publish one that does")}
    zh, en = why.get(code, ("it failed; see its output above", "it failed; see its output above"))
    say(f"The self-test did not pass (exit code {code}): {en}.", f"The self-test did not pass (exit code {code}): {en}.", "✗")
    return False


def remove_shared_memory(identity: str, user: str, base: str = "/dev/shm") -> List[str]:
    """Removes what this node's engine kept in memory: directories trueopen-...-<id> that belong to the service user."""
    gone: List[str] = []
    try:
        uid: Optional[int] = pwd.getpwnam(user).pw_uid
    except KeyError:
        return gone
    for path in pathlib.Path(base).glob(f"trueopen-*-{identity}"):
        info = os.lstat(path)
        if stat.S_ISDIR(info.st_mode) and info.st_uid == uid:
            shutil.rmtree(path, ignore_errors=True)
            gone.append(str(path))
    return gone
