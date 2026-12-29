"""Model packages: one JSON file per model says everything about it.

The format is that of the public model registry (packages/README.md there).
This module reads the files and lays them out as rows (card x model) for the
checks and the install. It knows no model, no engine and no medium: a new model
is a new file, not a change here.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import pathlib
import re
import struct
import urllib.request
from fnmatch import fnmatchcase
from typing import Any, Dict, List, Optional, Tuple

from . import fetch
from .ui import Refused

FORMAT = 1
REGISTRY = "https://raw.githubusercontent.com/TrueOpen/public-model-registry/main"
MAX_BYTES = 4 << 20
_SLUG = re.compile(r"[a-z0-9]+([._-][a-z0-9]+)*")
_HEX64 = re.compile(r"[0-9a-f]{64}")
# Exact mirror of cortexd internal/modelmanifest/tokenizer.go (hfRepoIDPattern, hfRevisionPattern).
_HF_REPO_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$")
_HF_REVISION = re.compile(r"^[0-9a-f]{40}$")
_SHA256_DIGEST = re.compile(r"^sha256:([0-9a-f]{64})$")
# What the checker of the registry asks for in every state; without them nothing can be decided.
_NEEDED = ("id", "label", "lifecycle", "components", "engine", "needs", "variants", "cards", "support", "privacy")
STATES = ("draft", "testnet", "open", "retired")
OPS = {"eq": lambda a, b: a == b, "le": lambda a, b: a <= b, "ge": lambda a, b: a >= b}


def safe_path(name: str) -> str:
    """A path of a package or a registration, which must stay inside the folder it is meant for."""
    if not name or name.startswith("/") or "\\" in name or "\0" in name or any(p in ("", ".", "..") for p in name.split("/")):
        raise Refused(f"Unsafe file path: {name!r}", f"Unsafe file path: {name!r}")
    return name


def parse(name: str, raw: bytes) -> Dict[str, Any]:
    """One package, or Refused. It checks only what this program relies on; the registry's checker does the rest."""
    try:
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or "format" not in data:
            raise ValueError("no format")
    except ValueError:
        raise Refused(f"{name} is not a model package.", f"{name} is not a model package.") from None
    if type(data["format"]) is not int or data["format"] != FORMAT:
        raise Refused(f"{name} has format {data['format']!r}; this installer knows only {FORMAT}. Update the installer.",
                      f"{name} has format {data['format']!r}; this installer knows only {FORMAT}. Update the installer.")
    try:
        missing = [key for key in _NEEDED if data.get(key) is None]
        if missing:
            raise ValueError("no " + ", ".join(missing))
        if data["lifecycle"]["state"] not in STATES:
            raise ValueError(f"state {data['lifecycle']['state']!r}")
        for item in [data, *data["variants"], *data["cards"], *data["components"]]:
            if not _SLUG.fullmatch(item["id"]):
                raise ValueError(f"id {item['id']!r}")
        for component in data["components"]:
            for extra in component["extra_files"]:
                safe_path(extra["path"])
            if component["path_prefix"]:
                safe_path(component["path_prefix"].rstrip("/"))
        variants, cards = {v["id"] for v in data["variants"]}, {c["id"] for c in data["cards"]}
        for row in data["support"]:
            if row["variant"] not in variants or row["card"] is not None and row["card"] not in cards:
                raise ValueError("a support row names an unknown variant or card")
            for key in ("chain_model_id", "manifest_sha256", "registry_sha256", "env_class_id"):
                if row[key] is not None and not _HEX64.fullmatch(row[key]):
                    raise ValueError(key)
            for key in ("registry_url", "manifest_url"):
                if row[key] is not None and not fetch.is_remote(row[key], key):
                    raise ValueError(f"{key} is not an https address")
            for key in ("network", "onboarding", "registered", "calibrated", "profile_version", "registry_entry", "registry_url", "min_price_bid",
                        "cpu_model", "ask_first_reason", "free_vram_mib"):
                row[key]
        for engine in data["engine"]["packages"] or []:
            if not _HEX64.fullmatch(engine["sha256"]):
                raise ValueError("engine package sha256")
            for key in ("version", "url", "published_on", "env_class_ids", "chain_model_ids", "withdrawn"):
                engine[key]
        for key in ("driver_min", "ram_gb", "disk_gb", "arch"):
            data["needs"][key]
        data["engine"]["name"], data["engine"]["connection"], data["privacy"]["telemetry_env"], data["engine"]["on_withdrawal"]
        for case in (data["self_test"] or {}).get("cases", []):
            safe_path(case["request"]["path"])
            for pin in case["inputs"]:
                safe_path(pin["path"])
            if case["variant"] not in variants or not case["pass_if"]:
                raise ValueError(f"self-test case {case['id']!r}")
            for mark in case["pass_if"]:
                if mark["op"] not in OPS or type(mark["value"]) not in (int, float):
                    raise ValueError(f"pass mark {mark['measure']!r} {mark['op']!r} {mark['value']!r}")
        for item in licences(data):
            item["status"], item["terms"], item["sources"]
    except (KeyError, TypeError, ValueError, AttributeError) as err:
        raise Refused(f"{name} is incomplete or malformed: {err}", f"{name} is incomplete or malformed: {err}") from None
    return data


def licences(data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every licence of a package with what it covers, equal ones once."""
    out: List[Dict[str, Any]] = []
    for covers, licence in [(c["id"], c["licence"]) for c in data["components"]] + [(e["covers"], e["licence"]) for e in data["engine"]["licences"]]:
        for known in out:
            if all(known[k] == licence[k] for k in ("name", "text_url", "status", "terms")):
                known["covers"].append(covers)
                break
        else:
            out.append({**{k: licence[k] for k in ("name", "text_url", "status", "terms", "sources")}, "covers": [covers]})
    return out


def licence_mark(data: Dict[str, Any]) -> str:
    """Changes when any licence of the package does, so that an owner is asked again."""
    return hashlib.sha256(json.dumps(licences(data), sort_keys=True).encode()).hexdigest()


def manifest_hash(raw: bytes) -> str:
    """The hash of a manifest as the chain keeps it. Fail-closed on unknown version or mismatched runtime_class."""
    try:
        doc = json.loads(raw)
    except (UnicodeDecodeError, ValueError) as err:
        raise ValueError(f"manifest is not valid JSON: {err}") from None
    if not isinstance(doc, dict):
        raise ValueError("manifest must be a JSON object")
    version = doc.get("manifest_version")
    reqs = doc.get("runtime_requirements")
    if reqs is not None and not isinstance(reqs, dict):
        raise ValueError("manifest runtime_requirements must be an object")
    runtime_class = reqs.get("runtime_class") if isinstance(reqs, dict) else None
    if type(version) is int and version == 1:
        if runtime_class not in (None, "DIFFUSION_STEP_SAMPLE_V1"):
            raise ValueError(f"unsupported runtime_class {runtime_class!r} for manifest_version 1")
        domain = b"TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1"
    elif type(version) is int and version == 4:
        if runtime_class not in (None, "CAUSAL_LM_PREFILL_LOGPROBS_V1"):
            raise ValueError(f"unsupported runtime_class {runtime_class!r} for manifest_version 4")
        domain = b"TRUEOPEN_MODEL_MANIFEST_V4"
    else:
        raise ValueError(f"unsupported manifest_version: {version!r}")
    return hashlib.sha256(b"TRUEOPEN_FRAME_V1" + struct.pack(">I", len(domain)) + domain + struct.pack(">Q", len(raw)) + raw).hexdigest()


class Catalog:
    """The packages at hand. `table` has the rows the checks use; `refused` what could not be read, and why."""

    def __init__(self) -> None:
        self.table: Dict[str, Any] = {"cards": [], "models": [], "support": [], "packages": {}, "refused": []}

    def add(self, name: str, raw: bytes, base: str = "") -> None:
        """A file that cannot be used is noted, not fatal: it must not block the other models."""
        try:
            self._add(name, parse(name, raw), base)
        except Refused as err:
            self.table["refused"].append({"file": name, "zh": err.zh, "en": err.en})

    def _add(self, name: str, data: Dict[str, Any], base: str) -> None:
        table = self.table
        cards = {c["id"]: c for c in table["cards"]}
        if data["id"] in table["packages"] or {v["id"] for v in data["variants"]} & {m["id"] for m in table["models"]}:
            raise Refused(f"{name}: another file already has a model of this name.", f"{name}: another file already has a model of this name.")
        for card in data["cards"]:
            if card["id"] in cards and (cards[card["id"]]["gpu_name"], cards[card["id"]]["vram_mib"]) != (card["gpu_name"], card["vram_mib"]):
                raise Refused(f"{name}: card {card['id']} is described differently in another file.", f"{name}: card {card['id']} is described differently in another file.")
        table["packages"][data["id"]] = {"data": data, "base": base}
        table["cards"] += [c for c in data["cards"] if c["id"] not in cards]
        for v in data["variants"]:
            # Labels are English in the registry; model names read the same in both languages.
            table["models"].append({"id": v["id"], "package": data["id"], "state": data["lifecycle"]["state"], "label": {"zh": v["label"], "en": v["label"]},
                                    "profile_kind": v["profile_kind"], "max_opening_bytes": v["max_opening_bytes"], "needs": data["needs"]})
        newest: Dict[Tuple[Any, ...], int] = {}
        for r in data["support"]:
            key = (r["card"], r["variant"], r["network"], r["cpu_model"])
            newest[key] = max(newest.get(key, 0), r["profile_version"] or 0)
        for r in data["support"]:
            # Rows that differ only in the profile version: the highest is the current one.
            if r["profile_version"] == newest[(r["card"], r["variant"], r["network"], r["cpu_model"])]:
                table["support"].append({"model": r["variant"], "package": data["id"], **{k: v for k, v in r.items() if k != "variant"}})


def load(folder: str = "", sources: Optional[List[Dict[str, str]]] = None) -> Dict[str, Any]:
    """The packages of a folder, or those named by address and SHA-256."""
    catalog = Catalog()
    if folder:
        path = pathlib.Path(folder)
        if not path.is_dir():
            raise Refused(f"--packages is not a folder: {folder}", f"--packages is not a folder: {folder}")
        for file in sorted(path.glob("*.json")):
            catalog.add(file.name, file.read_bytes(), str(path.absolute().parent))
    for source in [] if folder else sources or []:
        name = source.get("url", "").rsplit("/", 1)[-1]
        try:
            catalog.add(name, fetch.small(source, name, MAX_BYTES))
        except Refused as err:
            catalog.table["refused"].append({"file": name, "zh": err.zh, "en": err.en})
    if not catalog.table["packages"] and not catalog.table["refused"]:
        raise Refused("No model package given. Name them in the network file (packages, with url and sha256), or give a folder of them with --packages.",
                      "No model package given. Name them in the network file (packages, with url and sha256), or give a folder of them with --packages.")
    return catalog.table


def current(package: str) -> Optional[Dict[str, Any]]:
    """The package as the public registry has it now, or None. It is not pinned by a hash, so nothing is installed from it."""
    try:
        with urllib.request.urlopen(urllib.request.Request(f"{REGISTRY}/packages/{package}.json", headers=fetch.AGENT), timeout=5) as resp:
            data = parse(package, resp.read(MAX_BYTES))
        return data if data["id"] == package else None
    except (OSError, ValueError, Refused, http.client.HTTPException):
        return None


def engine_package(table: Dict[str, Any], row: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], str, str]:
    """The newest engine package made for this row that is not withdrawn; without one, why (Chinese, English)."""
    engine = table["packages"][row["package"]]["data"]["engine"]
    key, value = ("env_class_ids", row["env_class_id"]) if row["env_class_id"] else ("chain_model_ids", row["chain_model_id"])
    made = [p for p in engine["packages"] or [] if value in (p[key] or [])]
    good = [p for p in made if p["withdrawn"] is None]
    if good:
        # The list is in order of publication; for the same day the later entry is the newer one.
        return max(enumerate(good), key=lambda item: (item[1]["published_on"], item[0]))[1], "", ""
    if made:
        last = made[-1]
        return None, (f"Engine package {last['version']} was withdrawn on {last['withdrawn']['on']}: {last['withdrawn']['reason']}. No other version can be used."), (
            f"Engine package {last['version']} was withdrawn on {last['withdrawn']['on']}: {last['withdrawn']['reason']}. No other version can be used.")
    return None, "No engine package for this model is published yet, so nobody can install it now.", "No engine package for this model is published yet, so nobody can install it now."


def weight_items(table: Dict[str, Any], row: Dict[str, Any], entry: Dict[str, Any]) -> List[fetch.Item]:
    """The files the registration pins (path, size, hash) and the extra ones of the package, each with its repository."""
    if "weights" in entry:
        rows = [(w["file"], w["bytes"], w["sha256"]) for w in entry["weights"].values()]
    else:
        rows = [(path, size, sha) for path, (size, sha) in entry["files"].items()]
    components, items = table["packages"][row["package"]]["data"]["components"], []
    for path, size, sha in rows:
        owners = [c for c in components if any(fnmatchcase(path, p) for p in c["registered_files"])]
        if len(owners) != 1:
            raise Refused(f"The package names no single source for the registered file {path}.", f"The package names no single source for the registered file {path}.")
        c = owners[0]
        items.append(fetch.Item(c["repo"], c["revision"], c["path_prefix"] + path, safe_path(path), size, sha))
    for c in components:
        for extra in c["extra_files"]:
            items.append(fetch.Item(c["repo"], c["revision"], c["path_prefix"] + extra["path"], "extra/" + c["repo"].split("/")[1] + "/" + extra["path"], None, extra["sha256"]))
    return items


def hf_snapshot_prefix(repo_id: str, revision: str, repo_type: Optional[str] = None) -> Tuple[str, str]:
    """Validates HF repo_id/revision identically to cortexd tokenizer.go and returns (hf-hub/models--..., revision)."""
    if not isinstance(repo_id, str) or not _HF_REPO_ID.fullmatch(repo_id) or ".." in repo_id:
        raise Refused(f"Unsafe or malformed manifest source.repo_id: {repo_id!r}", f"Unsafe or malformed manifest source.repo_id: {repo_id!r}")
    if not isinstance(revision, str) or not _HF_REVISION.fullmatch(revision):
        raise Refused(f"Unsafe or malformed manifest source.revision: {revision!r}", f"Unsafe or malformed manifest source.revision: {revision!r}")
    if repo_type not in (None, "", "model"):
        raise Refused(f"Unsupported manifest source.repo_type: {repo_type!r}", f"Unsupported manifest source.repo_type: {repo_type!r}")
    return "hf-hub/models--" + repo_id.replace("/", "--"), revision


def manifest_weight_items(table: Dict[str, Any], row: Dict[str, Any], manifest: Dict[str, Any]) -> Tuple[List[fetch.Item], Dict[str, str]]:
    """Pure-manifest files laid out in standard HF hub cache structure so cortexd and the engine share one verified snapshot."""
    if not isinstance(manifest, dict):
        raise Refused("Manifest must be a JSON object.", "Manifest must be a JSON object.")
    source = manifest.get("source")
    if not isinstance(source, dict):
        raise Refused("Manifest lacks source metadata.", "Manifest lacks source metadata.")
    repo_id, revision = source.get("repo_id"), source.get("revision")
    model_root, revision = hf_snapshot_prefix(repo_id, revision, source.get("repo_type"))  # type: ignore[arg-type]
    files = (manifest.get("artifacts") or {}).get("files") if isinstance(manifest.get("artifacts"), dict) else None
    if not isinstance(files, list) or not files:
        raise Refused("Manifest lists no artifacts.files.", "Manifest lists no artifacts.files.")
    components = table["packages"][row["package"]]["data"]["components"]
    items: List[fetch.Item] = []
    for entry in files:
        if not isinstance(entry, dict):
            raise Refused("Malformed entry in manifest artifacts.files.", "Malformed entry in manifest artifacts.files.")
        rel = safe_path(str(entry.get("path") or ""))
        size = entry.get("size_bytes")
        if type(size) is not int or size < 0:
            raise Refused(f"Invalid size_bytes for manifest file {rel!r}.", f"Invalid size_bytes for manifest file {rel!r}.")
        match = _SHA256_DIGEST.fullmatch(str(entry.get("digest") or ""))
        if not match:
            raise Refused(f"Invalid sha256 digest for manifest file {rel!r}.", f"Invalid sha256 digest for manifest file {rel!r}.")
        owners = [c for c in components if any(fnmatchcase(rel, p) for p in c["registered_files"])]
        if len(owners) != 1:
            raise Refused(f"The package names no single source for the manifest file {rel}.", f"The package names no single source for the manifest file {rel}.")
        c = owners[0]
        if c["repo"] != repo_id or c["revision"] != revision:
            raise Refused(f"Component source {c['repo']}@{c['revision']} disagrees with manifest source {repo_id}@{revision}.",
                          f"Component source {c['repo']}@{c['revision']} disagrees with manifest source {repo_id}@{revision}.")
        items.append(fetch.Item(repo_id, revision, c["path_prefix"] + rel, f"{model_root}/snapshots/{revision}/{rel}", size, match.group(1)))
    for c in components:
        for extra in c["extra_files"]:
            items.append(fetch.Item(c["repo"], c["revision"], c["path_prefix"] + extra["path"], "extra/" + c["repo"].split("/")[1] + "/" + safe_path(extra["path"]), None, extra["sha256"]))
    return items, {"model_root": model_root, "revision": revision, "repo_id": repo_id}


def write_hf_ref(weights_dir: str, model_root: str, revision: str) -> None:
    """Writes refs/main -> <revision> inside the HF hub cache while refusing symlinks."""
    if not _HF_REVISION.fullmatch(revision):
        raise Refused(f"Invalid revision: {revision!r}", f"Invalid revision: {revision!r}")
    ref_rel = f"{model_root}/refs/main"
    ref_path = fetch.assert_no_symlinks(weights_dir, ref_rel)
    os.makedirs(os.path.dirname(ref_path), exist_ok=True)
    tmp_path = fetch.assert_no_symlinks(weights_dir, ref_rel + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, flags, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(revision + "\n")
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    os.replace(tmp_path, ref_path)


def registered_card(registry: Dict[str, Any]) -> Tuple[Optional[int], Optional[List[int]]]:
    """(exact card memory in MiB, range) as registered; None where the registration does not say."""
    env = registry.get("env_class", {})
    span = (env.get("hardware") or {}).get("total_vram_mib_range")
    # memory_total_mib is nvidia-smi's number and is compared as it is. Other registrations record what the
    # framework saw (total_memory_mib), which is always less, so that one says nothing about nvidia-smi's.
    exact = (env.get("gpu") or {}).get("memory_total_mib")
    return exact if type(exact) is int else None, span if isinstance(span, list) and len(span) == 2 else None


def save(table: Dict[str, Any], package: str, folder: str) -> None:
    """Keeps the package an install used, for the later checks of that node."""
    os.makedirs(folder, exist_ok=True)
    for old in pathlib.Path(folder).glob("*.json"):
        old.unlink()
    pathlib.Path(folder, package + ".json").write_text(json.dumps(table["packages"][package]["data"], ensure_ascii=False, indent=1) + "\n")
