"""The pre-launch check: each row is pass, warn or fail, with how to fix it.

A fail stops the install or the start. The aim is to find here what would
otherwise show up as a refused order or a slashed bond.
"""
from __future__ import annotations

import ipaddress
import json
import os
import pathlib
import platform
import secrets
import socket
import stat
import threading
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List, Optional

from . import connection, fetch, hostinfo, packages, relay, table as tables
from .chain import Chain, ChainError, host_port
from .ui import Refused, text

PASS, WARN, FAIL = "pass", "warn", "fail"

# Limits this check chose. Only NODE_LAG_BLOCKS comes from operation (nodes
# more than 20 blocks behind led to late submissions); the others are planning
# values, set well away from what working nodes showed (25-35 ms to the nodes).
FSYNC_WARN_MS, FSYNC_FAIL_MS = 20.0, 200.0
RTT_WARN_MS, RTT_FAIL_MS = 150.0, 500.0
CLOCK_WARN_S, CLOCK_FAIL_S = 2.0, 10.0
BLOCK_AGE_WARN_S, BLOCK_AGE_FAIL_S = 10.0, 60.0
NODE_LAG_BLOCKS = 20
MIN_CPUS = 4
# cortexd takes no new orders when less than 20 GiB would stay free (audit_material.min_free_disk_bytes).
RUNNING_DISK_GB = 25
SHM_WARN_GB = 8
ENGINE_LOOK_BYTES = 64 << 20


@dataclass
class Row:
    level: str
    name: str
    zh: str
    en: str
    fix_zh: str = ""
    fix_en: str = ""


@dataclass
class Target:
    """What the machine is checked for. models empty: whatever the card can run."""
    table: Dict[str, Any]
    root: str
    models: List[str]
    net: Optional[Dict[str, Any]] = None
    gpu_index: int = 0
    accept_ask_first: bool = False
    accept_licences: bool = False
    installing: bool = False  # an install decides anew what may be installed; the other checks look at what is there
    folder: str = ""  # where the packages were read from, if not by address and hash
    public_host: str = ""
    public_port: int = 18463
    proven_port: bool = False
    ports: tuple = ()
    installed: bool = False
    engine_needs: Dict[str, Any] = field(default_factory=dict)  # engine.json of the package; read by check_engine
    relay: Optional[Dict[str, Any]] = None


def choose_models(target: Target, rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [r for r in rows if not target.models or r["model"] in target.models]


def check_system(t: Target) -> List[Row]:
    out = []
    # cortexd is built for x86_64; a package may still say that its engine is not.
    archs = {tables.model(t.table, m)["needs"]["arch"] for m in t.models} | {"x86_64"}
    if platform.system() != "Linux" or platform.machine() != "x86_64" or len(archs) > 1:
        out.append(Row(FAIL, "system", f"This is {platform.system()} {platform.machine()}; only Linux x86_64 is supported.",
                       f"This is {platform.system()} {platform.machine()}; only Linux x86_64 is supported.",
                       "Use a Linux x86_64 machine.", "Use a Linux x86_64 machine."))
    else:
        out.append(Row(PASS, "system", "Linux x86_64", "Linux x86_64"))
    if os.geteuid() != 0:
        out.append(Row(FAIL, "root", "Not root: cannot mount the RAM disk or write services.", "Not root: cannot mount the RAM disk or write services.",
                       "Run again with sudo.", "Run again with sudo."))
    elif t.installed and hostinfo.mount_type(os.path.join(t.root, "ram")) == "ramfs":
        out.append(Row(PASS, "ramfs", "The RAM disk is mounted.", "The RAM disk is mounted."))
    elif hostinfo.can_mount_ramfs():
        out.append(Row(PASS, "ramfs", "A ramfs RAM disk can be mounted.", "A ramfs RAM disk can be mounted."))
    else:
        out.append(Row(FAIL, "ramfs", "This machine does not allow mounting ramfs. The node must keep audit material keys on ramfs and refuses to start without it.",
                       "This machine does not allow mounting ramfs. The node must keep audit material keys on ramfs and refuses to start without it.",
                       "A plain container will not do: use a virtual machine, or a container allowed to mount (--cap-add SYS_ADMIN, and on Ubuntu hosts also --security-opt apparmor=unconfined).",
                       "A plain container will not do: use a virtual machine, or a container allowed to mount (--cap-add SYS_ADMIN, and on Ubuntu hosts also --security-opt apparmor=unconfined)."))
    return out


def check_gpu(t: Target) -> List[Row]:
    out: List[Row] = []
    found = hostinfo.gpus()
    if not found:
        return [Row(FAIL, "gpu", "No NVIDIA GPU detected (nvidia-smi is missing, failed, or lists none).",
                    "No NVIDIA GPU detected (nvidia-smi is missing, failed, or lists none).",
                    "Check that the machine has a GPU and a driver; start a container with --gpus all.",
                    "Check that the machine has a GPU and a driver; start a container with --gpus all.")]
    gpu = next((g for g in found if g["index"] == t.gpu_index), None)
    if gpu is None:
        return [Row(FAIL, "gpu", f"There is no GPU with index {t.gpu_index}.", f"There is no GPU with index {t.gpu_index}.",
                    "Pass an existing index with --gpu.", "Pass an existing index with --gpu.")]
    if len(found) > 1:
        only = t.engine_needs.get("one_card_visible")
        out.append(Row(FAIL, "gpu-count", f"{len(found)} cards are visible; the registration of this engine is for a machine that sees exactly one.",
                       f"{len(found)} cards are visible; the registration of this engine is for a machine that sees exactly one.",
                       "Use a virtual machine or container with one card; CUDA_VISIBLE_DEVICES does not help.", "Use a virtual machine or container with one card; CUDA_VISIBLE_DEVICES does not help.") if only else
                   Row(WARN, "gpu-count", f"{len(found)} GPUs; only index {t.gpu_index} is checked and used.",
                       f"{len(found)} GPUs; only index {t.gpu_index} is checked and used.",
                       "One node per GPU; install the others with another --root and --gpu.",
                       "One node per GPU; install the others with another --root and --gpu."))
    label = f"{gpu['name']}, {gpu['vram_mib']} MiB"
    for r in t.table["refused"]:
        out.append(Row(WARN, "package", r["zh"], r["en"]))
    card = tables.card_for(t.table, gpu["name"], gpu["vram_mib"])
    chain_id = (t.net or {}).get("chain_id")
    rows = choose_models(t, tables.rows_for(t.table, card, chain_id))
    if not rows:
        out.append(Row(FAIL, "gpu-support", f"Unsupported: {label} has not been calibrated and registered for {'the chosen models' if t.models else 'any model'}. Orders would be refused, or honest results could fail their check.",
                       f"Unsupported: {label} has not been calibrated and registered for {'the chosen models' if t.models else 'any model'}. Orders would be refused, or honest results could fail their check.",
                       "See ./node.sh models for supported cards and models. The name must match exactly; Workstation and Max-Q editions do not count.",
                       "See ./node.sh models for supported cards and models. The name must match exactly; Workstation and Max-Q editions do not count."))
        return out
    cpu = hostinfo.cpu_model()
    fit = [r for r in rows if tables.cpu_ok(r, cpu)]
    for model_id in sorted({r["model"] for r in rows}):
        mine = [r for r in fit if r["model"] == model_id]
        spec = tables.model(t.table, model_id)
        level = PASS if mine else (FAIL if t.models else WARN)
        if mine:
            out.append(Row(level, "gpu-support", f"{label} is supported: {spec['label']['en']}", f"{label} is supported: {spec['label']['en']}"))
        else:
            want = ", ".join(sorted({r["cpu_model"] for r in rows if r["model"] == model_id}))
            out.append(Row(level, "cpu-model", f"{spec['label']['en']}: the registration is bound to CPU {want}; this machine has {cpu or 'an unknown one'}, so an honest result may fail its check.",
                           f"{spec['label']['en']}: the registration is bound to CPU {want}; this machine has {cpu or 'an unknown one'}, so an honest result may fail its check.",
                           "Use a registered CPU, or run another model.", "Use a registered CPU, or run another model."))
    for r in fit:
        out += check_permission(t, r)
    for r in fit:
        out += check_registered_card(t, r, gpu)
    chosen = [tables.model(t.table, r["model"]) for r in fit]
    drivers = [m["needs"]["driver_min"] for m in chosen if m["needs"]["driver_min"]]
    memory = [r["free_vram_mib"] for r in fit if r["free_vram_mib"]]
    if chosen and (len(drivers) < len(chosen) or len(memory) < len(fit)):
        out.append(Row(WARN, "needs-unknown", "The package does not say which driver or how much free GPU memory it needs; that was not checked.", "The package does not say which driver or how much free GPU memory it needs; that was not checked."))
    if drivers:
        need = (max if t.models else min)(drivers, key=hostinfo.version_tuple)
        ok = hostinfo.version_tuple(gpu["driver"]) >= hostinfo.version_tuple(need)
        out.append(Row(PASS if ok else FAIL, "driver", f"Driver {gpu['driver']} (CUDA {gpu.get('cuda') or '?'}), needs >= {need}",
                       f"Driver {gpu['driver']} (CUDA {gpu.get('cuda') or '?'}), needs >= {need}",
                       "" if ok else "Upgrade the NVIDIA driver and reboot.", "" if ok else "Upgrade the NVIDIA driver and reboot."))
    if memory:
        want = (max if t.models else min)(memory)
        if t.installed and gpu["free_mib"] < want:
            out.append(Row(WARN, "vram", f"{gpu['free_mib']} MiB of GPU memory free, below {want} MiB; normal while the engine is running.",
                           f"{gpu['free_mib']} MiB of GPU memory free, below {want} MiB; normal while the engine is running.",
                           "If the engine is not running, find what holds the memory with nvidia-smi and stop it.", "If the engine is not running, find what holds the memory with nvidia-smi and stop it."))
        else:
            ok = gpu["free_mib"] >= want
            out.append(Row(PASS if ok else FAIL, "vram", f"{gpu['free_mib']} MiB of GPU memory free, needs {want} MiB",
                           f"{gpu['free_mib']} MiB of GPU memory free, needs {want} MiB",
                           "" if ok else "Stop what is using the GPU (see nvidia-smi).", "" if ok else "Stop what is using the GPU (see nvidia-smi)."))
    return out


def why_not_open(table: Dict[str, Any], r: Dict[str, Any]) -> List[Dict[str, str]]:
    """Why this pair is not open to everybody. Empty if it is."""
    why = []
    if tables.model(table, r["model"])["state"] != "open":
        why.append({"zh": f"{r['model']} is still in state testnet: its engine, licences or self-test are not all confirmed. It is not open to everybody, and may get no orders or fail checks.",
                    "en": f"{r['model']} is still in state testnet: its engine, licences or self-test are not all confirmed. It is not open to everybody, and may get no orders or fail checks."})
    if r["onboarding"] != "open":
        reason = r["ask_first_reason"] or "-"
        why.append({"zh": f"{r['model']} on this card: contact TrueOpen before taking orders. {reason}", "en": f"{r['model']} on this card: contact TrueOpen before taking orders. {reason}"})
    return why


def check_permission(t: Target, r: Dict[str, Any]) -> List[Row]:
    state = tables.model(t.table, r["model"])["state"]
    if state in ("draft", "retired"):
        # No option helps here: the format says that nothing is installed from such a package.
        running = t.installed and not t.installing
        return [Row(FAIL if t.models and not running else WARN, "package-state", f"{r['model']} is {'a draft' if state == 'draft' else 'retired'} and cannot be installed.",
                    f"{r['model']} is {'a draft' if state == 'draft' else 'retired'} and cannot be installed.", "Choose another model.", "Choose another model.")]
    return [Row(WARN if t.accept_ask_first or not t.models else FAIL, "ask-first", why["zh"], why["en"],
                "Once TrueOpen has confirmed, add --accept-ask-first.", "Once TrueOpen has confirmed, add --accept-ask-first.") for why in why_not_open(t.table, r)]


def accepted_file(root: str) -> str:
    return os.path.join(root, "state", "licences-accepted")


def check_licences(t: Target) -> List[Row]:
    """What the owner has to know and agree to before the files are fetched. The registry leaves this decision to the operator."""
    if not t.models or t.installed and not t.installing:
        return []
    out = []
    for package in sorted({r["package"] for r in fitting_rows(t)}):
        data = t.table["packages"][package]["data"]
        mark = packages.licence_mark(data)
        agreed = t.accept_licences
        try:
            agreed = agreed or pathlib.Path(accepted_file(t.root)).read_text().strip() == mark
        except OSError:
            pass
        for item in packages.licences(data):
            terms = item["terms"] or {}
            said = ", ".join(sorted({s["says"] for s in item["sources"] if s["says"]}))
            name = item["name"] or said or "?"
            unknown = ("not stated", "not stated")
            yes = {True: ("yes", "yes"), False: ("no", "no"), None: unknown}[terms.get("commercial_use")]
            limit = terms.get("revenue_limit_usd")
            regions = ", ".join(terms.get("forbidden_regions") or [])
            uses = terms.get("use_restrictions") or ""
            covers = ", ".join(item["covers"])
            en = f"{covers}: licence {name}; commercial use: {yes[1]}" + (f"; revenue limit {limit} USD" if limit else "") + (f"; not allowed in: {regions}" if regions else "") + (f"; restrictions: {uses}" if uses else "") + (
                "" if item["status"] == "verified" else "; checked by nobody yet") + f". Text: {item['text_url'] or 'not stated'}"
            zh = en
            if terms.get("commercial_use") is False:
                out.append(Row(FAIL, "licence", zh, en, "A node is paid for its orders, so this model cannot be used.", "A node is paid for its orders, so this model cannot be used."))
            else:
                out.append(Row(PASS if agreed else FAIL, "licence", zh, en, "After reading the text, add --accept-licences if you agree. The decision is yours; this program gives no legal advice.", "After reading the text, add --accept-licences if you agree. The decision is yours; this program gives no legal advice."))
    return out


def bare(value: str) -> str:
    return (value[2:] if value.startswith("0x") else value).lower()


def check_on_chain(t: Target) -> List[Row]:
    """The package against the chain: an outdated or wrong package would install what the chain does not accept."""
    if t.net is None or not t.models or t.installed and not t.installing:
        return []
    out, chain = [], Chain(t.net)
    for r in fitting_rows(t):
        if not r["manifest_url"]:
            continue
        try:
            raw = fetch.small({"url": r["manifest_url"], "sha256": r["manifest_sha256"]}, "manifest", packages.MAX_BYTES)
            doc = json.loads(raw)
            if r["registry_url"]:
                named = doc["ivc_registry"]
                differs = [key for key, theirs in (("registry_sha256", bare(named["registry_sha256"])), ("env_class_id", named["env_class_id"]), ("registry_entry", named["entry"])) if r[key] != theirs]
            else:
                ident = doc["identity"]
                differs = []
                if bare(str(ident["model_id"])) != r["chain_model_id"]:
                    differs.append("model_id")
                if ident["profile_version"] != r["profile_version"]:
                    differs.append("profile_version")
            if bare(chain.profile(r["chain_model_id"], r["profile_version"]).get("manifest_hash") or "") != packages.manifest_hash(raw):
                differs.append("manifest_hash")
        except (Refused, ChainError, KeyError, ValueError, TypeError, AttributeError) as err:
            zh, en = (err.zh, err.en) if isinstance(err, Refused) else (str(err), str(err))
            out.append(Row(FAIL, "on-chain", f"{r['model']}: could not be compared with its registration on chain: {en}", f"{r['model']}: could not be compared with its registration on chain: {en}"))
            continue
        out.append(Row(FAIL if differs else PASS, "on-chain", f"{r['model']}: {'differs from' if differs else 'agrees with'} its registration on chain" + (f" ({', '.join(differs)})" if differs else ""), f"{r['model']}: {'differs from' if differs else 'agrees with'} its registration on chain" + (f" ({', '.join(differs)})" if differs else ""),
                       "The model package is outdated or wrong; get the current one." if differs else "", "The model package is outdated or wrong; get the current one." if differs else ""))
    return out


def registry_of(t: Target, r: Dict[str, Any]) -> Dict[str, Any]:
    """The registration file of a row: the installed copy if it is this one, or fetched and compared with its hash."""
    local = os.path.join(t.root, "registry", "registry.json")
    here = os.path.isfile(local) and fetch.sha256_file(local) == r["registry_sha256"]
    return json.loads(fetch.small({"url": local if here else r["registry_url"], "sha256": r["registry_sha256"]}, "registry.json", packages.MAX_BYTES))


def check_registered_card(t: Target, r: Dict[str, Any], gpu: Dict[str, Any]) -> List[Row]:
    """The package gives a range for the card's memory; the registration may name the one exact number."""
    if not r["registry_url"]:
        return []
    try:
        exact, span = packages.registered_card(registry_of(t, r))
    except (Refused, ValueError) as err:
        zh, en = (err.zh, err.en) if isinstance(err, Refused) else (str(err), str(err))
        return [Row(FAIL if t.models else WARN, "registration-file", f"The registration file cannot be read: {en}", f"The registration file cannot be read: {en}", "Check the network and try again.", "Check the network and try again.")]
    if exact is not None and gpu["vram_mib"] != exact or span and not span[0] <= gpu["vram_mib"] <= span[1]:
        want = str(exact) if exact is not None else f"{span[0]}-{span[1]}"  # type: ignore[index]
        return [Row(FAIL if t.models else WARN, "gpu-memory", f"{r['model']}: registered with {want} MiB of memory, this card has {gpu['vram_mib']} MiB; the engine would refuse to start.",
                    f"{r['model']}: registered with {want} MiB of memory, this card has {gpu['vram_mib']} MiB; the engine would refuse to start.",
                    "Look with nvidia-smi whether MIG is on or ECC is set differently; otherwise use another card.", "Look with nvidia-smi whether MIG is on or ECC is set differently; otherwise use another card.")]
    return []


def fitting_rows(t: Target) -> List[Dict[str, Any]]:
    gpu = next((g for g in hostinfo.gpus() if g["index"] == t.gpu_index), None)
    if gpu is None:
        return []
    card, cpu = tables.card_for(t.table, gpu["name"], gpu["vram_mib"]), hostinfo.cpu_model()
    return [r for r in choose_models(t, tables.rows_for(t.table, card, (t.net or {}).get("chain_id"))) if tables.cpu_ok(r, cpu)]


def check_engine(t: Target) -> List[Row]:
    """Is there an engine to install, can the node talk to it, and what does it ask of the machine."""
    out, seen = [], set()
    if t.folder:
        out.append(Row(WARN, "package-source", f"The model packages come from the folder {t.folder}, and no hash vouches for them: whoever wrote them decides what this machine installs as root. Use only those of the official registry, github.com/TrueOpen/public-model-registry.",
                       f"The model packages come from the folder {t.folder}, and no hash vouches for them: whoever wrote them decides what this machine installs as root. Use only those of the official registry, github.com/TrueOpen/public-model-registry."))
    for r in fitting_rows(t):
        package, why_zh, why_en = packages.engine_package(t.table, r)
        try:
            connection.check(t.table["packages"][r["package"]]["data"]["engine"]["connection"] or {})
        except Refused as err:
            out.append(Row(FAIL if t.models else WARN, "connection", f"{r['model']}: {err.en}", f"{r['model']}: {err.en}"))
        if package is None:
            out.append(Row(FAIL if t.models or t.installed else WARN, "engine-package", f"{r['model']}: {why_en}", f"{r['model']}: {why_en}",
                           "Wait until TrueOpen publishes one, or choose another model.", "Wait until TrueOpen publishes one, or choose another model."))
            continue
        if package["sha256"] in seen:
            continue
        seen.add(package["sha256"])
        out.append(Row(PASS, "engine-package", f"{r['model']}: engine package {package['version']}", f"{r['model']}: engine package {package['version']}"))
        if t.models or t.installed:
            out += read_engine_needs(t, package)
    return out


def read_engine_needs(t: Target, package: Dict[str, Any]) -> List[Row]:
    try:
        there = fetch.unpacked(os.path.join(t.root, "engine"), package["sha256"])
        if there is not None:
            t.engine_needs = there
        else:
            t.engine_needs = fetch.declaration(fetch.small(package, "engine package", ENGINE_LOOK_BYTES))
    except fetch.TooLarge:
        return [Row(WARN, "engine-needs", "The engine package is large; what it asks of the machine is read after its download, during the install.", "The engine package is large; what it asks of the machine is read after its download, during the install.")]
    except (Refused, OSError) as err:
        zh, en = (err.zh, err.en) if isinstance(err, Refused) else (str(err), str(err))
        return [Row(FAIL, "engine-needs", f"The engine package cannot be used: {en}", f"The engine package cannot be used: {en}")]
    return []


def check_container_runtime(t: Target) -> List[Row]:
    """When an engine package declares container_runtime, require Podman/Docker + NVIDIA Container Toolkit or CDI."""
    if not t.engine_needs.get("container_runtime"):
        return []
    st = hostinfo.container_runtime_status()
    if not st["available"] or not st["nvidia_toolkit"]:
        return [Row(FAIL, "container-runtime", f"Container runtime check failed: {st['detail']}.",
                    f"Container runtime check failed: {st['detail']}.",
                    "Install rootless Podman (recommended) or Docker with the NVIDIA Container Toolkit / CDI; never add the service user to the host docker group.",
                    "Install rootless Podman (recommended) or Docker with the NVIDIA Container Toolkit / CDI; never add the service user to the host docker group.")]
    if not st["rootless"]:
        return [Row(WARN, "container-runtime", f"Container runtime ready ({st['detail']}): rootful daemon detected; the installer will isolate the engine in a narrow root-owned unit and never add the service user to the docker group.",
                    f"Container runtime ready ({st['detail']}): rootful daemon detected; the installer will isolate the engine in a narrow root-owned unit and never add the service user to the docker group.")]
    return [Row(PASS, "container-runtime", f"Rootless container runtime ready ({st['detail']}).",
                f"Rootless container runtime ready ({st['detail']}).")]


def check_memory_disk(t: Target) -> List[Row]:
    """Engines keep the material of open orders in /dev/shm: too small and orders are refused, swapped and it reaches a disk."""
    out, asked = [], t.engine_needs.get("shm_min_gb", 0)
    kind, size = hostinfo.mount_type("/dev/shm"), hostinfo.disk_total_gb("/dev/shm")
    level = FAIL if asked and (kind != "tmpfs" or size < asked) else WARN if kind != "tmpfs" or size < SHM_WARN_GB else PASS
    want = asked or SHM_WARN_GB
    out.append(Row(level, "shm", f"/dev/shm ({kind or 'missing'}) has {size:.0f} GB" + ("" if level == PASS else f", at least {want} GB is wanted. The engine keeps the material of open orders there and takes no new ones when it is full"),
                   f"/dev/shm ({kind or 'missing'}) has {size:.0f} GB" + ("" if level == PASS else f", at least {want} GB is wanted. The engine keeps the material of open orders there and takes no new ones when it is full"),
                   "" if level == PASS else "Container: --shm-size. Virtual machine: mount -o remount,size=<size>G /dev/shm, and the same in /etc/fstab.",
                   "" if level == PASS else "Container: --shm-size. Virtual machine: mount -o remount,size=<size>G /dev/shm, and the same in /etc/fstab."))
    if hostinfo.swap_on():
        out.append(Row(FAIL if t.engine_needs.get("swap_off") else WARN, "swap", "Swap is on: what users sent may be written from memory to a disk.", "Swap is on: what users sent may be written from memory to a disk.",
                       "swapoff -a, and remove the swap line from /etc/fstab (with enough memory). A container shows the host's swap; turn it off there.",
                       "swapoff -a, and remove the swap line from /etc/fstab (with enough memory). A container shows the host's swap; turn it off there."))
    else:
        out.append(Row(PASS, "swap", "Swap is off.", "Swap is off."))
    return out


def needs(t: Target) -> Dict[str, Optional[float]]:
    specs = [tables.model(t.table, m) for m in t.models] or t.table["models"]
    pick = max if t.models else min
    return {k: pick((s["needs"][k] for s in specs if s["needs"][k]), default=None) for k in ("disk_gb", "ram_gb")}


def check_resources(t: Target) -> List[Row]:
    out, need = [], needs(t)
    visible, usable = hostinfo.cpu_quota()
    if usable < MIN_CPUS:
        out.append(Row(FAIL, "cpu", f"Only {usable:.1f} CPUs usable, at least {MIN_CPUS} needed.", f"Only {usable:.1f} CPUs usable, at least {MIN_CPUS} needed.",
                       "Raise the container's CPU quota.", "Raise the container's CPU quota."))
    elif usable < visible * 0.9:
        out.append(Row(WARN, "cpu", f"{visible} CPUs visible but the quota is {usable:.1f}. Programs start threads for what they see and then compete, which is much slower.",
                       f"{visible} CPUs visible but the quota is {usable:.1f}. Programs start threads for what they see and then compete, which is much slower.",
                       "Raise the quota, or show the container only that many CPUs (--cpuset-cpus).", "Raise the quota, or show the container only that many CPUs (--cpuset-cpus)."))
    else:
        out.append(Row(PASS, "cpu", f"{usable:.0f} CPUs", f"{usable:.0f} CPUs"))
    ram = hostinfo.ram_gb()
    ok = need["ram_gb"] is None or ram >= need["ram_gb"] * 0.95
    out.append(Row(WARN, "ram", f"{ram:.0f} GB of memory; the package does not say how much is needed", f"{ram:.0f} GB of memory; the package does not say how much is needed") if need["ram_gb"] is None else
               Row(PASS if ok else FAIL, "ram", f"{ram:.0f} GB of memory, needs {need['ram_gb']} GB", f"{ram:.0f} GB of memory, needs {need['ram_gb']} GB",
                   "" if ok else "Use a machine with more memory.", "" if ok else "Use a machine with more memory."))
    # What an interrupted install has fetched already counts: it is not needed again.
    free = hostinfo.disk_free_gb(t.root) + (0 if t.installed else sum(hostinfo.tree_gb(os.path.join(t.root, name)) for name in ("weights", "engine", "cache")))
    want = RUNNING_DISK_GB if t.installed else need["disk_gb"] or RUNNING_DISK_GB
    ok = free >= want
    out.append(Row(PASS if ok else FAIL, "disk", f"{free:.0f} GB available for {t.root}, needs {want} GB", f"{free:.0f} GB available for {t.root}, needs {want} GB",
                   "" if ok else "Free some space, or choose a larger disk with --root.", "" if ok else "Free some space, or choose a larger disk with --root."))
    try:
        lat = hostinfo.fsync_latency_ms(t.root)
    except OSError as err:
        out.append(Row(FAIL, "disk-latency", f"Cannot write to the disk: {err}", f"Cannot write to the disk: {err}", "Check the disk and permissions.", "Check the disk and permissions."))
    else:
        level = FAIL if lat["p50"] > FSYNC_FAIL_MS else WARN if lat["p99"] > FSYNC_WARN_MS else PASS
        out.append(Row(level, "disk-latency", f"Synced write latency: median {lat['p50']:.1f} ms, p99 {lat['p99']:.1f} ms",
                       f"Synced write latency: median {lat['p50']:.1f} ms, p99 {lat['p99']:.1f} ms",
                       "" if level == PASS else "Use a local SSD or NVMe, not a network disk; a slow disk delays receipts and audit material.",
                       "" if level == PASS else "Use a local SSD or NVMe, not a network disk; a slow disk delays receipts and audit material."))
    return out


def check_relay(t: Target) -> List[Row]:
    """Checks outbound relay configuration, token file permissions, control endpoint reachability, and DNS."""
    out: List[Row] = []
    r = t.relay or {}
    if t.public_host:
        return [Row(FAIL, "public-port", "--public-host and --outbound-relay are mutually exclusive.",
                    "--public-host and --outbound-relay are mutually exclusive.",
                    "Remove --public-host or --outbound-relay.", "Remove --public-host or --outbound-relay.")]
    if r.get("auth_mode") == relay.AUTH_TOKEN:
        try:
            relay.validate_token_file(str(r.get("token_file") or ""))
        except Refused as err:
            out.append(Row(FAIL, "relay-auth", err.en, err.en, "Provide a regular 0600 token file with at least 16 bytes.", "Provide a regular 0600 token file with at least 16 bytes."))
        else:
            out.append(Row(PASS, "relay-auth", f"Relay token file {r['token_file']} is mode 0600 and valid.",
                           f"Relay token file {r['token_file']} is mode 0600 and valid."))
    for i, ep in enumerate(r.get("control_endpoints") or [], 1):
        host, port = relay.split_host_port(ep["address"], "relay control endpoint")
        probe = hostinfo.tcp_probe(host, port)
        if probe["median_ms"] is None:
            out.append(Row(FAIL, "relay-endpoint", f"Relay control endpoint {i} ({ep['address']}) is unreachable.",
                           f"Relay control endpoint {i} ({ep['address']}) is unreachable.",
                           "Check outbound firewall rules and the relay address.", "Check outbound firewall rules and the relay address."))
        else:
            rtt, lost = probe["median_ms"], probe["failed"]
            level = FAIL if rtt > RTT_FAIL_MS or lost > probe["count"] // 3 else WARN if rtt > RTT_WARN_MS or lost else PASS
            out.append(Row(level, "relay-endpoint", f"Relay control endpoint {i} ({ep['address']}): connects in {rtt:.0f} ms, {lost} of {probe['count']} failed",
                           f"Relay control endpoint {i} ({ep['address']}): connects in {rtt:.0f} ms, {lost} of {probe['count']} failed"))
    domain = r.get("relay_domain", "")
    sni_host = r.get("sni_host") or (f"w-probe.{domain}" if domain else "")
    port = r.get("public_port", relay.DEFAULT_PUBLIC_PORT)
    if t.proven_port:
        out.append(Row(PASS, "public-port", f"Outbound relay {sni_host}:{port} was verified by port-test.",
                       f"Outbound relay {sni_host}:{port} was verified by port-test."))
    else:
        try:
            ips = relay.resolve_ips(sni_host)
        except OSError as err:
            out.append(Row(FAIL, "public-port", f"Outbound relay hostname {sni_host} does not resolve: {err}. Wildcard DNS *.{domain} must point to the relay public IP.",
                           f"Outbound relay hostname {sni_host} does not resolve: {err}. Wildcard DNS *.{domain} must point to the relay public IP.",
                           f"Configure wildcard DNS *.{domain} -> relay public IP, then run ./node.sh port-test.",
                           f"Configure wildcard DNS *.{domain} -> relay public IP, then run ./node.sh port-test."))
        else:
            if not relay.all_global_ips(ips):
                out.append(Row(FAIL, "public-port", f"Outbound relay hostname {sni_host} resolves to non-public address ({', '.join(ips)}). Wildcard DNS *.{domain} must point to the relay public IP.",
                               f"Outbound relay hostname {sni_host} resolves to non-public address ({', '.join(ips)}). Wildcard DNS *.{domain} must point to the relay public IP.",
                               f"Point wildcard DNS *.{domain} to the relay's public IP address.",
                               f"Point wildcard DNS *.{domain} to the relay's public IP address."))
            else:
                out.append(Row(WARN, "public-port", f"Outbound relay {sni_host}:{port} resolves to {', '.join(ips)}; TLS 1.3 SPKI pin not verified yet. Wildcard DNS *.{domain} must point to the relay public IP.",
                               f"Outbound relay {sni_host}:{port} resolves to {', '.join(ips)}; TLS 1.3 SPKI pin not verified yet. Wildcard DNS *.{domain} must point to the relay public IP.",
                               "Run ./node.sh port-test before paying a bond.", "Run ./node.sh port-test before paying a bond."))
    return out


def check_ports(t: Target) -> List[Row]:
    out = []
    local_ports = () if t.installed else tuple(p for i, p in enumerate(t.ports) if not (t.relay and i == 4))
    for port in local_ports:
        free = hostinfo.port_free(port)
        out.append(Row(PASS if free else FAIL, "port", f"Port {port} is {'free' if free else 'in use'}", f"Port {port} is {'free' if free else 'in use'}",
                       "" if free else "Stop what uses it, or choose other ports with --port-base.", "" if free else "Stop what uses it, or choose other ports with --port-base."))
    if t.relay:
        out += check_relay(t)
    elif not t.public_host:
        out.append(Row(WARN, "public-port", "No public address given, so the inbound port was not checked. The node needs one port reachable from outside, to hand back audit material keys.",
                       "No public address given, so the inbound port was not checked. The node needs one port reachable from outside, to hand back audit material keys.",
                       "Add --public-host and --public-port.", "Add --public-host and --public-port."))
    else:
        out.append(check_public_port(t))
    return out


def own_addresses() -> List[str]:
    rc, out = hostinfo.run(["ip", "-o", "addr", "show"])
    return [cell.split("/")[0] for line in out.splitlines() for cell in line.split()[3:4]] if rc == 0 else []


def loop_test(local_port: int, address: str, port: int, wait_s: float = 5.0) -> bool:
    """Listens for a moment on the port the node will use and calls it by its public address. True when that very call arrives."""
    word = secrets.token_bytes(16)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("0.0.0.0", local_port))
        listener.listen(4)
        listener.settimeout(wait_s)

        def answer() -> None:
            try:
                while True:
                    peer, _ = listener.accept()
                    with peer:
                        peer.sendall(word)
            except OSError:
                pass

        threading.Thread(target=answer, daemon=True).start()
        try:
            with socket.create_connection((address, port), timeout=wait_s) as call:
                got = b""
                while len(got) < len(word):
                    block = call.recv(len(word) - len(got))
                    if not block:
                        break
                    got += block
                return got == word
        except OSError:
            return False
        finally:
            listener.shutdown(socket.SHUT_RDWR)  # ends the accept in the thread, which would keep the port


def check_public_port(t: Target) -> Row:
    """What can be said about the public port without a helper outside. Only a look from outside proves it, and that is said."""
    where, local = f"{t.public_host}:{t.public_port}", t.ports[4] if len(t.ports) > 4 else t.public_port
    by_hand = (f"From another network, a phone's for example, run: openssl s_client -connect {where}. It answers only once the node runs; before that, ./node.sh port-test proves it.",
               f"From another network, a phone's for example, run: openssl s_client -connect {where}. It answers only once the node runs; before that, ./node.sh port-test proves it.")
    try:
        address = socket.getaddrinfo(t.public_host, t.public_port, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    except OSError as err:
        return Row(FAIL, "public-port", f"The public address {t.public_host} does not resolve: {err}", f"The public address {t.public_host} does not resolve: {err}", "Correct --public-host.", "Correct --public-host.")
    if not ipaddress.ip_address(address).is_global:
        return Row(FAIL, "public-port", f"{t.public_host} ({address}) is not a public address; nobody outside can reach it.", f"{t.public_host} ({address}) is not a public address; nobody outside can reach it.",
                   "Give the public address of the router or cloud host, and forward one port to this machine.", "Give the public address of the router or cloud host, and forward one port to this machine.")
    if t.proven_port:
        return Row(PASS, "public-port", f"{where} was reached from outside in a port test.", f"{where} was reached from outside in a port test.")
    if t.installed:
        return Row(WARN, "public-port", f"{where} was not tested from outside.", f"{where} was not tested from outside.", *by_hand)
    if address in own_addresses():
        return Row(WARN, "public-port", f"{address} is on this machine, but whether a firewall lets {where} through cannot be seen from here; it was not tested.",
                   f"{address} is on this machine, but whether a firewall lets {where} through cannot be seen from here; it was not tested.", *by_hand)
    if not hostinfo.port_free(local):
        return Row(WARN, "public-port", f"Local port {local} is in use, so {where} was not tested.", f"Local port {local} is in use, so {where} was not tested.", *by_hand)
    if loop_test(local, address, t.public_port):
        return Row(WARN, "public-port", f"The port mapping works: a call from here to {where} comes back to this machine. Whether it works from outside was not tested.",
                   f"The port mapping works: a call from here to {where} comes back to this machine. Whether it works from outside was not tested.", *by_hand)
    return Row(WARN, "public-port", f"Not settled: a call from here to {where} did not come back. The port may not be forwarded, or the router does not allow calls to its own public address from inside.",
               f"Not settled: a call from here to {where} did not come back. The port may not be forwarded, or the router does not allow calls to its own public address from inside.", *by_hand)


def link_row(name: str, label_zh: str, label_en: str, url: str) -> Row:
    host, port = host_port(url)
    probe = hostinfo.tcp_probe(host, port)
    if probe["median_ms"] is None:
        return Row(FAIL, name, f"{label_en}: cannot connect to {host}:{port}", f"{label_en}: cannot connect to {host}:{port}",
                   "Check the firewall and DNS; some networks resolve names to a wrong address.", "Check the firewall and DNS; some networks resolve names to a wrong address.")
    rtt, lost = probe["median_ms"], probe["failed"]
    level = FAIL if rtt > RTT_FAIL_MS or lost > probe["count"] // 3 else WARN if rtt > RTT_WARN_MS or lost else PASS
    return Row(level, name, f"{label_en}: connects in {rtt:.0f} ms, {lost} of {probe['count']} failed", f"{label_en}: connects in {rtt:.0f} ms, {lost} of {probe['count']} failed",
               "" if level == PASS else "Use a machine that is closer or better connected; latency and loss make deliveries late.",
               "" if level == PASS else "Use a machine that is closer or better connected; latency and loss make deliveries late.")


def check_network(t: Target) -> List[Row]:
    if t.net is None:
        return [Row(WARN, "network", "No network file given: chain nodes, gateways and the clock were not checked.", "No network file given: chain nodes, gateways and the clock were not checked.",
                    "Add --network <file>.", "Add --network <file>.")]
    out, net, chain = [], t.net, Chain(t.net)
    out += [link_row("chain-" + k, f"Chain node {k}", f"Chain node {k}", net[f"{k}_endpoint"]) for k in ("rpc", "rest")]
    try:
        st = chain.status()
        if st["chain_id"] != net["chain_id"]:
            out.append(Row(FAIL, "chain-id", f"The node is on {st['chain_id']}, the network file says {net['chain_id']}.", f"The node is on {st['chain_id']}, the network file says {net['chain_id']}.",
                           "Correct the network file.", "Correct the network file."))
        # The age is measured with the server's clock, so a wrong local clock is not blamed on the node.
        try:
            offset = chain.server_time_offset()
        except ChainError:
            offset = None
        age = st["block_age_s"] - (offset or 0.0)
        level = FAIL if age > BLOCK_AGE_FAIL_S or st["catching_up"] else WARN if age > BLOCK_AGE_WARN_S else PASS
        out.append(Row(level, "chain-fresh", f"Chain node at height {st['height']}, latest block {max(age, 0):.0f} s ago", f"Chain node at height {st['height']}, latest block {max(age, 0):.0f} s ago",
                       "" if level == PASS else "This chain node is behind; use another one.", "" if level == PASS else "This chain node is behind; use another one."))
        if offset is None:
            out.append(Row(WARN, "clock", "The clock could not be compared.", "The clock could not be compared.", "Run timedatectl and confirm it is synchronised.", "Run timedatectl and confirm it is synchronised."))
        else:
            level = FAIL if abs(offset) > CLOCK_FAIL_S else WARN if abs(offset) > CLOCK_WARN_S else PASS
            out.append(Row(level, "clock", f"This clock differs from the chain node's by {offset:+.1f} s", f"This clock differs from the chain node's by {offset:+.1f} s",
                           "" if level == PASS else "Turn on time synchronisation: timedatectl set-ntp true.", "" if level == PASS else "Turn on time synchronisation: timedatectl set-ntp true."))
        second = net.get("second_rpc_endpoint")
        if second:
            lag = Chain({**net, "rpc_endpoint": second, "node_tls_pubkey_hash": ""}).status()["height"] - chain.status()["height"]
            level = FAIL if lag >= NODE_LAG_BLOCKS else PASS
            out.append(Row(level, "chain-lag", f"{max(lag, 0)} blocks behind the second chain node", f"{max(lag, 0)} blocks behind the second chain node",
                           "" if level == PASS else "Use another chain node.", "" if level == PASS else "Use another chain node."))
        builders = chain.builders()
        if not builders:
            out.append(Row(FAIL, "gateway", "The chain lists no gateway.", "The chain lists no gateway.", "Check rest_endpoint in the network file.", "Check rest_endpoint in the network file."))
        else:
            gw_rows: List[Row] = []
            reachable = 0
            for i, b in enumerate(builders, 1):
                if b["uri"]:
                    row = link_row("gateway", f"Gateway {i}", f"Gateway {i}", b["uri"])
                    if row.level != FAIL:
                        reachable += 1
                    gw_rows.append(row)
                else:
                    gw_rows.append(Row(WARN, "gateway", f"Gateway {i} published no address", f"Gateway {i} published no address"))
            if reachable > 0:
                for row in gw_rows:
                    if row.level == FAIL:
                        msg = f"{row.en} (other gateways are reachable)"
                        out.append(Row(WARN, row.name, msg, msg, row.fix_zh, row.fix_en))
                    else:
                        out.append(row)
            else:
                out.extend(gw_rows)
                if not any(row.level == FAIL for row in gw_rows):
                    out.append(Row(FAIL, "gateway", "No listed gateway is reachable.", "No listed gateway is reachable.",
                                   "Check the firewall and DNS; some networks resolve names to a wrong address.",
                                   "Check the firewall and DNS; some networks resolve names to a wrong address."))
    except (ChainError, OSError, KeyError, ValueError) as err:
        out.append(Row(FAIL, "chain", f"Reading the chain failed: {err}", f"Reading the chain failed: {err}", "Check the network file and the firewall.", "Check the network file and the firewall."))
    return out


def check_install(t: Target) -> List[Row]:
    """After the install: private files, the running node and the chain's view of it."""
    out, loose, count = [], [], 0
    for folder in ("keys", "secrets"):
        for base, _, names in os.walk(os.path.join(t.root, folder)):
            for name in names:
                count += 1
                path = os.path.join(base, name)
                if stat.S_IMODE(os.lstat(path).st_mode) & 0o077 and not name.endswith((".crt", ".pem", ".json.public")):
                    loose.append(path)
    ok = count > 0 and not loose
    out.append(Row(PASS if ok else FAIL, "key-files", f"{count} key files readable by their owner only" if ok else f"Key files missing or too open: {', '.join(loose) or 'no keys'}",
                   f"{count} key files readable by their owner only" if ok else f"Key files missing or too open: {', '.join(loose) or 'no keys'}",
                   "" if ok else "chmod 600 those files; if there are no keys, install again.", "" if ok else "chmod 600 those files; if there are no keys, install again."))
    return out


def check_ready(health_url: str) -> Row:
    try:
        with urllib.request.urlopen(health_url + "/readyz", timeout=5) as resp:
            body, code = resp.read(2000).decode(errors="replace").strip(), resp.status
    except urllib.error.HTTPError as err:
        body, code = err.read(2000).decode(errors="replace").strip(), err.code
    except OSError as err:
        return Row(WARN, "node", f"The node is not running: {err}", f"The node is not running: {err}", "./node.sh start", "./node.sh start")
    ok = code == 200
    return Row(PASS if ok else FAIL, "node", f"Node state: {body}", f"Node state: {body}",
               "" if ok else "If chain_sync is not ready, wait a few minutes; for the rest see the log.", "" if ok else "If chain_sync is not ready, wait a few minutes; for the rest see the log.")


def service_address(root: str) -> str:
    with open(os.path.join(root, "keys", "registration.json"), encoding="utf-8") as fh:
        return json.load(fh)["service_address"]


def declared(support: Optional[Dict[str, Any]], epoch: int) -> bool:
    """Declared and not lapsed. support_active says something else: it stays false until the first finished order."""
    support = support or {}
    return bool(support.get("declared_support")) and epoch < int(support.get("support_fresh_until_epoch") or 0)


def check_registration(net: Dict[str, Any], operator: str, service: str, rows: List[Dict[str, Any]]) -> List[Row]:
    """What the chain knows about this node. A failure here means it gets no orders or cannot answer them."""
    out, chain = [], Chain(net)
    try:
        # An address has no account until it receives coins, and without one nothing it signs is accepted.
        ok = chain.has_account(service)
        out.append(Row(PASS if ok else FAIL, "service-account", f"Service address {service} {'has an account on chain' if ok else 'has no account on chain yet, so the node cannot send any transaction'}",
                       f"Service address {service} {'has an account on chain' if ok else 'has no account on chain yet, so the node cannot send any transaction'}",
                       "" if ok else "Send it a small amount of USDC, for example 1 USDC, and try again once it has arrived.", "" if ok else "Send it a small amount of USDC, for example 1 USDC, and try again once it has arrived."))
        if chain.material_endpoint_missing(operator):
            out.append(Row(WARN, "material-endpoint", "The chain now asks nodes to publish where their audit material is served. It is not published, so the node will take no orders.", "The chain now asks nodes to publish where their audit material is served. It is not published, so the node will take no orders.",
                           "Start the node, find the line 'material endpoint: publish it' in its log, and send what it says with your operator wallet.", "Start the node, find the line 'material endpoint: publish it' in its log, and send what it says with your operator wallet."))
        known = chain.service_key(operator)
        if known and known != service:
            out.append(Row(FAIL, "service-key", f"The chain has the service address {known} for this operator, not this machine's {service}.", f"The chain has the service address {known} for this operator, not this machine's {service}.",
                           "One operator address is one node: use another operator address, or restore the original key.", "One operator address is one node: use another operator address, or restore the original key."))
        bond = chain.bond(operator)
        if not known or not bond:
            return out + [Row(FAIL, "bond", "The chain has no bond for this node; it is not registered.", "The chain has no bond for this node; it is not registered.",
                        "Follow ./node.sh next-steps.", "Follow ./node.sh next-steps.")]
        terms, height = chain.terms(rows), chain.status()["height"]
        # From here on the node may have open orders. What only keeps new ones away is a warning: refusing to
        # start would keep the material of the open ones from being delivered, which costs far more.
        low = int(bond["active_bond"]) < terms["running_bond"]
        paused = bond.get("dispatch_paused")
        why = [(zh, en) for bit, zh, en in ((1, "audit material is late and still awaited", "audit material is late and still awaited"), (2, "the bond is being withdrawn", "the bond is being withdrawn"), (4, "stopped by a penalty", "stopped by a penalty"),
                                            (8, "a penalty is about to be carried out", "a penalty is about to be carried out")) if int(bond.get("pause_reasons") or 0) & bit]
        out.append(Row(WARN if paused or low else PASS, "bond", f"Bond {usdc(int(bond['active_bond']))}" + (f", below the required {usdc(terms['running_bond'])}: no orders come" if low else "") + (f"; dispatch is paused ({'; '.join(e for _, e in why) or 'reason unknown'})" if paused else ""),
                       f"Bond {usdc(int(bond['active_bond']))}" + (f", below the required {usdc(terms['running_bond'])}: no orders come" if low else "") + (f"; dispatch is paused ({'; '.join(e for _, e in why) or 'reason unknown'})" if paused else ""),
                       "Keep the node running so that it can deliver the audit material of its orders. For a top-up see ./node.sh next-steps." if paused or low else "", "Keep the node running so that it can deliver the audit material of its orders. For a top-up see ./node.sh next-steps." if paused or low else ""))
        for r in rows:
            name = r["model"]
            support = chain.model_support(operator, r["chain_model_id"])
            fresh = declared(support, height // max(1, terms["epoch_blocks"]))
            lapsed = not fresh and bool((support or {}).get("declared_support"))
            out.append(Row(PASS if fresh else WARN if lapsed else FAIL, "model-support", f"{name}: {'declared' if fresh else 'the declaration has lapsed; no orders come' if lapsed else 'support is not declared'}",
                           f"{name}: {'declared' if fresh else 'the declaration has lapsed; no orders come' if lapsed else 'support is not declared'}",
                           "" if fresh else "Declare it (./node.sh next-steps).", "" if fresh else "Declare it (./node.sh next-steps)."))
            if r["env_class_id"]:
                env = chain.env_class(operator, r["chain_model_id"])
                state = env.get("state") or {}
                ok = bool(env.get("declared")) and state.get("env_class_id") == r["env_class_id"] and bool(env.get("allowed_for_model"))
                out.append(Row(PASS if ok else FAIL, "env-class", f"{name}: environment class {'matches' if ok else 'not declared or different; the node would never take orders and would not say why'}",
                               f"{name}: environment class {'matches' if ok else 'not declared or different; the node would never take orders and would not say why'}",
                               "" if ok else "Declare it as shown by ./node.sh next-steps.", "" if ok else "Declare it as shown by ./node.sh next-steps."))
    except (ChainError, KeyError, ValueError) as err:
        out.append(Row(FAIL, "registration", f"Could not read the registration: {err}", f"Could not read the registration: {err}"))
    return out


# check_engine comes first: it reads what the engine asks of the machine.
CHECKS: List[Callable[[Target], List[Row]]] = [check_engine, check_container_runtime, check_licences, check_system, check_gpu, check_resources, check_memory_disk, check_ports, check_network, check_on_chain]


def groups(t: Target) -> Dict[Any, List[Dict[str, Any]]]:
    """The rows that fit this machine, by what one node can run together: one engine package, one registration
    file (or manifest), and one environment class, because the chain keeps a single class per operator."""
    out: Dict[Any, List[Dict[str, Any]]] = {}
    for r in fitting_rows(t):
        package = packages.engine_package(t.table, r)[0]
        out.setdefault((r["package"], r["registry_sha256"], r["manifest_sha256"], r["profile_version"], r["env_class_id"], package and package["sha256"]), []).append(r)
    return out


def settle_models(t: Target) -> None:
    """Without --models: what is open to everybody and can be installed here, if that is a single choice."""
    if t.models:
        return
    free = [g for key, rows in groups(t).items() if key[5] for g in [[r for r in rows if not why_not_open(t.table, r)]] if g]
    if len(free) == 1:
        t.models = sorted({r["model"] for r in free[0]})


def examine(target: Target) -> List[Row]:
    settle_models(target)
    rows: List[Row] = []
    for check in CHECKS:
        rows += check(target)
    if target.installed:
        rows += check_install(target)
    return rows


MARK = {PASS: "✓ pass", WARN: "! warn", FAIL: "✗ fail"}


def show(rows: List[Row]) -> bool:
    """Prints the rows; true when none failed."""
    for r in rows:
        print(f"{MARK[r.level]}  [{r.name}] {text(r.zh, r.en)}")
        if r.level != PASS and (r.fix_zh or r.fix_en):
            print("   → " + text(r.fix_zh, r.fix_en, "\n   → "))
    count = {lv: sum(r.level == lv for r in rows) for lv in (PASS, WARN, FAIL)}
    print("\n" + text(f"{count[PASS]} passed, {count[WARN]} warnings, {count[FAIL]} failed", f"{count[PASS]} passed, {count[WARN]} warnings, {count[FAIL]} failed", " / "))
    return count[FAIL] == 0


def usdc(units: int) -> str:
    return f"{units / 1e6:,.2f}".replace(".00", "") + " USDC"


def verdict(t: Target, rows: List[Row], registered: bool = False) -> None:
    """The first screen: can this machine earn anything, and what is left for the owner. The rows follow as details."""
    def line(zh: str, en: str, mark: str = " ") -> None:
        print(f"{mark} " + text(zh, en, " / "))

    def fact(zh: str, en: str, value: str, more_zh: str = "", more_en: str = "", mark: str = " ") -> None:
        """The value stands once, whatever the languages: the whole verdict has to fit one screen."""
        print(f"{mark} {text(zh, en, ' / ')}: {value}" + (f" ({text(more_zh, more_en, ' / ')})" if more_zh else ""))

    failed = [r for r in rows if r.level == FAIL]
    gpu = next((g for g in hostinfo.gpus() if g["index"] == t.gpu_index), None)
    fit = fitting_rows(t)
    ready = [r for r in fit if packages.engine_package(t.table, r)[0]]
    qualifies = bool(t.models and ready and not failed)
    print("\n== " + text("Can this machine earn", "Can this machine earn", " / "))
    if qualifies and t.net is None:
        line("The machine qualifies; without a network file the chain and the gateways were not checked.", "The machine qualifies; without a network file the chain and the gateways were not checked.", "!")
    elif qualifies and registered:
        line("Yes: the machine qualifies and is registered.", "Yes: the machine qualifies and is registered.", "✓")
    elif qualifies:
        line("The machine qualifies; it can take orders after what the last line leaves to you.", "The machine qualifies; it can take orders after what the last line leaves to you.", "✓")
    elif ready and not t.models and not failed:
        line("Not known yet: choose what to run with --models.", "Not known yet: choose what to run with --models.", "!")
    else:
        line("Not now. Do not pay a bond yet.", "Not now. Do not pay a bond yet.", "✗")
    fact("Card", "Card", f"{gpu['name']}, {gpu['vram_mib']} MiB" if gpu else "-", *(("supported", "supported") if fit else ("not supported", "not supported") if gpu else ("none detected", "none detected")), "✓" if fit else "✗")
    fact("Model", "Model", ", ".join(t.models or sorted({r["model"] for r in fit})) or "-")
    if fit and not ready:
        line("Engine package: none can be used, so nobody can install this now", "Engine package: none can be used, so nobody can install this now", "✗")
    if t.models and any(why_not_open(t.table, r) for r in fit):
        line("Not open to everybody: TrueOpen has to confirm first (reasons below)", "Not open to everybody: TrueOpen has to confirm first (reasons below)", "!")
    port = next((r for r in rows if r.name == "public-port"), None)
    if port:
        unusable = port.level == FAIL
        if t.relay:
            label = f"{t.relay.get('sni_host') or '*.' + t.relay.get('relay_domain', '')}:{t.relay.get('public_port', relay.DEFAULT_PUBLIC_PORT)}"
            fact("Outbound relay", "Outbound relay", label,
                 *(("not usable", "not usable") if unusable else ("verified", "verified") if port.level == PASS else ("not tested yet", "not tested yet")),
                 "✗" if unusable else "✓" if port.level == PASS else "!")
        else:
            fact("Public port", "Public port", f"{t.public_host}:{t.public_port}" if t.public_host else "-",
                 *(("not usable", "not usable") if unusable else ("reached from outside", "reached from outside") if port.level == PASS else ("not tested from outside", "not tested from outside") if t.public_host else ("not given", "not given")),
                 "✗" if unusable else "✓" if port.level == PASS else "!")
    if t.net is not None and fit and not registered:
        try:
            terms = Chain(t.net).terms(fit)
            share = terms["order_multiple"]
            waived = int(terms.get("waived_bond") or 0)
            if terms["min_bond"] == 0 and waived > 0:
                note = f"waived by chain ({usdc(waived)} credit" + ("; admission check required)" if int(terms.get("admission_check_rule") or 0) else ")")
                fact("Least bond", "Least bond", usdc(0), note, note)
            else:
                fact("Least bond", "Least bond", usdc(terms["min_bond"]), *((f"one order is at most 1/{share} of the bond", f"one order is at most 1/{share} of the bond") if share else ("", "")))
        except (ChainError, KeyError, ValueError, TypeError) as err:
            fact("Least bond", "Least bond", "?", "the chain could not be read", "the chain could not be read", "!")
    if failed:
        fact("Blocking", "Blocking", ", ".join(dict.fromkeys(r.name for r in failed)), "see the failed checks below", "see the failed checks below", "✗")
    if qualifies and not registered:
        if t.relay:
            line("Only you can: 1. verify the relay (./node.sh port-test); 2. fund your operator wallet; 3. sign one or two transactions",
                 "Only you can: 1. verify the relay (./node.sh port-test); 2. fund your operator wallet; 3. sign one or two transactions")
        else:
            line("Only you can: 1. open the port; 2. fund your operator wallet; 3. sign one or two transactions",
                 "Only you can: 1. open the port; 2. fund your operator wallet; 3. sign one or two transactions")
    print("\n== " + text("All checks", "All checks", " / "))


def report(t: Target, chain_rows: Optional[List[Row]] = None) -> bool:
    return not failures(t, chain_rows)


def failures(t: Target, chain_rows: Optional[List[Row]] = None) -> List[str]:
    """Runs the checks, prints the verdict and then every row, and names what failed. chain_rows: the registration of an installed node."""
    print(text("Checking, about half a minute...", "Checking, about half a minute...", " / "), flush=True)
    rows = examine(t) + (chain_rows or [])
    verdict(t, rows, registered=chain_rows is not None and not any(r.level == FAIL or r.level == WARN and r.name in ("bond", "model-support") for r in chain_rows))
    show(rows)
    return [r.name for r in rows if r.level == FAIL]


def as_json(rows: List[Row]) -> List[Dict[str, str]]:
    return [asdict(r) for r in rows]
