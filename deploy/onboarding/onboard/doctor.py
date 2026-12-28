"""The pre-launch check: each row is pass, warn or fail, with how to fix it.

A fail stops the install or the start. The aim is to find here what would
otherwise show up as a refused order or a slashed bond.
"""
from __future__ import annotations

import ipaddress
import json
import os
import platform
import secrets
import socket
import stat
import threading
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List, Optional

from . import connection, fetch, hostinfo, packages, table as tables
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
    public_host: str = ""
    public_port: int = 18463
    ports: tuple = ()
    installed: bool = False
    engine_needs: Dict[str, Any] = field(default_factory=dict)  # engine.json of the package; read by check_engine


def choose_models(target: Target, rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [r for r in rows if not target.models or r["model"] in target.models]


def check_system(t: Target) -> List[Row]:
    out = []
    # cortexd is built for x86_64; a package may still say that its engine is not.
    archs = {tables.model(t.table, m)["needs"]["arch"] for m in t.models} | {"x86_64"}
    if platform.system() != "Linux" or platform.machine() != "x86_64" or len(archs) > 1:
        out.append(Row(FAIL, "system", f"系统是 {platform.system()} {platform.machine()}，只支持 Linux x86_64。",
                       f"This is {platform.system()} {platform.machine()}; only Linux x86_64 is supported.",
                       "换一台 Linux x86_64 机器。", "Use a Linux x86_64 machine."))
    else:
        out.append(Row(PASS, "system", "Linux x86_64", "Linux x86_64"))
    if os.geteuid() != 0:
        out.append(Row(FAIL, "root", "没有 root 权限，不能挂内存盘和写服务。", "Not root: cannot mount the RAM disk or write services.",
                       "用 sudo 重新运行。", "Run again with sudo."))
    elif t.installed and hostinfo.mount_type(os.path.join(t.root, "ram")) == "ramfs":
        out.append(Row(PASS, "ramfs", "内存盘已挂好。", "The RAM disk is mounted."))
    elif hostinfo.can_mount_ramfs():
        out.append(Row(PASS, "ramfs", "可以挂 ramfs 内存盘。", "A ramfs RAM disk can be mounted."))
    else:
        out.append(Row(FAIL, "ramfs", "这台机器不允许挂 ramfs。节点必须把核验材料的密钥放在 ramfs 里，否则拒绝启动。",
                       "This machine does not allow mounting ramfs. The node must keep audit material keys on ramfs and refuses to start without it.",
                       "普通容器不行：换成虚拟机，或用有挂载权限的容器（--cap-add SYS_ADMIN；Ubuntu 主机上还要 --security-opt apparmor=unconfined）。",
                       "A plain container will not do: use a virtual machine, or a container allowed to mount (--cap-add SYS_ADMIN, and on Ubuntu hosts also --security-opt apparmor=unconfined)."))
    return out


def check_gpu(t: Target) -> List[Row]:
    out: List[Row] = []
    found = hostinfo.gpus()
    if not found:
        return [Row(FAIL, "gpu", "没有检测到 NVIDIA 显卡（nvidia-smi 不存在、报错或没有列出显卡）。",
                    "No NVIDIA GPU detected (nvidia-smi is missing, failed, or lists none).",
                    "确认机器有显卡并装好驱动；容器要带 --gpus all 启动。",
                    "Check that the machine has a GPU and a driver; start a container with --gpus all.")]
    gpu = next((g for g in found if g["index"] == t.gpu_index), None)
    if gpu is None:
        return [Row(FAIL, "gpu", f"没有编号 {t.gpu_index} 的显卡。", f"There is no GPU with index {t.gpu_index}.",
                    "用 --gpu 指定存在的编号。", "Pass an existing index with --gpu.")]
    if len(found) > 1:
        only = t.engine_needs.get("one_card_visible")
        out.append(Row(FAIL, "gpu-count", f"{len(found)} cards are visible; the registration of this engine is for a machine that sees exactly one.",
                       f"{len(found)} cards are visible; the registration of this engine is for a machine that sees exactly one.",
                       "Use a virtual machine or container with one card; CUDA_VISIBLE_DEVICES does not help.", "Use a virtual machine or container with one card; CUDA_VISIBLE_DEVICES does not help.") if only else
                   Row(WARN, "gpu-count", f"{len(found)} GPUs; only index {t.gpu_index} is checked and used.",
                       f"{len(found)} GPUs; only index {t.gpu_index} is checked and used.",
                       "一张卡一个节点；其他卡用另一个 --root 和 --gpu 安装。",
                       "One node per GPU; install the others with another --root and --gpu."))
    label = f"{gpu['name']}, {gpu['vram_mib']} MiB"
    for r in t.table["refused"]:
        out.append(Row(WARN, "package", r["zh"], r["en"]))
    card = tables.card_for(t.table, gpu["name"], gpu["vram_mib"])
    chain_id = (t.net or {}).get("chain_id")
    rows = choose_models(t, tables.rows_for(t.table, card, chain_id))
    if not rows:
        what_zh = "这些模型" if t.models else "任何模型"
        out.append(Row(FAIL, "gpu-support", f"未支持：{label} 没有对{what_zh}做过标定和链上登记，接单会被拒绝，或把诚实的结果判为不合格。",
                       f"Unsupported: {label} has not been calibrated and registered for {'the chosen models' if t.models else 'any model'}. Orders would be refused, or honest results could fail their check.",
                       "用 ./node.sh models 看支持的卡和模型。卡名必须完全一致，工作站版和 Max-Q 版不算。",
                       "See ./node.sh models for supported cards and models. The name must match exactly; Workstation and Max-Q editions do not count."))
        return out
    cpu = hostinfo.cpu_model()
    fit = [r for r in rows if tables.cpu_ok(r, cpu)]
    for model_id in sorted({r["model"] for r in rows}):
        mine = [r for r in fit if r["model"] == model_id]
        spec = tables.model(t.table, model_id)
        level = PASS if mine else (FAIL if t.models else WARN)
        if mine:
            out.append(Row(level, "gpu-support", f"{label} 支持：{spec['label']['zh']}", f"{label} is supported: {spec['label']['en']}"))
        else:
            want = ", ".join(sorted({r["cpu_model"] for r in rows if r["model"] == model_id}))
            out.append(Row(level, "cpu-model", f"{spec['label']['zh']}：登记绑定了 CPU 型号 {want}，这台是 {cpu or '未知'}，诚实的结果也可能核验不过。",
                           f"{spec['label']['en']}: the registration is bound to CPU {want}; this machine has {cpu or 'an unknown one'}, so an honest result may fail its check.",
                           "换登记过的 CPU，或改跑别的模型。", "Use a registered CPU, or run another model."))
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
        out.append(Row(PASS if ok else FAIL, "driver", f"驱动 {gpu['driver']}（CUDA {gpu.get('cuda') or '?'}），要求 ≥ {need}",
                       f"Driver {gpu['driver']} (CUDA {gpu.get('cuda') or '?'}), needs >= {need}",
                       "" if ok else "升级 NVIDIA 驱动后重启。", "" if ok else "Upgrade the NVIDIA driver and reboot."))
    if memory:
        want = (max if t.models else min)(memory)
        if t.installed and gpu["free_mib"] < want:
            out.append(Row(WARN, "vram", f"空闲显存 {gpu['free_mib']} MiB，低于 {want} MiB；如果引擎正在运行，这是正常的。",
                           f"{gpu['free_mib']} MiB of GPU memory free, below {want} MiB; normal while the engine is running.",
                           "引擎没在跑时，用 nvidia-smi 找出占用显存的程序并停掉。", "If the engine is not running, find what holds the memory with nvidia-smi and stop it."))
        else:
            ok = gpu["free_mib"] >= want
            out.append(Row(PASS if ok else FAIL, "vram", f"空闲显存 {gpu['free_mib']} MiB，需要 {want} MiB",
                           f"{gpu['free_mib']} MiB of GPU memory free, needs {want} MiB",
                           "" if ok else "停掉占用显存的程序（nvidia-smi 可查）。", "" if ok else "Stop what is using the GPU (see nvidia-smi)."))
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
        return [Row(WARN if t.installed else FAIL if t.models else WARN, "package-state", f"{r['model']} is {'a draft' if state == 'draft' else 'retired'} and cannot be installed.",
                    f"{r['model']} is {'a draft' if state == 'draft' else 'retired'} and cannot be installed.", "Choose another model.", "Choose another model.")]
    return [Row(WARN if t.accept_ask_first or not t.models else FAIL, "ask-first", why["zh"], why["en"],
                "Once TrueOpen has confirmed, add --accept-ask-first.", "Once TrueOpen has confirmed, add --accept-ask-first.") for why in why_not_open(t.table, r)]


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
        out.append(Row(FAIL, "cpu", f"只能用 {usable:.1f} 个 CPU 核，至少要 {MIN_CPUS} 个。", f"Only {usable:.1f} CPUs usable, at least {MIN_CPUS} needed.",
                       "提高容器的 CPU 配额。", "Raise the container's CPU quota."))
    elif usable < visible * 0.9:
        out.append(Row(WARN, "cpu", f"{visible} CPUs visible but the quota is {usable:.1f}. Programs start threads for what they see and then compete, which is much slower.",
                       f"{visible} CPUs visible but the quota is {usable:.1f}. Programs start threads for what they see and then compete, which is much slower.",
                       "Raise the quota, or show the container only that many CPUs (--cpuset-cpus).", "Raise the quota, or show the container only that many CPUs (--cpuset-cpus)."))
    else:
        out.append(Row(PASS, "cpu", f"{usable:.0f} 个 CPU 核", f"{usable:.0f} CPUs"))
    ram = hostinfo.ram_gb()
    ok = need["ram_gb"] is None or ram >= need["ram_gb"] * 0.95
    out.append(Row(WARN, "ram", f"{ram:.0f} GB of memory; the package does not say how much is needed", f"{ram:.0f} GB of memory; the package does not say how much is needed") if need["ram_gb"] is None else
               Row(PASS if ok else FAIL, "ram", f"{ram:.0f} GB of memory, needs {need['ram_gb']} GB", f"{ram:.0f} GB of memory, needs {need['ram_gb']} GB",
                   "" if ok else "换内存更大的机器。", "" if ok else "Use a machine with more memory."))
    # What an interrupted install has fetched already counts: it is not needed again.
    free = hostinfo.disk_free_gb(t.root) + (0 if t.installed else sum(hostinfo.tree_gb(os.path.join(t.root, name)) for name in ("weights", "engine", "cache")))
    want = RUNNING_DISK_GB if t.installed else need["disk_gb"] or RUNNING_DISK_GB
    ok = free >= want
    out.append(Row(PASS if ok else FAIL, "disk", f"{free:.0f} GB available for {t.root}, needs {want} GB", f"{free:.0f} GB available for {t.root}, needs {want} GB",
                   "" if ok else "清理磁盘，或用 --root 换到更大的盘。", "" if ok else "Free some space, or choose a larger disk with --root."))
    try:
        lat = hostinfo.fsync_latency_ms(t.root)
    except OSError as err:
        out.append(Row(FAIL, "disk-latency", f"不能写磁盘：{err}", f"Cannot write to the disk: {err}", "检查磁盘和权限。", "Check the disk and permissions."))
    else:
        level = FAIL if lat["p50"] > FSYNC_FAIL_MS else WARN if lat["p99"] > FSYNC_WARN_MS else PASS
        out.append(Row(level, "disk-latency", f"同步写延迟：中位 {lat['p50']:.1f} ms，p99 {lat['p99']:.1f} ms",
                       f"Synced write latency: median {lat['p50']:.1f} ms, p99 {lat['p99']:.1f} ms",
                       "" if level == PASS else "用本地 SSD/NVMe，不要用网络盘；磁盘慢会让收据和核验材料交晚。",
                       "" if level == PASS else "Use a local SSD or NVMe, not a network disk; a slow disk delays receipts and audit material."))
    return out


def check_ports(t: Target) -> List[Row]:
    out = []
    for port in () if t.installed else t.ports:
        free = hostinfo.port_free(port)
        out.append(Row(PASS if free else FAIL, "port", f"端口 {port} {'空闲' if free else '已被占用'}", f"Port {port} is {'free' if free else 'in use'}",
                       "" if free else "停掉占用它的程序，或用 --port-base 换一组端口。", "" if free else "Stop what uses it, or choose other ports with --port-base."))
    if not t.public_host:
        out.append(Row(WARN, "public-port", "没有给出对外地址，没检查入站端口。节点需要一个外部能连到的端口，用来交还核验材料的密钥。",
                       "No public address given, so the inbound port was not checked. The node needs one port reachable from outside, to hand back audit material keys.",
                       "加 --public-host 和 --public-port。", "Add --public-host and --public-port."))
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
    by_hand = (f"From another network, a phone's for example, run: openssl s_client -connect {where}. It answers only once the node runs.",
               f"From another network, a phone's for example, run: openssl s_client -connect {where}. It answers only once the node runs.")
    try:
        address = socket.getaddrinfo(t.public_host, t.public_port, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    except OSError as err:
        return Row(FAIL, "public-port", f"The public address {t.public_host} does not resolve: {err}", f"The public address {t.public_host} does not resolve: {err}", "Correct --public-host.", "Correct --public-host.")
    if not ipaddress.ip_address(address).is_global:
        return Row(FAIL, "public-port", f"{t.public_host} ({address}) is not a public address; nobody outside can reach it.", f"{t.public_host} ({address}) is not a public address; nobody outside can reach it.",
                   "Give the public address of the router or cloud host, and forward one port to this machine.", "Give the public address of the router or cloud host, and forward one port to this machine.")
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
        return Row(FAIL, name, f"{label_zh}：连不上 {host}:{port}", f"{label_en}: cannot connect to {host}:{port}",
                   "检查防火墙和 DNS；有些网络会把域名解析到错误的地址。", "Check the firewall and DNS; some networks resolve names to a wrong address.")
    rtt, lost = probe["median_ms"], probe["failed"]
    level = FAIL if rtt > RTT_FAIL_MS or lost > probe["count"] // 3 else WARN if rtt > RTT_WARN_MS or lost else PASS
    return Row(level, name, f"{label_zh}：建连 {rtt:.0f} ms，{probe['count']} 次失败 {lost} 次", f"{label_en}: connects in {rtt:.0f} ms, {lost} of {probe['count']} failed",
               "" if level == PASS else "换离得更近、线路更稳的机器；延迟和丢包会让交付超时。",
               "" if level == PASS else "Use a machine that is closer or better connected; latency and loss make deliveries late.")


def check_network(t: Target) -> List[Row]:
    if t.net is None:
        return [Row(WARN, "network", "没有给网络文件，没检查链节点、网关和时钟。", "No network file given: chain nodes, gateways and the clock were not checked.",
                    "加 --network <文件>。", "Add --network <file>.")]
    out, net, chain = [], t.net, Chain(t.net)
    out += [link_row("chain-" + k, f"链节点 {k}", f"Chain node {k}", net[f"{k}_endpoint"]) for k in ("rpc", "rest")]
    try:
        st = chain.status()
        if st["chain_id"] != net["chain_id"]:
            out.append(Row(FAIL, "chain-id", f"链 ID 是 {st['chain_id']}，网络文件写的是 {net['chain_id']}。", f"The node is on {st['chain_id']}, the network file says {net['chain_id']}.",
                           "改网络文件。", "Correct the network file."))
        # The age is measured with the server's clock, so a wrong local clock is not blamed on the node.
        try:
            offset = chain.server_time_offset()
        except ChainError:
            offset = None
        age = st["block_age_s"] - (offset or 0.0)
        level = FAIL if age > BLOCK_AGE_FAIL_S or st["catching_up"] else WARN if age > BLOCK_AGE_WARN_S else PASS
        out.append(Row(level, "chain-fresh", f"链节点高度 {st['height']}，最新块在 {max(age, 0):.0f} 秒前", f"Chain node at height {st['height']}, latest block {max(age, 0):.0f} s ago",
                       "" if level == PASS else "这个链节点落后了，换一个节点地址。", "" if level == PASS else "This chain node is behind; use another one."))
        if offset is None:
            out.append(Row(WARN, "clock", "没能比较时钟。", "The clock could not be compared.", "运行 timedatectl 确认已同步。", "Run timedatectl and confirm it is synchronised."))
        else:
            level = FAIL if abs(offset) > CLOCK_FAIL_S else WARN if abs(offset) > CLOCK_WARN_S else PASS
            out.append(Row(level, "clock", f"本机时钟与链节点相差 {offset:+.1f} 秒", f"This clock differs from the chain node's by {offset:+.1f} s",
                           "" if level == PASS else "打开时间同步：timedatectl set-ntp true。", "" if level == PASS else "Turn on time synchronisation: timedatectl set-ntp true."))
        second = net.get("second_rpc_endpoint")
        if second:
            lag = Chain({**net, "rpc_endpoint": second, "node_tls_pubkey_hash": ""}).status()["height"] - chain.status()["height"]
            level = FAIL if lag >= NODE_LAG_BLOCKS else PASS
            out.append(Row(level, "chain-lag", f"比第二个链节点落后 {max(lag, 0)} 块", f"{max(lag, 0)} blocks behind the second chain node",
                           "" if level == PASS else "换一个链节点地址。", "" if level == PASS else "Use another chain node."))
        builders = chain.builders()
        if not builders:
            out.append(Row(FAIL, "gateway", "链上没有查到网关。", "The chain lists no gateway.", "检查网络文件里的 rest_endpoint。", "Check rest_endpoint in the network file."))
        for i, b in enumerate(builders, 1):
            if b["uri"]:
                out.append(link_row("gateway", f"网关 {i}", f"Gateway {i}", b["uri"]))
            else:
                out.append(Row(WARN, "gateway", f"网关 {i} 没有公布地址", f"Gateway {i} published no address"))
    except (ChainError, OSError, KeyError, ValueError) as err:
        out.append(Row(FAIL, "chain", f"读链失败：{err}", f"Reading the chain failed: {err}", "检查网络文件和防火墙。", "Check the network file and the firewall."))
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
    out.append(Row(PASS if ok else FAIL, "key-files", f"{count} 个密钥文件只有所有者可读" if ok else f"密钥文件缺失或权限太松：{', '.join(loose) or '没有密钥'}",
                   f"{count} key files readable by their owner only" if ok else f"Key files missing or too open: {', '.join(loose) or 'no keys'}",
                   "" if ok else "chmod 600 这些文件；没有密钥就重新安装。", "" if ok else "chmod 600 those files; if there are no keys, install again."))
    return out


def check_ready(health_url: str) -> Row:
    try:
        with urllib.request.urlopen(health_url + "/readyz", timeout=5) as resp:
            body, code = resp.read(2000).decode(errors="replace").strip(), resp.status
    except urllib.error.HTTPError as err:
        body, code = err.read(2000).decode(errors="replace").strip(), err.code
    except OSError as err:
        return Row(WARN, "node", f"节点没有在运行：{err}", f"The node is not running: {err}", "./node.sh start", "./node.sh start")
    ok = code == 200
    return Row(PASS if ok else FAIL, "node", f"节点状态：{body}", f"Node state: {body}",
               "" if ok else "chain_sync 未就绪就再等几分钟；其他项看日志。", "" if ok else "If chain_sync is not ready, wait a few minutes; for the rest see the log.")


def service_address(root: str) -> str:
    with open(os.path.join(root, "keys", "registration.json"), encoding="utf-8") as fh:
        return json.load(fh)["service_address"]


def check_registration(net: Dict[str, Any], operator: str, service: str, rows: List[Dict[str, Any]]) -> List[Row]:
    """What the chain knows about this node. A failure here means it gets no orders or cannot answer them."""
    out, chain = [], Chain(net)
    try:
        # An address has no account until it receives coins, and without one nothing it signs is accepted.
        ok = chain.has_account(service)
        out.append(Row(PASS if ok else FAIL, "service-account", f"服务地址 {service} {'在链上有账户' if ok else '在链上还没有账户，节点发不出任何交易'}",
                       f"Service address {service} {'has an account on chain' if ok else 'has no account on chain yet, so the node cannot send any transaction'}",
                       "" if ok else "给这个地址转一小笔 USDC，例如 1 USDC，到账后重试。", "" if ok else "Send it a small amount of USDC, for example 1 USDC, and try again once it has arrived."))
        if chain.material_endpoint_missing(operator):
            out.append(Row(WARN, "material-endpoint", "The chain now asks nodes to publish where their audit material is served. It is not published, so the node will take no orders.", "The chain now asks nodes to publish where their audit material is served. It is not published, so the node will take no orders.",
                           "Start the node, find the line 'material endpoint: publish it' in its log, and send what it says with your operator wallet.", "Start the node, find the line 'material endpoint: publish it' in its log, and send what it says with your operator wallet."))
        known = chain.service_key(operator)
        if known and known != service:
            out.append(Row(FAIL, "service-key", f"The chain has the service address {known} for this operator, not this machine's {service}.", f"The chain has the service address {known} for this operator, not this machine's {service}.",
                           "One operator address is one node: use another operator address, or restore the original key.", "One operator address is one node: use another operator address, or restore the original key."))
        bond = chain.bond(operator)
        if not bond or int(bond.get("active_bond", 0)) == 0:
            return out + [Row(FAIL, "bond", "链上没有这个节点的保证金，还没注册。", "The chain has no bond for this node; it is not registered.",
                        "按 ./node.sh next-steps 操作。", "Follow ./node.sh next-steps.")]
        paused = bond.get("dispatch_paused")
        out.append(Row(FAIL if paused else PASS, "bond", f"保证金 {int(bond['active_bond']) / 1e6:,.2f} USDC" + ("，但派单已暂停" if paused else ""),
                       f"Bond {int(bond['active_bond']) / 1e6:,.2f} USDC" + (", but dispatch is paused" if paused else ""),
                       "有待执行的处罚、停机或正在解押，先处理。" if paused else "", "A penalty, a jail or an unbonding is pending; resolve it first." if paused else ""))
        for r in rows:
            name = r["model"]
            support = chain.model_support(operator, r["chain_model_id"])
            ok = bool(support and support.get("declared_support"))
            fresh = ok and bool(support.get("support_active"))
            out.append(Row(PASS if fresh else WARN if ok else FAIL, "model-support", f"{name}：{'支持声明有效' if fresh else '已声明，还没生效或已过期' if ok else '没有声明支持'}",
                           f"{name}: {'support is active' if fresh else 'declared, not active yet or expired' if ok else 'support is not declared'}",
                           "" if fresh else "刚声明的等下一个周期；过期的重新声明一次（./node.sh next-steps）。",
                           "" if fresh else "If just declared, wait for the next epoch; if expired, declare it again (./node.sh next-steps)."))
            env = chain.env_class(operator, r["chain_model_id"])
            state = env.get("state") or {}
            ok = bool(env.get("declared")) and state.get("env_class_id") == r["env_class_id"] and bool(env.get("allowed_for_model"))
            out.append(Row(PASS if ok else FAIL, "env-class", f"{name}：硬件环境类{'一致' if ok else '没有声明或不一致；节点会一直不接单，而且不报错'}",
                           f"{name}: environment class {'matches' if ok else 'not declared or different; the node would never take orders and would not say why'}",
                           "" if ok else "按 ./node.sh next-steps 声明环境类。", "" if ok else "Declare it as shown by ./node.sh next-steps."))
    except (ChainError, KeyError, ValueError) as err:
        out.append(Row(FAIL, "registration", f"查询注册状态失败：{err}", f"Could not read the registration: {err}"))
    return out


# check_engine comes first: it reads what the engine asks of the machine.
CHECKS: List[Callable[[Target], List[Row]]] = [check_engine, check_system, check_gpu, check_resources, check_memory_disk, check_ports, check_network]


def groups(t: Target) -> Dict[Any, List[Dict[str, Any]]]:
    """The rows that fit this machine, by what one node can run together: one engine package, one registration
    file and one environment class, because the chain keeps a single class per operator."""
    out: Dict[Any, List[Dict[str, Any]]] = {}
    for r in fitting_rows(t):
        package = packages.engine_package(t.table, r)[0]
        out.setdefault((r["package"], r["registry_sha256"], r["env_class_id"], package and package["sha256"]), []).append(r)
    return out


def settle_models(t: Target) -> None:
    """Without --models: what is open to everybody and can be installed here, if that is a single choice."""
    if t.models:
        return
    free = [g for key, rows in groups(t).items() if key[3] for g in [[r for r in rows if not why_not_open(t.table, r)]] if g]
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


MARK = {PASS: "✓ 通过/pass", WARN: "! 警告/warn", FAIL: "✗ 不合格/fail"}


def show(rows: List[Row]) -> bool:
    """Prints the rows; true when none failed."""
    for r in rows:
        print(f"{MARK[r.level]}  [{r.name}] {text(r.zh, r.en)}")
        if r.level != PASS and (r.fix_zh or r.fix_en):
            print("   → " + text(r.fix_zh, r.fix_en, "\n   → "))
    count = {lv: sum(r.level == lv for r in rows) for lv in (PASS, WARN, FAIL)}
    print("\n" + text(f"通过 {count[PASS]}，警告 {count[WARN]}，不合格 {count[FAIL]}", f"{count[PASS]} passed, {count[WARN]} warnings, {count[FAIL]} failed", " / "))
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
        fact("Public port", "Public port", f"{t.public_host}:{t.public_port}" if t.public_host else "-", *(("not usable", "not usable") if unusable else ("not tested from outside", "not tested from outside") if t.public_host else ("not given", "not given")),
             "✗" if unusable else "!")
    if t.net is not None and fit and not registered:
        try:
            terms = Chain(t.net).terms(fit)
            share = terms["order_multiple"]
            fact("Least bond", "Least bond", usdc(terms["min_bond"]), *((f"one order is at most 1/{share} of the bond", f"one order is at most 1/{share} of the bond") if share else ("", "")))
        except (ChainError, KeyError, ValueError, TypeError) as err:
            fact("Least bond", "Least bond", "?", "the chain could not be read", "the chain could not be read", "!")
    if failed:
        fact("Blocking", "Blocking", ", ".join(dict.fromkeys(r.name for r in failed)), "see the failed checks below", "see the failed checks below", "✗")
    if qualifies and not registered:
        line("Only you can: 1. open the port; 2. fund your operator wallet; 3. sign one or two transactions",
             "Only you can: 1. open the port; 2. fund your operator wallet; 3. sign one or two transactions")
    print("\n== " + text("All checks", "All checks", " / "))


def report(t: Target, chain_rows: Optional[List[Row]] = None) -> bool:
    """Runs the checks and prints the verdict, then every row. chain_rows: the registration of an installed node."""
    print(text("Checking, about half a minute...", "Checking, about half a minute...", " / "), flush=True)
    rows = examine(t) + (chain_rows or [])
    verdict(t, rows, registered=chain_rows is not None and not any(r.level == FAIL for r in chain_rows))
    return show(rows)


def as_json(rows: List[Row]) -> List[Dict[str, str]]:
    return [asdict(r) for r in rows]
