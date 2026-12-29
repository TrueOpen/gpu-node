"""Safe node updates: check-update, upgrade (with fail-closed drain & auto-rollback), and downgrade.

A running node with a bond must never be stopped while active orders,
in-flight generations, or open audit panel duties exist, unless the operator
explicitly passes --force-drain. Any failure after stopping automatically rolls
back to the previous working version and restarts it so owed audit material
continues to be served.
"""
from __future__ import annotations

import copy
import http.client
import json
import math
import os
import pathlib
import re
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from . import chain, connection, doctor, engine, fetch, hostinfo, install, packages, plan, porttest, relay, services, table as tables, upgrade
from .journal import Journal, require_own
from .ui import Refused, say, step

DEFAULT_DRAIN_TIMEOUT_S = 900
DEFAULT_HEALTH_TIMEOUT_S = 120
DRAIN_POLL_S = 2.0
HEALTH_POLL_S = 1.0
HTTP_TIMEOUT_S = 5.0

METRIC_BUILD_INFO = "cortex_build_info"
METRIC_INTAKE_ACCEPTING = "cortex_intake_gate_accepting"
METRIC_TASK_QUEUE_ROWS = "cortex_task_queue_rows"
METRIC_ENGINE_IN_FLIGHT = "cortex_diffusion_engine_generations_in_flight"
METRIC_PANEL_OPEN_DUTIES = "cortex_panel_open_duties"

_METRIC_NAME = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*$")


class _UnixHTTPConnection(http.client.HTTPConnection):
    """Minimal stdlib HTTP/1.1 client over an AF_UNIX socket."""

    def __init__(self, uds_path: str, timeout: float = HTTP_TIMEOUT_S):
        super().__init__("localhost", timeout=timeout)
        self._uds_path = uds_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._uds_path)
        self.sock = sock


def parse_prometheus(body: str) -> Dict[str, List[float]]:
    """Parses Prometheus text exposition format into {metric_name: [values...]}. Raises ValueError on bad syntax or NaN/Inf."""
    samples: Dict[str, List[float]] = {}
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # Locate metric name and optional {...} label set, handling quoted strings inside braces.
        idx = 0
        n = len(line)
        while idx < n and line[idx] not in ("{", " ", "\t"):
            idx += 1
        name = line[:idx]
        if not _METRIC_NAME.fullmatch(name):
            raise ValueError(f"invalid metric name: {name!r}")
        if idx < n and line[idx] == "{":
            idx += 1
            in_quote = False
            escaped = False
            while idx < n:
                ch = line[idx]
                if in_quote:
                    if escaped:
                        escaped = False
                    elif ch == "\\":
                        escaped = True
                    elif ch == '"':
                        in_quote = False
                else:
                    if ch == '"':
                        in_quote = True
                    elif ch == "}":
                        idx += 1
                        break
                idx += 1
            else:
                raise ValueError(f"unterminated label set in {line!r}")
        rest = line[idx:].strip()
        if not rest:
            raise ValueError(f"missing value in {line!r}")
        val_str = rest.split()[0]
        val = float(val_str)
        if math.isnan(val) or math.isinf(val):
            if name.startswith("cortex_"):
                raise ValueError(f"non-finite metric value for {name}: {val_str!r}")
            continue
        samples.setdefault(name, []).append(val)
    return samples


def read_metrics(health_port: int, timeout_s: float = HTTP_TIMEOUT_S) -> Tuple[Optional[Dict[str, List[float]]], str]:
    """Reads and parses GET http://127.0.0.1:<health_port>/metrics. Fail-closed on non-200 or parse error."""
    url = f"http://127.0.0.1:{health_port}/metrics"
    try:
        with urllib.request.urlopen(url, timeout=timeout_s) as resp:
            if resp.status != 200:
                return None, f"/metrics returned HTTP {resp.status}"
            body = resp.read(4 << 20).decode("utf-8", errors="strict")
    except urllib.error.HTTPError as err:
        return None, f"/metrics returned HTTP {err.code}"
    except (OSError, ValueError, http.client.HTTPException) as err:
        return None, f"/metrics unreachable: {err}"
    try:
        samples = parse_prometheus(body)
    except ValueError as err:
        return None, f"/metrics parse error: {err}"
    if METRIC_BUILD_INFO not in samples:
        return None, "/metrics response missing cortex_build_info"
    return samples, ""


def read_uds_active_tasks(uds_path: str, timeout_s: float = HTTP_TIMEOUT_S) -> Tuple[Optional[int], str]:
    """Calls POST /v1/task/list over the admin UDS. Fail-closed on any transport, HTTP, or schema error."""
    if not os.path.exists(uds_path):
        return None, f"admin socket missing: {uds_path}"
    conn = _UnixHTTPConnection(uds_path, timeout=timeout_s)
    try:
        payload = b'{"status":"all","limit":500}'
        conn.request("POST", "/v1/task/list", body=payload, headers={"Content-Type": "application/json", "Content-Length": str(len(payload))})
        resp = conn.getresponse()
        raw = resp.read(4 << 20)
        if resp.status != 200:
            return None, f"admin UDS /v1/task/list returned HTTP {resp.status}"
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or "rows" not in data:
            return None, "admin UDS /v1/task/list response missing rows field"
        rows = data["rows"]
        if rows is not None and not isinstance(rows, list):
            return None, "admin UDS /v1/task/list rows field is not a list"
        return len(rows or []), ""
    except (OSError, ValueError, http.client.HTTPException) as err:
        return None, f"admin UDS /v1/task/list failed: {err}"
    finally:
        conn.close()


def drain_snapshot(cfg: Dict[str, Any]) -> Tuple[bool, str]:
    """Checks both Prometheus /metrics and admin UDS /v1/task/list. Both must be readable and report zero active work."""
    samples, m_err = read_metrics(cfg["ports"]["health"])
    if samples is None:
        return False, m_err
    uds_path = os.path.join(cfg["root"], "run", "cortexd.sock")
    active_rows, u_err = read_uds_active_tasks(uds_path)
    if active_rows is None:
        return False, u_err

    intake = samples.get(METRIC_INTAKE_ACCEPTING)
    raw_cfg = _read_cortexd_yaml(cfg["root"])
    has_intake_gate = bool(((raw_cfg.get("dispatch") or {}).get("intake_gate") or {}).get("file"))
    if has_intake_gate and intake is None:
        return False, f"{METRIC_INTAKE_ACCEPTING} missing from /metrics while intake_gate is configured"
    if intake is not None and any(v != 0.0 for v in intake):
        return False, f"{METRIC_INTAKE_ACCEPTING} is non-zero (pause not yet effective)"

    queue_series = samples.get(METRIC_TASK_QUEUE_ROWS, [])
    if any(v != 0.0 for v in queue_series):
        return False, f"{METRIC_TASK_QUEUE_ROWS} has {sum(queue_series):g} active row(s)"

    in_flight = samples.get(METRIC_ENGINE_IN_FLIGHT)
    if in_flight is not None and any(v != 0.0 for v in in_flight):
        return False, f"{METRIC_ENGINE_IN_FLIGHT} is {sum(in_flight):g}"

    panel = samples.get(METRIC_PANEL_OPEN_DUTIES)
    if panel is not None and any(v != 0.0 for v in panel):
        return False, f"{METRIC_PANEL_OPEN_DUTIES} is {sum(panel):g}"

    if active_rows > 0:
        return False, f"admin UDS /v1/task/list reports {active_rows} active task(s)"

    return True, "drained"


def wait_drain(cfg: Dict[str, Any], timeout_s: int = DEFAULT_DRAIN_TIMEOUT_S, force_drain: bool = False, poll_s: float = DRAIN_POLL_S) -> None:
    """Pauses intake and waits until all 5 drain signals report zero. On timeout, keeps state/pause active and refuses."""
    pause = os.path.join(cfg["root"], "state", "pause")
    os.makedirs(os.path.dirname(pause), exist_ok=True)
    open(pause, "w").close()
    if force_drain:
        say("--force-drain set: skipping active-order drain. Stopping with open orders or panel duties may slash your bond.",
            "--force-drain set: skipping active-order drain. Stopping with open orders or panel duties may slash your bond.", "!")
        return
    deadline = time.monotonic() + max(0, timeout_s)
    last_reason = "not checked"
    while True:
        drained, reason = drain_snapshot(cfg)
        if drained:
            say("All active orders, generations and panel duties are drained.", "All active orders, generations and panel duties are drained.", "✓")
            return
        last_reason = reason
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(poll_s, remaining))
    # Never auto-unpause on drain timeout: keep state/pause active so in-flight work can finish safely.
    raise Refused(
        f"Drain timed out after {timeout_s}s ({last_reason}). The node was NOT stopped and remains paused (state/pause kept active) so in-flight work can finish. Re-run ./node.sh upgrade --root {cfg['root']} once drained, or run ./node.sh resume --root {cfg['root']} to take orders again.",
        f"Drain timed out after {timeout_s}s ({last_reason}). The node was NOT stopped and remains paused (state/pause kept active) so in-flight work can finish. Re-run ./node.sh upgrade --root {cfg['root']} once drained, or run ./node.sh resume --root {cfg['root']} to take orders again.",
    )


def _read_cortexd_yaml(root: str) -> Dict[str, Any]:
    path = pathlib.Path(root, "etc", "cortexd.yaml")
    if not path.is_file():
        return {}
    lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if not ln.lstrip().startswith("#")]
    try:
        data = json.loads("\n".join(lines))
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


def is_ram_only_material(cfg: Dict[str, Any]) -> bool:
    """True if cortexd.yaml configures memory-only audit material (no disk copy persistence)."""
    raw = _read_cortexd_yaml(cfg["root"])
    am = raw.get("audit_material")
    if not isinstance(am, dict) or not am.get("enabled"):
        return False
    if am.get("memory_only") is True:
        return True
    signer = raw.get("signer") if isinstance(raw.get("signer"), dict) else {}
    has_disk_key = bool(am.get("disk_key_file") or signer.get("password_file") or signer.get("password_env"))
    return not has_disk_key


def check_ram_only_bond(cfg: Dict[str, Any], confirm_ram_stop: bool = False) -> None:
    """Blocks stopping a RAM-only audit-material node with a bond on chain unless --confirm-ram-stop is passed."""
    if not is_ram_only_material(cfg):
        return
    held = 0
    chain_err = ""
    try:
        bond = chain.Chain(cfg["net"]).bond(cfg["operator"]) or {}
        held = int(bond.get("active_bond") or 0) + int(bond.get("pending_unbonding_total") or 0)
    except (chain.ChainError, ValueError, KeyError) as err:
        chain_err = str(err)
    if not held and not chain_err:
        return
    detail = f"a bond of {doctor.usdc(held)} is on chain" if held else f"the chain could not be reached ({chain_err})"
    msg = (f"This node keeps audit material in memory only and {detail}. Stopping cortexd/engine clears in-memory audit material "
           "for recently delivered orders whose audit window is still open, which can slash your bond.")
    if not confirm_ram_stop:
        raise Refused(msg + " Wait for open audit windows to close, or pass --confirm-ram-stop to proceed.",
                      msg + " Wait for open audit windows to close, or pass --confirm-ram-stop to proceed.")
    say(msg + " Proceeding because --confirm-ram-stop was given.", msg + " Proceeding because --confirm-ram-stop was given.", "!")


def _http_200(url: str, timeout_s: float = HTTP_TIMEOUT_S) -> Tuple[bool, str]:
    try:
        with urllib.request.urlopen(url, timeout=timeout_s) as resp:
            return (resp.status == 200, f"HTTP {resp.status}")
    except urllib.error.HTTPError as err:
        return False, f"HTTP {err.code}"
    except (OSError, ValueError, http.client.HTTPException) as err:
        return False, str(err)


def wait_healthy(cfg: Dict[str, Any], timeout_s: int = DEFAULT_HEALTH_TIMEOUT_S, poll_s: float = HEALTH_POLL_S) -> Tuple[bool, str]:
    """Waits for all services active, engine health HTTP 200, and cortexd /readyz HTTP 200. Fails immediately on failed state."""
    mgr = services.manager(cfg)
    engine_url = f"http://127.0.0.1:{cfg['ports']['engine']}{cfg['connection']['health']['path']}"
    ready_url = f"http://127.0.0.1:{cfg['ports']['health']}/readyz"
    deadline = time.monotonic() + max(0, timeout_s)
    last_reason = "not checked"
    while True:
        states = mgr.status()
        failed_svcs = [name for name, st in states.items() if st == "failed"]
        if failed_svcs:
            return False, f"service(s) entered failed state: {', '.join(failed_svcs)}"
        inactive = [name for name, st in states.items() if st != "active"]
        if inactive:
            last_reason = f"service(s) not active yet: {', '.join(f'{k}={states[k]}' for k in inactive)}"
        else:
            eng_ok, eng_msg = _http_200(engine_url)
            if not eng_ok:
                last_reason = f"engine health check failed ({eng_msg})"
            else:
                node_ok, node_msg = _http_200(ready_url)
                if node_ok:
                    return True, "healthy"
                last_reason = f"node /readyz not ready ({node_msg})"
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False, f"health check timed out after {timeout_s}s: {last_reason}"
        time.sleep(min(poll_s, remaining))


@dataclass
class UpdatePlan:
    net: Dict[str, Any]
    table: Dict[str, Any]
    rows: List[Dict[str, Any]]
    specs: List[Dict[str, Any]]
    maker: Dict[str, Any]
    link: Dict[str, Any]
    engine_package: Dict[str, Any]
    programs: Dict[str, Dict[str, str]]
    changes: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    env_class_changed: bool = False
    old_env_class: str = ""
    new_env_class: str = ""
    licence_changed: bool = False
    advisory_only: bool = False

    @property
    def has_changes(self) -> bool:
        return bool(self.changes)


def _bin_sha(root: str, name: str) -> str:
    path = os.path.join(root, "bin", name)
    return fetch.sha256_file(path) if os.path.isfile(path) else ""


def resolve_plan(cfg: Dict[str, Any], network_path: str = "", packages_dir: str = "", bin_dir: str = "", allow_advisory: bool = False) -> UpdatePlan:
    """Computes the exact upgrade diff without modifying anything on disk."""
    root = cfg["root"]
    net = tables.load_network(network_path) if network_path else copy.deepcopy(cfg["net"])
    if net["chain_id"] != cfg["net"]["chain_id"]:
        raise Refused(f"The network file is for chain {net['chain_id']}, but this node is installed for {cfg['net']['chain_id']}.",
                      f"The network file is for chain {net['chain_id']}, but this node is installed for {cfg['net']['chain_id']}.")

    advisory_only = False
    if packages_dir:
        table = packages.load(packages_dir)
    elif network_path and net.get("packages"):
        table = packages.load("", net.get("packages"))
    elif allow_advisory and not network_path:
        live = packages.current(cfg["package"])
        if live is not None:
            cat = packages.Catalog()
            cat.add(cfg["package"] + ".json", json.dumps(live).encode("utf-8"))
            table = cat.table
            advisory_only = True
        else:
            table = packages.load(os.path.join(root, "lib", "packages"))
    elif net.get("packages"):
        table = packages.load("", net.get("packages"))
    else:
        table = packages.load(os.path.join(root, "lib", "packages"))

    model_ids = [r["model"] for r in cfg["rows"]]
    for m in model_ids:
        tables.model(table, m)
    target = doctor.Target(
        table=table, root=root, models=model_ids, net=net, gpu_index=cfg["gpu"],
        accept_ask_first=True, accept_licences=True, installing=True, folder=packages_dir,
        public_host=cfg.get("public_host", ""), public_port=cfg.get("public_port", 18464),
        ports=tuple(cfg["ports"].values()), installed=True, relay=cfg.get("outbound_relay"),
    )
    rows = install.pick_rows(target)
    specs = [tables.model(table, r["model"]) for r in rows]
    maker = table["packages"][rows[0]["package"]]
    if maker["data"]["lifecycle"]["state"] not in ("testnet", "open"):
        raise Refused(f"Target package {rows[0]['package']} is {maker['data']['lifecycle']['state']} and cannot be installed.",
                      f"Target package {rows[0]['package']} is {maker['data']['lifecycle']['state']} and cannot be installed.")
    link = connection.check(maker["data"]["engine"]["connection"])
    pkg, why_zh, why_en = packages.engine_package(table, rows[0])
    if pkg is None:
        raise Refused(why_zh, why_en)
    rows = [{**r, "profile_kind": s["profile_kind"]} for r, s in zip(rows, specs)]

    programs: Dict[str, Dict[str, str]] = {}
    if bin_dir:
        for name in ("cortexd", "cortexctl"):
            path = os.path.join(bin_dir, name)
            if not os.path.isfile(path):
                raise Refused(f"--bin-dir holds no {name}.", f"--bin-dir holds no {name}.")
            programs[name] = {"url": path, "sha256": fetch.sha256_file(path)}
    elif (net.get("programs") or {}).get("cortexd", {}).get("url") and (net.get("programs") or {}).get("cortexctl", {}).get("url"):
        programs = {name: install.source_of(net, "programs", name) for name in ("cortexd", "cortexctl")}
    else:
        for name in ("cortexd", "cortexctl"):
            cur = os.path.join(root, "bin", name)
            if not os.path.isfile(cur):
                raise Refused(f"Installed binary missing: {cur}", f"Installed binary missing: {cur}")
            programs[name] = {"url": cur, "sha256": fetch.sha256_file(cur)}

    changes: Dict[str, Dict[str, Any]] = {}
    for name in ("cortexd", "cortexctl"):
        old_sha = _bin_sha(root, name)
        new_sha = programs[name]["sha256"]
        if old_sha != new_sha:
            changes[name] = {"from": old_sha[:12], "to": new_sha[:12]}
    old_eng = cfg["engine_package"]
    if old_eng["sha256"] != pkg["sha256"]:
        changes["engine"] = {"from": f"{old_eng['version']} ({old_eng['sha256'][:12]})", "to": f"{pkg['version']} ({pkg['sha256'][:12]})"}
    old_reg = cfg["rows"][0].get("registry_sha256")
    new_reg = rows[0].get("registry_sha256")
    if old_reg != new_reg:
        changes["registry"] = {"from": (old_reg or "-")[:12], "to": (new_reg or "-")[:12]}

    old_mh = cfg["rows"][0].get("manifest_sha256")
    new_mh = rows[0].get("manifest_sha256")
    old_pv = cfg["rows"][0].get("profile_version")
    new_pv = rows[0].get("profile_version")
    if old_mh != new_mh or old_pv != new_pv:
        changes["manifest"] = {"from": f"v{old_pv} ({(old_mh or '-')[:12]})", "to": f"v{new_pv} ({(new_mh or '-')[:12]})"}

    old_env = cfg["rows"][0].get("env_class_id") or ""
    new_env = rows[0].get("env_class_id") or ""
    env_changed = old_env != new_env
    if env_changed:
        changes["env_class_id"] = {"from": old_env, "to": new_env}

    mark = packages.licence_mark(maker["data"])
    try:
        accepted = pathlib.Path(doctor.accepted_file(root)).read_text().strip()
    except OSError:
        accepted = ""
    licence_changed = accepted != mark

    return UpdatePlan(
        net=net, table=table, rows=rows, specs=specs, maker=maker, link=link,
        engine_package=pkg, programs=programs, changes=changes,
        env_class_changed=env_changed, old_env_class=old_env, new_env_class=new_env,
        licence_changed=licence_changed, advisory_only=advisory_only,
    )


def check_update(cfg: Dict[str, Any], network_path: str = "", packages_dir: str = "", bin_dir: str = "", as_json: bool = False) -> int:
    """Read-only update comparison; touches nothing on the node."""
    up = resolve_plan(cfg, network_path=network_path, packages_dir=packages_dir, bin_dir=bin_dir, allow_advisory=True)
    summary = {
        "has_updates": up.has_changes,
        "advisory_only": up.advisory_only,
        "env_class_changed": up.env_class_changed,
        "licence_changed": up.licence_changed,
        "changes": up.changes,
    }
    if as_json:
        print(json.dumps(summary, indent=1))
        return 0
    if not up.has_changes:
        say("Already up to date.", "Already up to date.", "✓")
        return 0
    if up.advisory_only:
        say("Updates available (read from unpinned public registry; pass a pinned --network or official --packages folder to upgrade):",
            "Updates available (read from unpinned public registry; pass a pinned --network or official --packages folder to upgrade):", "!")
    else:
        say("Updates available:", "Updates available:", "!")
    for name, diff in up.changes.items():
        print(f"   - {name}: {diff['from']} -> {diff['to']}")
    if up.env_class_changed:
        say("WARNING: env_class_id changed; upgrading requires --allow-env-change and a new on-chain MsgDeclareOperatorEnvClass transaction.",
            "WARNING: env_class_id changed; upgrading requires --allow-env-change and a new on-chain MsgDeclareOperatorEnvClass transaction.", "!")
    if up.licence_changed:
        say("NOTE: model or engine licences changed; review with ./node.sh doctor and pass --accept-licences to upgrade.",
            "NOTE: model or engine licences changed; review with ./node.sh doctor and pass --accept-licences to upgrade.", "!")
    return 0


def _existing_tls_pin(root: str) -> str:
    cert = os.path.join(root, "secrets", "tls", "server.crt")
    if not os.path.isfile(cert):
        return ""
    pub = subprocess.run(["openssl", "x509", "-in", cert, "-pubkey", "-noout"], capture_output=True, check=True).stdout
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub, capture_output=True, check=True).stdout
    return fetch.hashlib.sha256(der).hexdigest()


def _stage_weights(items: List[fetch.Item], weights_dir: str, stage_weights_dir: str) -> List[fetch.Item]:
    """Downloads only missing/changed weights into stage_weights_dir while the node is still running."""
    needed: List[fetch.Item] = []
    for item in items:
        current = os.path.join(weights_dir, item.dest)
        if os.path.isfile(current) and fetch.sha256_file(current) == item.sha256:
            continue
        needed.append(item)
    if needed:
        fetch.fetch_weights(needed, stage_weights_dir)
    return needed


def _install_staged_weights(items: List[fetch.Item], stage_weights_dir: str, weights_dir: str, prev_weights_dir: str) -> None:
    """Moves staged weights into weights_dir, preserving displaced files in weights.previous."""
    for item in items:
        src = pathlib.Path(stage_weights_dir, item.dest)
        dst = pathlib.Path(fetch.assert_no_symlinks(weights_dir, item.dest))
        if dst.is_file():
            backup = pathlib.Path(prev_weights_dir, item.dest)
            if not backup.exists():
                backup.parent.mkdir(parents=True, exist_ok=True)
                os.replace(dst, backup)
        dst.parent.mkdir(parents=True, exist_ok=True)
        os.replace(src, dst)


def run_upgrade(
    cfg: Dict[str, Any],
    *,
    network_path: str = "",
    packages_dir: str = "",
    bin_dir: str = "",
    drain_timeout: int = DEFAULT_DRAIN_TIMEOUT_S,
    health_timeout: int = DEFAULT_HEALTH_TIMEOUT_S,
    keep_previous: bool = False,
    force_drain: bool = False,
    allow_env_change: bool = False,
    accept_licences: bool = False,
    accept_ask_first: bool = False,
    confirm_ram_stop: bool = False,
) -> int:
    """Zero-downtime preflight & pre-download -> pause & fail-closed drain -> snapshot & swap -> selftest -> health -> commit or auto-rollback."""
    root = cfg["root"]
    require_own(root)
    if upgrade.pending(root):
        raise Refused(
            f"An earlier upgrade under {root} was interrupted and is still pending. Run ./node.sh start --root {root} to recover before upgrading again.",
            f"An earlier upgrade under {root} was interrupted and is still pending. Run ./node.sh start --root {root} to recover before upgrading again.",
        )

    step("1/6 Pre-flight checks (node stays running)", "1/6 Pre-flight checks (node stays running)")
    up = resolve_plan(cfg, network_path=network_path, packages_dir=packages_dir, bin_dir=bin_dir, allow_advisory=False)
    if up.env_class_changed and not allow_env_change:
        raise Refused(
            f"Target package changes env_class_id ({up.old_env_class} -> {up.new_env_class}), which requires a new on-chain MsgDeclareOperatorEnvClass transaction. Re-run with --allow-env-change to proceed.",
            f"Target package changes env_class_id ({up.old_env_class} -> {up.new_env_class}), which requires a new on-chain MsgDeclareOperatorEnvClass transaction. Re-run with --allow-env-change to proceed.",
        )
    if up.licence_changed and not accept_licences:
        raise Refused(
            "Model or engine licences changed; review them with ./node.sh doctor and re-run with --accept-licences.",
            "Model or engine licences changed; review them with ./node.sh doctor and re-run with --accept-licences.",
        )

    # Check licences (non-commercial refusal), ask-first, GPU, memory/disk, on-chain registration before touching anything.
    target = doctor.Target(
        table=up.table, root=root, models=[r["model"] for r in up.rows], net=up.net, gpu_index=cfg["gpu"],
        accept_ask_first=accept_ask_first, accept_licences=accept_licences or not up.licence_changed,
        installing=True, folder=packages_dir, public_host=cfg.get("public_host", ""), public_port=cfg.get("public_port", 18464),
        ports=tuple(cfg["ports"].values()), installed=True, relay=cfg.get("outbound_relay"),
    )
    pre_rows = (
        doctor.check_licences(target)
        + doctor.check_gpu(target)
        + doctor.check_memory_disk(target)
        + doctor.check_resources(target)
        + doctor.check_on_chain(target)
    )
    pre_fails = [r for r in pre_rows if r.level == doctor.FAIL]
    if pre_fails:
        doctor.show(pre_fails)
        raise Refused("Pre-flight checks failed; the running node was not touched.",
                      "Pre-flight checks failed; the running node was not touched.")

    if not up.has_changes:
        say("Already up to date.", "Already up to date.", "✓")
        return 0

    mgr = services.manager(cfg)
    was_running = "active" in mgr.status().values()
    if was_running:
        check_ram_only_bond(cfg, confirm_ram_stop=confirm_ram_stop)

    # Refresh builders list while still running.
    try:
        builders = [b["address"] for b in chain.Chain(up.net).builders()]
    except chain.ChainError as err:
        raise Refused(f"Could not read the gateway list: {err}", f"Could not read the gateway list: {err}") from None

    new_cfg: Dict[str, Any] = {
        **copy.deepcopy(cfg),
        "engine": up.maker["data"]["engine"]["name"],
        "engine_package": up.engine_package,
        "connection": up.link,
        "telemetry_env": up.maker["data"]["privacy"]["telemetry_env"],
        "package": up.rows[0]["package"],
        "net": up.net,
        "rows": up.rows,
        "builders": builders,
        "max_opening_bytes": max(s["max_opening_bytes"] for s in up.specs),
    }

    step("2/6 Pre-downloading target artifacts (node stays running)", "2/6 Pre-downloading target artifacts (node stays running)")
    stage = os.path.join(root, "cache", "upgrade-stage")
    shutil.rmtree(stage, ignore_errors=True)
    os.makedirs(stage, exist_ok=True)

    archive = engine.fetch_package(new_cfg)
    target.engine_needs = archive.needs
    new_cfg["max_concurrency"] = archive.needs.get("max_concurrency", 1)
    new_cfg["container_runtime"] = bool(archive.needs.get("container_runtime"))
    late = [r for r in doctor.check_gpu(target) + doctor.check_memory_disk(target) + doctor.check_container_runtime(target) if r.level == doctor.FAIL]
    if late:
        doctor.show(late)
        shutil.rmtree(stage, ignore_errors=True)
        raise Refused("The target engine package asks for something this machine lacks; the running node was not touched.",
                      "The target engine package asks for something this machine lacks; the running node was not touched.")

    for name, source in up.programs.items():
        dest = os.path.join(stage, "bin", name)
        fetch.fetch_or_copy(source, dest, name)
        os.chmod(dest, 0o755)
    msrc: Optional[Dict[str, str]] = None
    if up.rows[0]["registry_url"]:
        staged_reg = os.path.join(stage, "registry.json")
        fetch.fetch_or_copy({"url": up.rows[0]["registry_url"], "sha256": up.rows[0]["registry_sha256"]}, staged_reg, "registry.json")
        entries = json.loads(pathlib.Path(staged_reg).read_text())["models"]
        weight_items = list(dict.fromkeys(i for r in up.rows for i in packages.weight_items(up.table, r, entries[r["registry_entry"]])))
    else:
        staged_reg = os.path.join(stage, "manifest.canonical.json")
        fetch.fetch_or_copy({"url": up.rows[0]["manifest_url"], "sha256": up.rows[0]["manifest_sha256"]}, staged_reg, "manifest.canonical.json")
        manifest_doc = json.loads(pathlib.Path(staged_reg).read_text())
        weight_items, msrc = packages.manifest_weight_items(up.table, up.rows[0], manifest_doc)
        new_cfg["manifest_source"] = msrc
    staged_weights = _stage_weights(weight_items, os.path.join(root, "weights"), os.path.join(stage, "weights"))

    pause_file = os.path.join(root, "state", "pause")
    was_paused = os.path.exists(pause_file)

    if was_running:
        step("3/6 Pausing intake and draining active work", "3/6 Pausing intake and draining active work")
        wait_drain(cfg, timeout_s=drain_timeout, force_drain=force_drain)
        mgr.stop()
    else:
        step("3/6 Node is stopped; skipping drain", "3/6 Node is stopped; skipping drain")

    # Keep intake paused while swapping, testing, and verifying health.
    open(pause_file, "w").close()
    journal = Journal(root)
    plan.clear(root)
    upgrade.begin(root, force=True)

    def rollback_and_restart(reason: str) -> int:
        say(f"Upgrade failed ({reason}); rolling back to the previous working version.",
            f"Upgrade failed ({reason}); rolling back to the previous working version.", "✗")
        try:
            services.manager(new_cfg).stop()
        except Exception:
            pass
        plan.clear(root)
        upgrade.undo_and_say(root, journal)
        if was_paused:
            open(pause_file, "w").close()
        elif os.path.exists(pause_file):
            os.unlink(pause_file)
        if was_running:
            restored = services.load(root)
            services.manager(restored).start()
            say("Restarted the previous working version so open audit material continues to be served.",
                "Restarted the previous working version so open audit material continues to be served.", "✓")
        shutil.rmtree(stage, ignore_errors=True)
        return 1

    try:
        step("4/6 Installing target version", "4/6 Installing target version")
        install.os_packages(connection.tunnelled(up.link))
        user = install.ensure_user()
        pathlib.Path(doctor.accepted_file(root)).write_text(packages.licence_mark(up.maker["data"]) + "\n")
        shutil.copytree(pathlib.Path(__file__).parent, os.path.join(root, "lib", "onboard"), dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__"))
        packages.save(up.table, new_cfg["package"], os.path.join(root, "lib", "packages"))
        for name in ("cortexd", "cortexctl"):
            dest = os.path.join(root, "bin", name)
            shutil.copy2(os.path.join(stage, "bin", name), dest + ".new")
            os.chmod(dest + ".new", 0o755)
            os.replace(dest + ".new", dest)
        reg_name = "registry.json" if up.rows[0]["registry_url"] else "manifest.canonical.json"
        reg_dest = os.path.join(root, "registry", reg_name)
        shutil.copy2(staged_reg, reg_dest + ".new")
        os.replace(reg_dest + ".new", reg_dest)
        if staged_weights:
            _install_staged_weights(staged_weights, os.path.join(stage, "weights"), os.path.join(root, "weights"), os.path.join(root, "weights.previous"))
        if msrc is not None:
            packages.write_hf_ref(os.path.join(root, "weights"), msrc["model_root"], msrc["revision"])
        engine.install(new_cfg, archive, journal)

        pin = _existing_tls_pin(root) if connection.tunnelled(up.link) else ""
        if connection.tunnelled(up.link) and not pin:
            pin = install.make_certificates(os.path.join(root, "secrets", "tls"), user)
        new_cfg["services"] = install.service_specs(new_cfg)
        journal.write(f"{root}/etc/cortexd.yaml", "# Written by deploy/onboarding. JSON is valid YAML.\n" + json.dumps(install.node_config(new_cfg, pin), indent=1) + "\n")
        if connection.tunnelled(up.link):
            journal.write(f"{root}/etc/stunnel.conf", install.stunnel_config(new_cfg))
        journal.write(f"{root}/state/install.json", json.dumps(new_cfg, indent=1) + "\n")
        services.manager(new_cfg).install(journal)

        step("5/6 Self-test with the real model", "5/6 Self-test with the real model")
        if not engine.selftest(new_cfg, up.maker):
            return rollback_and_restart("self-test did not pass")

        if was_running:
            step("6/6 Starting upgraded node and verifying health", "6/6 Starting upgraded node and verifying health")
            services.manager(new_cfg).start()
            ok, reason = wait_healthy(new_cfg, timeout_s=health_timeout)
            if not ok:
                return rollback_and_restart(reason)
        else:
            step("6/6 Finalizing (node remains stopped)", "6/6 Finalizing (node remains stopped)")
    except (Refused, OSError, subprocess.CalledProcessError, ValueError) as err:
        msg = err.en if isinstance(err, Refused) else str(err)
        return rollback_and_restart(msg)

    if keep_previous:
        upgrade.save_last_good(root, journal)
        say(f"Previous version saved in {upgrade.last_good_folder(root)} (keeps an extra copy of the engine, typically 7.5 GB+); run ./node.sh downgrade --root {root} to restore it.",
            f"Previous version saved in {upgrade.last_good_folder(root)} (keeps an extra copy of the engine, typically 7.5 GB+); run ./node.sh downgrade --root {root} to restore it.", "!")
    else:
        upgrade.finish(root)
        upgrade.clear_last_good(root)
    shutil.rmtree(stage, ignore_errors=True)
    if not was_paused and os.path.exists(pause_file):
        os.unlink(pause_file)
    say(f"Upgrade complete (engine {new_cfg['engine_package']['version']}).",
        f"Upgrade complete (engine {new_cfg['engine_package']['version']}).", "✓")
    if up.env_class_changed:
        say(f"env_class_id changed; run ./node.sh next-steps --root {root} to declare it on chain.",
            f"env_class_id changed; run ./node.sh next-steps --root {root} to declare it on chain.", "!")
    return 0


def run_downgrade(
    cfg: Dict[str, Any],
    *,
    drain_timeout: int = DEFAULT_DRAIN_TIMEOUT_S,
    health_timeout: int = DEFAULT_HEALTH_TIMEOUT_S,
    force_drain: bool = False,
    confirm_ram_stop: bool = False,
) -> int:
    """Safely restores state/last-good inside a full drain + before-upgrade transaction."""
    root = cfg["root"]
    require_own(root)
    if upgrade.pending(root):
        raise Refused(
            f"An earlier upgrade under {root} was interrupted and is still pending. Run ./node.sh start --root {root} to recover first.",
            f"An earlier upgrade under {root} was interrupted and is still pending. Run ./node.sh start --root {root} to recover first.",
        )
    if not upgrade.has_last_good(root):
        raise Refused(
            f"No saved previous version found under {upgrade.last_good_folder(root)}. Run ./node.sh upgrade with --keep-previous to enable downgrade.",
            f"No saved previous version found under {upgrade.last_good_folder(root)}. Run ./node.sh upgrade with --keep-previous to enable downgrade.",
        )

    mgr = services.manager(cfg)
    was_running = "active" in mgr.status().values()
    if was_running:
        check_ram_only_bond(cfg, confirm_ram_stop=confirm_ram_stop)

    pause_file = os.path.join(root, "state", "pause")
    was_paused = os.path.exists(pause_file)

    if was_running:
        step("1/4 Pausing intake and draining active work", "1/4 Pausing intake and draining active work")
        wait_drain(cfg, timeout_s=drain_timeout, force_drain=force_drain)
        mgr.stop()
    else:
        step("1/4 Node is stopped; skipping drain", "1/4 Node is stopped; skipping drain")

    open(pause_file, "w").close()
    journal = Journal(root)
    plan.clear(root)
    upgrade.begin(root, force=True)
    restored_cfg: Optional[Dict[str, Any]] = None

    def rollback_downgrade(reason: str) -> int:
        say(f"Downgrade failed ({reason}); restoring the pre-downgrade version.",
            f"Downgrade failed ({reason}); restoring the pre-downgrade version.", "✗")
        try:
            services.manager(restored_cfg or cfg).stop()
        except Exception:
            pass
        plan.clear(root)
        upgrade.undo_downgrade(root, journal)
        if was_paused:
            open(pause_file, "w").close()
        elif os.path.exists(pause_file):
            os.unlink(pause_file)
        if was_running:
            prev = services.load(root)
            services.manager(prev).start()
            say("Restarted the pre-downgrade version so open audit material continues to be served.",
                "Restarted the pre-downgrade version so open audit material continues to be served.", "✓")
        return 1

    try:
        step("2/4 Restoring saved previous version from state/last-good", "2/4 Restoring saved previous version from state/last-good")
        restored_cfg = upgrade.restore_last_good(root, journal)

        step("3/4 Checking self-test for restored version", "3/4 Checking self-test for restored version")
        table = packages.load(os.path.join(root, "lib", "packages"))
        maker = table["packages"][restored_cfg["package"]]
        if not engine.selftest(restored_cfg, maker):
            return rollback_downgrade("self-test did not pass for restored version")

        if was_running:
            step("4/4 Starting restored node and verifying health", "4/4 Starting restored node and verifying health")
            services.manager(restored_cfg).start()
            ok, reason = wait_healthy(restored_cfg, timeout_s=health_timeout)
            if not ok:
                return rollback_downgrade(reason)
        else:
            step("4/4 Finalizing (node remains stopped)", "4/4 Finalizing (node remains stopped)")
    except (Refused, OSError, subprocess.CalledProcessError, ValueError, KeyError) as err:
        msg = err.en if isinstance(err, Refused) else str(err)
        return rollback_downgrade(msg)

    upgrade.finish(root)
    upgrade.clear_last_good(root)
    if not was_paused and os.path.exists(pause_file):
        os.unlink(pause_file)
    say(f"Downgrade complete (engine {restored_cfg['engine_package']['version']}).",
        f"Downgrade complete (engine {restored_cfg['engine_package']['version']}).", "✓")
    return 0
