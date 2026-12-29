"""Command line: install, doctor, models, next-steps, start, stop, status, pause, resume, check-update, upgrade, downgrade, rollback."""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from typing import List, Optional

from . import chain, doctor, engine, gate, hostinfo, install, packages, plan, porttest, relay, rollout, services, table as tables, ui, upgrade
from .journal import Journal, require_own
from .ui import Refused, fail, say

DEFAULT_ROOT = "/opt/trueopen-gpu"
WAIT_S = 60
# Without these a start is pointless or impossible; everything else must not keep a registered node from delivering what it owes.
# These come and go with the network; the intake gate watches the chain by itself.
PASSING = ("chain", "chain-rpc", "chain-rest", "chain-fresh", "chain-lag", "gateway", "registration", "registration-file", "service-account")
VITAL = ("system", "root", "ramfs", "key-files", "chain-id", "service-key")


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="node.sh", description="TrueOpen GPU node: install, check and run")
    p.add_argument("--lang", choices=("zh", "en", "both"), default=None, help="output language (default both)")
    sub = p.add_subparsers(dest="command", required=True)

    def add(name: str, help_text: str) -> argparse.ArgumentParser:
        s = sub.add_parser(name, help=help_text)
        s.add_argument("--root", default=DEFAULT_ROOT, help=f"install directory, one per node (default {DEFAULT_ROOT})")
        return s

    for name, help_text in (("install", "check the machine, then install"), ("doctor", "check the machine only")):
        s = add(name, help_text)
        s.add_argument("--network", help="network file (see networks/trueopen-testnet-2.json)")
        s.add_argument("--models", default="", help="comma separated model ids; see the models command")
        s.add_argument("--gpu", type=int, default=0, help="GPU index")
        s.add_argument("--packages", default="", help="folder with model packages, only ever from a checkout of the official registry: a folder has no hash that vouches for it")
        s.add_argument("--accept-ask-first", action="store_true", help="TrueOpen has confirmed a model that is not open to everybody yet")
        s.add_argument("--accept-licences", action="store_true", help="you have read the licences the check lists, and agree")
        s.add_argument("--public-host", default="", help="address of this machine as seen from outside")
        s.add_argument("--public-port", type=int, default=0, help="port outside that reaches the audit key service (default: the same port)")
        s.add_argument("--port-base", type=int, default=18460, help="first of six consecutive local ports")
        s.add_argument("--outbound-relay", action="store_true", help="use an outbound L4 TLS-SNI reverse relay instead of opening an inbound public port (mutually exclusive with --public-host)")
        s.add_argument("--relay", action="append", default=[], metavar="HOST:PORT@SPKI", help="relay control endpoint as host:port@<64-hex-spki-sha256> (repeatable)")
        s.add_argument("--relay-domain", default="", help="base domain routed to the relay (wildcard DNS *.<domain> must point to the relay public IP)")
        s.add_argument("--relay-port", type=int, default=0, help="public TLS port on the relay (default 443)")
        s.add_argument("--relay-auth", choices=relay.AUTH_MODES, default="", help="relay auth mode: service_key (default) or token")
        s.add_argument("--relay-token-file", default="", help="path to mode 0600 shared secret file (>= 16 bytes) for --relay-auth token")
        s.add_argument("--relay-grace-ms", type=int, default=0, help="disconnect admission brake grace period in ms (5000-120000, default 30000)")
        if name == "install":
            s.add_argument("--bin-dir", default="", help="directory with cortexd and cortexctl you built, instead of the network file's programs")
            s.add_argument("--operator", required=True, help="your operator address; its private key is not needed here")
            s.add_argument("--bond", default="", help="bond in USDC, for the transaction you will sign; may be given later to next-steps")
            s.add_argument("--repair-engine", action="store_true", help="re-unpack and reinstall the engine package even if already installed, to repair damaged files")
        else:
            s.add_argument("--operator", default="", help="optional operator address to derive deterministic relay SNI during pre-install checks")
            s.add_argument("--json", action="store_true", help="machine readable output")
    s = add("models", "show which cards and models the packages support")
    s.add_argument("--packages", default="", help="folder with model packages")
    s.add_argument("--network", help="network file that names the packages")
    s = add("next-steps", "write the transactions to sign and show what is left")
    s.add_argument("--bond", default="", help="bond in USDC")
    for name, help_text in (("status", "state of the services"), ("pause", "take no new orders"), ("resume", "take orders again"),
                            ("container-ready", argparse.SUPPRESS), ("prepare-ram", argparse.SUPPRESS), ("gate", argparse.SUPPRESS), ("supervise", argparse.SUPPRESS)):
        add(name, help_text)
    s = add("port-test", "prove from another network that the public port can be reached; needed before the bond")
    s.add_argument("--minutes", type=int, choices=range(1, 11), default=porttest.MINUTES, metavar="1-10")
    s.add_argument("--bond", default="", help="bond in USDC, to write the file to sign right after")
    s.add_argument("--through-gateway", action="store_true", help="a device in front of this machine rewrites the caller's address, and you did call from another network")
    s = add("stop", "stop the node; pause it first")
    s.add_argument("--force", action="store_true", help="stop without a pause, even if orders are open")
    s = add("start", "check, then start the node")
    s.add_argument("--foreground", action="store_true", help="stay attached (container entrypoint)")
    s.add_argument("--wait", action="store_true", help="wait until the registration is complete, then start")
    s = add("check-update", "check whether a newer node binary, engine package, or registry is available")
    s.add_argument("--network", default="", help="pinned network file to compare against")
    s.add_argument("--packages", default="", help="official model packages folder to compare against")
    s.add_argument("--bin-dir", default="", help="local directory with cortexd and cortexctl binaries to compare against")
    s.add_argument("--json", action="store_true", help="machine readable output")
    s = add("upgrade", "safely drain, upgrade, self-test, verify health, or auto-rollback on failure")
    s.add_argument("--network", default="", help="pinned network file for the target version")
    s.add_argument("--packages", default="", help="official model packages folder for the target version")
    s.add_argument("--bin-dir", default="", help="local directory with target cortexd and cortexctl binaries")
    s.add_argument("--drain-timeout", type=int, default=rollout.DEFAULT_DRAIN_TIMEOUT_S, help="seconds to wait for active orders to drain before aborting (default 900)")
    s.add_argument("--health-timeout", type=int, default=rollout.DEFAULT_HEALTH_TIMEOUT_S, help="seconds to wait for post-upgrade health checks (default 120)")
    s.add_argument("--keep-previous", action="store_true", help="keep the previous working version in state/last-good for downgrade (~7.5 GB+ extra disk)")
    s.add_argument("--force-drain", action="store_true", help="skip active-order drain (risks slashing open orders)")
    s.add_argument("--allow-env-change", action="store_true", help="allow upgrading when env_class_id changed")
    s.add_argument("--accept-licences", action="store_true", help="accept updated model or engine licences")
    s.add_argument("--accept-ask-first", action="store_true", help="TrueOpen has confirmed a model that is not open to everybody yet")
    s.add_argument("--confirm-ram-stop", action="store_true", help="confirm stopping a memory-only audit-material node that has a bond on chain")
    s = add("downgrade", "safely drain and restore the previous version saved by upgrade --keep-previous")
    s.add_argument("--drain-timeout", type=int, default=rollout.DEFAULT_DRAIN_TIMEOUT_S, help="seconds to wait for active orders to drain before aborting (default 900)")
    s.add_argument("--health-timeout", type=int, default=rollout.DEFAULT_HEALTH_TIMEOUT_S, help="seconds to wait for post-downgrade health checks (default 120)")
    s.add_argument("--force-drain", action="store_true", help="skip active-order drain (risks slashing open orders)")
    s.add_argument("--confirm-ram-stop", action="store_true", help="confirm stopping a memory-only audit-material node that has a bond on chain")
    s = add("rollback", "undo the install; keys are kept")
    s.add_argument("--purge-weights", action="store_true", help="also delete the model files")
    s.add_argument("--force", action="store_true", help="although a bond is still on chain")
    return p


def make_target(a: argparse.Namespace) -> doctor.Target:
    net = tables.load_network(a.network) if a.network else None
    installed = os.path.exists(os.path.join(a.root, "state", "install.json"))
    if installed and not a.packages and not (net or {}).get("packages"):
        table = packages.load(os.path.join(a.root, "lib", "packages"))
    else:
        table = packages.load(a.packages, (net or {}).get("packages"))
    models = [m.strip() for m in a.models.split(",") if m.strip()]
    for m in models:
        tables.model(table, m)
    ports = tuple(a.port_base + i for i in range(len(install.PORTS)))
    relay_cfg = relay.build_config(
        outbound_relay=getattr(a, "outbound_relay", False),
        relay_specs=getattr(a, "relay", []),
        relay_domain=getattr(a, "relay_domain", ""),
        relay_port=getattr(a, "relay_port", 0),
        relay_auth=getattr(a, "relay_auth", ""),
        relay_token_file=getattr(a, "relay_token_file", ""),
        relay_grace_ms=getattr(a, "relay_grace_ms", 0),
        public_host=a.public_host,
        public_port=a.public_port,
        net=net,
        operator=getattr(a, "operator", ""),
    )
    return doctor.Target(table=table, root=a.root, models=models, net=net, gpu_index=a.gpu, accept_ask_first=a.accept_ask_first, accept_licences=a.accept_licences,
                         public_host=a.public_host, public_port=a.public_port or (relay_cfg["public_port"] if relay_cfg else ports[install.PORTS["keys"]]), ports=ports, installed=installed, folder=a.packages, relay=relay_cfg)


def target_of(cfg: dict) -> doctor.Target:
    """The checks for an installed node, with what the install was told. Its ask_first rows were accepted then."""
    return doctor.Target(table=packages.load(os.path.join(cfg["root"], "lib", "packages")), root=cfg["root"], models=[r["model"] for r in cfg["rows"]], net=cfg["net"], gpu_index=cfg["gpu"], accept_ask_first=True,
                         public_host=cfg.get("public_host", ""), public_port=cfg["public_port"], ports=tuple(cfg["ports"].values()), installed=True, proven_port=porttest.proven(cfg), relay=cfg.get("outbound_relay"))


def usdc_units(text: str) -> int:
    """"5000" or "0.5" in atomic units; 0 for an empty text."""
    if not text:
        return 0
    if not re.fullmatch(r"[0-9]+(\.[0-9]{1,6})?", text) or float(text) == 0:
        raise Refused("--bond takes an amount in USDC, for example 5000.", "--bond takes an amount in USDC, for example 5000.")
    whole, _, part = text.partition(".")
    return int(whole) * 10**6 + int(part.ljust(6, "0"))


def show_models(folder: str, network: Optional[str]) -> int:
    table = packages.load(folder, tables.load_network(network).get("packages") if network else None)
    names = {c["id"]: c["gpu_name"] for c in table["cards"]}
    here = {card["id"] for g in hostinfo.gpus() for card in [tables.card_for(table, g["name"], g["vram_mib"])] if card}
    for r in table["support"]:
        spec = tables.model(table, r["model"])
        if r["card"] is None or not (r["registered"] and r["calibrated"]) or spec["state"] in ("draft", "retired"):
            state = ui.text("cannot be installed", "cannot be installed", " / ")
        elif packages.engine_package(table, r)[0] is None:
            state = ui.text("no engine package", "no engine package", " / ")
        elif doctor.why_not_open(table, r):
            state = ui.text("ask TrueOpen first", "ask TrueOpen first", " / ")
        else:
            state = ui.text("open", "open", " / ")
        mine = "  ← " + ui.text("this machine", "this machine", " / ") if r["card"] in here and tables.cpu_ok(r, hostinfo.cpu_model()) else ""
        cpu = f" + CPU {r['cpu_model']}" if r.get("cpu_model") else ""
        print(f"{r['model']} ({r['network']})\n    {names.get(r['card'], '-')}{cpu}: {state}{mine}")
    for r in table["refused"]:
        say(r["zh"], r["en"], "!")
    say("Every card not listed is unsupported. The name must match exactly; Workstation and Max-Q editions are other cards.", "Every card not listed is unsupported. The name must match exactly; Workstation and Max-Q editions are other cards.")
    return 0


def start(cfg: dict, foreground: bool, wait: bool = False) -> int:
    mgr = services.manager(cfg)
    if "active" in mgr.status().values():
        say("Already running.", "Already running.")
        return 0
    if upgrade.pending(cfg["root"]):
        say("An upgrade was interrupted; going back to the version before it first.", "An upgrade was interrupted; going back to the version before it first.", "!")
        upgrade.undo_and_say(cfg["root"], Journal(cfg["root"]))
        cfg = services.load(cfg["root"])
        mgr = services.manager(cfg)
    tested, owes = engine.tested(cfg), registered(cfg)
    if not tested and not owes:
        raise Refused("The self-test has not passed, so nothing is started. Run the install again; it goes on with the self-test.", "The self-test has not passed, so nothing is started. Run the install again; it goes on with the self-test.")
    while True:
        chain_rows = doctor.check_registration(cfg["net"], cfg["operator"], doctor.service_address(cfg["root"]), cfg["rows"])
        lacking = [r for r in chain_rows if r.level == doctor.FAIL]
        if owes or not wait or not lacking or any(r.name == "service-key" for r in lacking):
            break
        say(f"{time.strftime('%H:%M')} waiting for the registration: {', '.join(r.name for r in lacking)}. Looking every minute, Ctrl-C to leave.", f"{time.strftime('%H:%M')} waiting for the registration: {', '.join(r.name for r in lacking)}. Looking every minute, Ctrl-C to leave.")
        time.sleep(WAIT_S)
    failed = doctor.failures(target_of(cfg), chain_rows)
    if failed and not owes:
        raise Refused("A check failed; nothing was started.", "A check failed; nothing was started.")
    vital = [name for name in failed if name in VITAL]
    if vital:
        raise Refused(f"Failed checks ({', '.join(vital)}) make a start impossible. Settle them soon: late audit material is penalised.", f"Failed checks ({', '.join(vital)}) make a start impossible. Settle them soon: late audit material is penalised.")
    lasting = [name for name in failed if name not in PASSING]
    if lasting or not tested:
        # Its orders may still be audited: late material costs part of the bond, so the node starts, but takes nothing new.
        open(os.path.join(cfg["root"], "state", "pause"), "w").close()
        say("This node is registered and may still owe audit material, so it is started anyway, but takes no new orders. " + ("" if tested else "The card, driver or engine is another one: run the install again for its self-test. ") + "When it is settled, run ./node.sh resume.",
            "This node is registered and may still owe audit material, so it is started anyway, but takes no new orders. " + ("" if tested else "The card, driver or engine is another one: run the install again for its self-test. ") + "When it is settled, run ./node.sh resume.", "!")
    public_notice(cfg)
    if foreground:
        return services.supervise(cfg)
    mgr.start()
    say("Started. Catching up with the chain takes a few minutes; watch ./node.sh status.", "Started. Catching up with the chain takes a few minutes; watch ./node.sh status.", "✓")
    return 0


def registered(cfg: dict) -> bool:
    """Does the chain know this very node, with a bond? Then it may have open orders. If the chain does not answer, what it said last."""
    note = os.path.join(cfg["root"], "state", "registered")
    try:
        there = chain.Chain(cfg["net"])
        known = there.service_key(cfg["operator"]) == doctor.service_address(cfg["root"]) and bool(there.bond(cfg["operator"]))
    except (chain.ChainError, OSError, ValueError, KeyError):
        return os.path.exists(note)
    if known:
        open(note, "w").close()
    elif os.path.exists(note):
        os.unlink(note)
    return known


def public_notice(cfg: dict) -> None:
    """What the public registry says today about the model and engine in use. Only a notice: that file is not pinned."""
    known = packages.current(cfg["package"])
    if known is None:
        say("The current package in the public registry could not be read, so it is not known whether the model or engine was withdrawn.", "The current package in the public registry could not be read, so it is not known whether the model or engine was withdrawn.", "!")
        return
    then = {"finish_then_stop": ("finish the open orders, then stop", "finish the open orders, then stop"), "stop_now": ("stop taking orders now", "stop taking orders now")}.get(known["engine"]["on_withdrawal"], ("not stated", "not stated"))
    for p in known["engine"]["packages"] or []:
        if p["sha256"] == cfg["engine_package"]["sha256"] and p["withdrawn"]:
            say(f"The engine in use, {p['version']}, was withdrawn on {p['withdrawn']['on']}: {p['withdrawn']['reason']}. Asked of you: {then[1]}. Begin with ./node.sh pause.", f"The engine in use, {p['version']}, was withdrawn on {p['withdrawn']['on']}: {p['withdrawn']['reason']}. Asked of you: {then[1]}. Begin with ./node.sh pause.", "✗")
    if known["lifecycle"]["state"] in ("retired", "draft"):
        say("This model was retired. Begin with ./node.sh pause and finish the open orders.", "This model was retired. Begin with ./node.sh pause and finish the open orders.", "✗")
    rows = cfg.get("rows") or []
    if rows:
        row = rows[0]
        key, value = ("env_class_ids", row["env_class_id"]) if row.get("env_class_id") else ("chain_model_ids", row["chain_model_id"])
        good = [p for p in known["engine"]["packages"] or [] if p["withdrawn"] is None and value in (p.get(key) or [])]
        if good:
            newest = max(enumerate(good), key=lambda item: (item[1]["published_on"], item[0]))[1]
            if newest["sha256"] != cfg["engine_package"]["sha256"]:
                say(f"A newer engine package ({newest['version']}) is published in the public registry; run ./node.sh check-update --root {cfg['root']} to inspect.",
                    f"A newer engine package ({newest['version']}) is published in the public registry; run ./node.sh check-update --root {cfg['root']} to inspect.", "!")


def refuse_with_bond(cfg: dict) -> None:
    """A rollback removes the material of orders in memory. With a bond on chain, such an order may still be audited."""
    try:
        bond = chain.Chain(cfg["net"]).bond(cfg["operator"]) or {}
        held = int(bond.get("active_bond") or 0) + int(bond.get("pending_unbonding_total") or 0)
    except (chain.ChainError, ValueError) as err:
        raise Refused(f"The chain could not be read, so it is not known whether a bond is left: {err}. Add --force if you are sure no order is open.",
                      f"The chain could not be read, so it is not known whether a bond is left: {err}. Add --force if you are sure no order is open.") from None
    if held:
        raise Refused(f"A bond of {doctor.usdc(held)} is still on chain. A rollback removes the audit material of orders, and an order that is still audited then costs part of it. Withdraw the bond first, or add --force if you are sure no order is open.",
                      f"A bond of {doctor.usdc(held)} is still on chain. A rollback removes the audit material of orders, and an order that is still audited then costs part of it. Withdraw the bond first, or add --force if you are sure no order is open.")


def engine_answers(cfg: dict) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{cfg['ports']['engine']}{cfg['connection']['health']['path']}", timeout=5) as resp:
            return resp.status == 200
    except (OSError, ValueError):
        return False


def status(cfg: dict) -> int:
    states = services.manager(cfg).status()
    for name, state in states.items():
        print(f"{name}: {state}")
    if states.get("engine") == "failed":
        say("The engine stopped for good: this machine or a file is not the registered one, or a setting is wrong; restarting does not help. Read its log, settle it, then stop and start.", "The engine stopped for good: this machine or a file is not the registered one, or a setting is wrong; restarting does not help. Read its log, settle it, then stop and start.", "✗")
    elif states.get("engine") == "active" and not engine_answers(cfg):
        say("The engine does not answer yet. At the first start it compares all model files, which can take minutes.", "The engine does not answer yet. At the first start it compares all model files, which can take minutes.", "!")
    public_notice(cfg)
    row = doctor.check_ready(f"http://127.0.0.1:{cfg['ports']['health']}")
    print(f"{doctor.MARK[row.level]}  {ui.text(row.zh, row.en)}")
    try:
        with open(os.path.join(cfg["root"], "run", "intake.json")) as fh:
            sig = json.load(fh)
        say(f"Intake gate: {'open' if sig['accept'] else 'closed'} ({sig['reason']})", f"Intake gate: {'open' if sig['accept'] else 'closed'} ({sig['reason']})")
    except (OSError, ValueError, KeyError):
        say("Intake gate: no signal, the node takes no orders.", "Intake gate: no signal, the node takes no orders.")
    return 0 if row.level == doctor.PASS else 1


def run(a: argparse.Namespace) -> int:
    if a.command == "models":
        return show_models(a.packages, a.network)
    if a.command == "install":
        # First of all: whatever stops this install, no older file may be left to be signed by mistake.
        require_own(a.root)
        if Journal(a.root).entries:
            plan.clear(a.root)
        return install.install(make_target(a), a.operator, a.port_base, a.bin_dir, usdc_units(a.bond), a.repair_engine)
    if a.command == "doctor":
        target = make_target(a)
        if target.installed:
            # What was installed decides what is checked, unless told otherwise.
            known = target_of(services.load(a.root))
            target.net, target.models = target.net or known.net, target.models or known.models
            target.public_host, target.public_port, target.accept_ask_first, target.proven_port = known.public_host, known.public_port, True, known.proven_port
            if target.relay is None:
                target.relay = known.relay
        chain_rows = None
        if target.installed:
            cfg = services.load(a.root)
            chain_rows = doctor.check_registration(cfg["net"], cfg["operator"], doctor.service_address(a.root), cfg["rows"])
        if a.json:
            rows = doctor.examine(target) + (chain_rows or [])
            print(json.dumps(doctor.as_json(rows), ensure_ascii=False, indent=1))
            return 1 if any(r.level == doctor.FAIL for r in rows) else 0
        return 0 if doctor.report(target, chain_rows) else 1
    if a.command == "rollback":
        path = os.path.join(a.root, "state", "install.json")
        cfg = services.load(a.root) if os.path.exists(path) else {"root": a.root, "instance": services.instance_of(a.root), "services": [], "systemd": hostinfo.has_systemd()}
        mgr = services.manager(cfg)
        if "active" in mgr.status().values():
            raise Refused("The node is running. ./node.sh pause first, let its orders finish, then ./node.sh stop.", "The node is running. ./node.sh pause first, let its orders finish, then ./node.sh stop.")
        if "net" in cfg and not a.force:
            refuse_with_bond(cfg)
        plan.clear(a.root)
        Journal(a.root).rollback(mgr, a.purge_weights)
        upgrade.finish(a.root)
        upgrade.clear_last_good(a.root)
        say("Rolled back.", "Rolled back.", "✓")
        return 0
    cfg = services.load(a.root)
    if a.command == "next-steps":
        plan.clear(a.root)
    pause = os.path.join(a.root, "state", "pause")
    if a.command == "next-steps":
        if not engine.tested(cfg):
            raise Refused("The self-test has not passed; do not pay a bond yet. Run the install again; it goes on with the self-test.", "The self-test has not passed; do not pay a bond yet. Run the install again; it goes on with the self-test.")
        plan.next_steps(cfg, usdc_units(a.bond), Journal(a.root))
    elif a.command == "port-test":
        if not porttest.run(cfg, a.minutes, a.through_gateway):
            return 1
        if engine.tested(cfg):
            plan.next_steps(cfg, usdc_units(a.bond), Journal(a.root))
    elif a.command == "container-ready":
        # After a restart of the container: nothing to install, only the owner of the files to set.
        if not upgrade.pending(a.root) and not engine.tested(cfg) and not registered(cfg):
            return 1
        install.make_folders(a.root, install.ensure_user())
    elif a.command == "start":
        return start(cfg, a.foreground, a.wait)
    elif a.command == "stop":
        mgr = services.manager(cfg)
        if "active" in mgr.status().values() and not os.path.exists(pause) and not a.force:
            raise Refused("The node still takes orders. ./node.sh pause first and let its orders and audits finish, or the bond may be cut. Add --force if you are sure none are open.",
                          "The node still takes orders. ./node.sh pause first and let its orders and audits finish, or the bond may be cut. Add --force if you are sure none are open.")
        mgr.stop()
        say("Stopped.", "Stopped.", "✓")
    elif a.command == "status":
        return status(cfg)
    elif a.command == "check-update":
        return rollout.check_update(cfg, network_path=a.network, packages_dir=a.packages, bin_dir=a.bin_dir, as_json=a.json)
    elif a.command == "upgrade":
        require_own(a.root)
        return rollout.run_upgrade(
            cfg,
            network_path=a.network,
            packages_dir=a.packages,
            bin_dir=a.bin_dir,
            drain_timeout=a.drain_timeout,
            health_timeout=a.health_timeout,
            keep_previous=a.keep_previous,
            force_drain=a.force_drain,
            allow_env_change=a.allow_env_change,
            accept_licences=a.accept_licences,
            accept_ask_first=a.accept_ask_first,
            confirm_ram_stop=a.confirm_ram_stop,
        )
    elif a.command == "downgrade":
        require_own(a.root)
        return rollout.run_downgrade(
            cfg,
            drain_timeout=a.drain_timeout,
            health_timeout=a.health_timeout,
            force_drain=a.force_drain,
            confirm_ram_stop=a.confirm_ram_stop,
        )
    elif a.command == "pause":
        open(pause, "w").close()
        say("New orders stop within seconds; accepted ones are finished.", "New orders stop within seconds; accepted ones are finished.", "✓")
    elif a.command == "resume":
        if not engine.tested(cfg):
            raise Refused("The self-test has not passed, so it cannot take orders. Run the install again.", "The self-test has not passed, so it cannot take orders. Run the install again.")
        if os.path.exists(pause):
            os.unlink(pause)
        say("Orders are taken again.", "Orders are taken again.", "✓")
    elif a.command == "prepare-ram":
        services.prepare_ram(cfg)
    elif a.command == "gate":
        return gate.serve(cfg)
    elif a.command == "supervise":
        return services.supervise(cfg)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    a = parser().parse_args(argv)
    if a.lang:
        ui.LANG = a.lang
    a.root = os.path.abspath(a.root)
    try:
        return run(a)
    except Refused as err:
        fail(err.zh, err.en)
        return 2
    except subprocess.CalledProcessError as err:
        fail(f"Command failed: {err.cmd[0]}", f"Command failed: {err.cmd[0]}")
        return 2
    except KeyboardInterrupt:
        fail("Interrupted; it can be run again.", "Interrupted; it can be run again.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
