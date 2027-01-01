"""What is left for the owner: as few transactions as the chain allows, ready to sign on another machine.

One transaction can hold several messages of the same signer, and the chain
runs them in order or not at all. Only one rule stands against a single one: a
new bond counts from the next epoch, and a model can be declared only with a
bond that counts, unless the chain admits nodes without a bond.
"""
from __future__ import annotations

import base64
import json
import math
import os
import pathlib
from typing import Any, Dict, List, Optional, Tuple

from . import doctor, porttest
from .chain import Chain, ChainError
from .journal import Journal
from .ui import Refused, say, step, text

REGISTER, DECLARE = "1-register.json", "2-declare-models.json"
SERVICE_FUNDS = 1_000_000  # atomic units: 1 USDC, which makes the account and pays fees that are not waived
# Five registering messages (including model declaration) used 443,217 gas on trueopen-testnet-2,
# and an account's first transaction on chain is capped at 1,000,000 gas (AnteHandler code 41).
BASE_GAS, GAS_PER_MESSAGE = 150_000, 150_000
FIRST_TX_MAX_GAS = 950_000
WORKER = "SERVICE_ROLE_LOCK_V1_WORKER"
STAKE = "/hub.v1.MsgStakeService"
MAX_FEE = 2_000_000  # the price of gas is what a chain node says, so it is not trusted without a limit


def b64(hex_text: str) -> str:
    return base64.b64encode(bytes.fromhex(hex_text)).decode()


def unsigned_tx(messages: List[Dict[str, Any]], fee_denom: str, gas_price: Any, max_gas: Optional[int] = None) -> Dict[str, Any]:
    """Signed with `noded tx sign`, sent with `noded tx broadcast`. The fee is the node's lowest price for the gas."""
    gas = BASE_GAS + GAS_PER_MESSAGE * len(messages)
    if max_gas is not None:
        gas = min(gas, max_gas)
    fee = math.ceil(gas * gas_price)
    return {"body": {"messages": messages, "memo": "", "timeout_height": "0", "extension_options": [], "non_critical_extension_options": []},
            "auth_info": {"signer_infos": [], "fee": {"amount": [{"denom": fee_denom, "amount": str(fee)}] if fee else [], "gas_limit": str(gas), "payer": "", "granter": ""}}, "signatures": []}


def missing(cfg: Dict[str, Any], registration: Dict[str, Any], bond: int) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    """(messages for now, messages for the next epoch, facts), from what the chain already has."""
    chain, op, service, rows = Chain(cfg["net"]), cfg["operator"], registration["service_address"], cfg["rows"]
    terms = chain.terms(rows)
    known = chain.service_key(op)
    if known and known != service:
        raise Refused(f"The chain has the service address {known} for this operator, not this machine's {service}. One operator address is one node: install with another operator address under another --root.",
                      f"The chain has the service address {known} for this operator, not this machine's {service}. One operator address is one node: install with another operator address under another --root.")
    state = chain.bond(op) or {}
    if state.get("status") == "SERVICE_BOND_STATUS_TOMBSTONED":
        raise Refused(f"The chain has excluded the operator address {op} for good; it cannot be used again. No file was written.", f"The chain has excluded the operator address {op} for good; it cannot be used again. No file was written.")
    if not known:
        state = {}
    height, length = chain.status()["height"], max(1, terms["epoch_blocks"])
    epoch, active = height // length, int(state.get("active_bond") or 0)
    least = terms["running_bond"] if known else terms["min_bond"]
    lacking = max(0, least - active)
    now: List[Dict[str, Any]] = []
    if not known:
        action = json.loads(registration["stake_service_action"])
        action["register"]["amount"] = {"atomic_units": str(bond)}
        now.append({"@type": STAKE, "operator_address": op, "action": action})
    elif lacking:
        now.append({"@type": STAKE, "operator_address": op, "action": {"top_up": {"amount": {"atomic_units": str(bond)}}}})
    if state.get("role_lock") != WORKER:
        now.append({"@type": "/hub.v1.MsgSwitchServiceRoleLock", "operator_address": op, "new_role": WORKER})
    for r in rows:
        if not r["env_class_id"]:
            continue
        env = chain.env_class(op, r["chain_model_id"])
        if (env.get("state") or {}).get("env_class_id") != r["env_class_id"]:
            now.append({"@type": "/task.v1.MsgDeclareOperatorEnvClass", "operator_address": op, "env_class_id": r["env_class_id"], "model_id": b64(r["chain_model_id"])})
    if not chain.has_account(service):
        now.append({"@type": "/cosmos.bank.v1beta1.MsgSend", "from_address": op, "to_address": service,
                    "amount": [{"denom": cfg["net"].get("fee_denom", "uusdc"), "amount": str(SERVICE_FUNDS)}]})
    models = [{"@type": "/hub.v1.MsgDeclareModelSupport", "operator_address": op, "model_id": b64(r["chain_model_id"]),
               "inference_capability": True, "verification_capability": False, "audit_capability": False}
              for r in rows if not doctor.declared(chain.model_support(op, r["chain_model_id"]), epoch)]
    # What counts now: until its epoch comes, a new or higher bond does not; a chain-level waived_bond counts immediately.
    begins = int(state.get("effective_bond_epoch") or 0)
    waived = int(terms.get("waived_bond") or 0)
    counting = (active if epoch >= begins else int(state.get("effective_active_bond") or 0)) + waived
    together = terms["stakeless"] or counting >= terms["support_min_stake"]
    facts = {**terms, "registered": bool(known), "height": height, "lacking": lacking, "active": active, "least": least, "pays": not known or lacking > 0,
             "next_epoch": max(epoch + 1, begins) * length}
    return (now + models, [], facts) if together else (now, models, facts)


def clear(root: str) -> None:
    """Files to sign from an earlier run. They go first of all: whatever stops a later step, nobody may sign them by mistake."""
    for name in (REGISTER, DECLARE):
        path = pathlib.Path(root, "transactions", name)
        if path.exists():
            path.unlink()


def penalties(chain: Chain) -> List[Tuple[str, str]]:
    """What can be taken from the bond, in the chain's own current numbers (Chinese, English)."""
    v, each = chain.task_rules(), chain.block_seconds()
    if not v.get("v1_protocol_enabled"):
        raise ChainError("the audit protocol this node follows is not switched on")

    def share(key: str) -> str:
        return f"{int(v[key]) / 100:g}%"

    def span(key: str) -> Tuple[str, str]:
        blocks = int(v[key])
        if not each:
            return f"{blocks} blocks", f"{blocks} blocks"
        s = blocks * each
        n, zh, en = (s / 86400, "days", "days") if s >= 172800 else (s / 3600, "hours", "hours") if s >= 7200 else (s / 60, "minutes", "minutes")
        return f"{blocks} blocks (about {n:.0f} {en})", f"{blocks} blocks (about {n:.0f} {en})"

    upload, late, window, stop, again, cheat = (span(k) for k in ("upload_window_blocks", "anchor_late_window_blocks", "anchor_timeout_rolling_window_blocks", "transition_cheat_jail_tier1_blocks",
                                                                  "late_unsubmitted_window_blocks", "cheat_rolling_window_blocks"))
    free = int(v["anchor_timeout_free_count"])
    return [
        (f"Late: a sampled order's audit material is due within {upload[1]}. Delivered after that but within another {late[1]}: no new orders until it is there; the first {free} settlement periods within {window[1]} are free, each one after that costs {share('anchor_timeout_slash_bps')} of the bond.",
         f"Late: a sampled order's audit material is due within {upload[1]}. Delivered after that but within another {late[1]}: no new orders until it is there; the first {free} settlement periods within {window[1]} are free, each one after that costs {share('anchor_timeout_slash_bps')} of the bond."),
        (f"Never delivered: the first time costs {share('late_unsubmitted_slash_tier1_bps')} of the bond and the income of that settlement period, and stops orders for {stop[1]}. A second time within {again[1]} costs 100%, and the operator address is excluded for good.",
         f"Never delivered: the first time costs {share('late_unsubmitted_slash_tier1_bps')} of the bond and the income of that settlement period, and stops orders for {stop[1]}. A second time within {again[1]} costs 100%, and the operator address is excluded for good."),
        (f"Results proved wrong: {share('transition_cheat_slash_tier1_bps')} the first time, {share('transition_cheat_slash_tier2_bps')} the second time within {cheat[1]}, {share('transition_cheat_slash_tier3_bps')} and exclusion for good the third time; each time also the income of that period. A wrongly set up machine is hit the same way, which is why there is a self-test.",
         f"Results proved wrong: {share('transition_cheat_slash_tier1_bps')} the first time, {share('transition_cheat_slash_tier2_bps')} the second time within {cheat[1]}, {share('transition_cheat_slash_tier3_bps')} and exclusion for good the third time; each time also the income of that period. A wrongly set up machine is hit the same way, which is why there is a self-test."),
        ("So: after a power cut or reboot start the node again at once; there is usually time to deliver late. Before you stop it, ./node.sh pause and let its orders finish. Material that an engine keeps only in memory is gone after a reboot.",
         "So: after a power cut or reboot start the node again at once; there is usually time to deliver late. Before you stop it, ./node.sh pause and let its orders finish. Material that an engine keeps only in memory is gone after a reboot.")]


def next_steps(cfg: Dict[str, Any], bond: int, journal: Journal) -> None:
    root, net, op = cfg["root"], cfg["net"], cfg["operator"]
    denom, folder = net.get("fee_denom", "uusdc"), os.path.join(root, "transactions")
    clear(root)
    registration = json.loads(pathlib.Path(root, "keys", "registration.json").read_text())
    step("What you do next", "What you do next")
    try:
        now, later, facts = missing(cfg, registration, bond)
        price = Chain(net).gas_price(denom)
        rules = penalties(Chain(net)) if facts["pays"] else []
    except (ChainError, KeyError, ValueError, TypeError) as err:
        raise Refused(f"The chain could not be read, so what to sign is not known yet: {err}. No file was written. Run ./node.sh next-steps --root {root} later.", f"The chain could not be read, so what to sign is not known yet: {err}. No file was written. Run ./node.sh next-steps --root {root} later.") from None
    count = 0

    def point(zh: str, en: str) -> None:
        nonlocal count
        count += 1
        say(f"{count}. {zh}", f"{count}. {en}")

    if bond and not facts["pays"]:
        say(f"The bond is sufficient ({doctor.usdc(facts['active'])}), so --bond was not used.", f"The bond is sufficient ({doctor.usdc(facts['active'])}), so --bond was not used.", "!")
    if facts["pays"]:
        if facts["registered"]:
            say(f"The bond is too small: {doctor.usdc(facts['active'])} on chain, at least {doctor.usdc(facts['least'])} needed, {doctor.usdc(facts['lacking'])} missing. No orders come until it is topped up. If you are withdrawing it yourself, leave this step out.",
                f"The bond is too small: {doctor.usdc(facts['active'])} on chain, at least {doctor.usdc(facts['least'])} needed, {doctor.usdc(facts['lacking'])} missing. No orders come until it is topped up. If you are withdrawing it yourself, leave this step out.", "✗")
        if bond and bond < facts["lacking"]:
            raise Refused(f"That is too little: at least {doctor.usdc(facts['lacking'])} is needed now. No file was written.", f"That is too little: at least {doctor.usdc(facts['lacking'])} is needed now. No file was written.")
        say("Know before you pay what the bond can lose (numbers read from the chain just now; governance can change them):", "Know before you pay what the bond can lose (numbers read from the chain just now; governance can change them):", "!")
        for zh, en in rules:
            say(zh, en, "  -")
        if not porttest.proven(cfg):
            if cfg.get("outbound_relay") and cfg["outbound_relay"].get("enabled"):
                r = cfg["outbound_relay"]
                point(f"First verify the outbound relay connection and wildcard DNS (*.{r['relay_domain']} -> relay public IP) for {r['sni_host']}:{r['public_port']}; a node that cannot serve audit material is penalised. Run",
                      f"First verify the outbound relay connection and wildcard DNS (*.{r['relay_domain']} -> relay public IP) for {r['sni_host']}:{r['public_port']}; a node that cannot serve audit material is penalised. Run")
            else:
                point(f"First prove that the port can be reached from outside; a node that cannot be reached cannot hand over audit material and is penalised. Forward {cfg['public_host']}:{cfg['public_port']} to port {cfg['ports']['keys']} of this machine, then run",
                      f"First prove that the port can be reached from outside; a node that cannot be reached cannot hand over audit material and is penalised. Forward {cfg['public_host']}:{cfg['public_port']} to port {cfg['ports']['keys']} of this machine, then run")
            print(f"\n   ./node.sh port-test --root {root}" + (f" --bond {bond / 1e6:g}" if bond else "") + "\n")
            say("Only then is the file to sign written.", "Only then is the file to sign written.")
            return
        no_bond_needed = facts["stakeless"] or (facts["lacking"] == 0 and int(facts.get("waived_bond") or 0) > 0)
        if not bond and not (no_bond_needed and not facts["registered"]):
            share = facts["order_multiple"]
            point(f"Decide on the bond: at least {doctor.usdc(facts['lacking'])} now" + (f"; one order is at most 1/{share} of it" if share else "") + ". Then run this, which writes the file to sign:",
                  f"Decide on the bond: at least {doctor.usdc(facts['lacking'])} now" + (f"; one order is at most 1/{share} of it" if share else "") + ". Then run this, which writes the file to sign:")
            print(f"\n   ./node.sh next-steps --root {root} --bond <USDC>\n")
            return
    first_max = None if facts["registered"] else FIRST_TX_MAX_GAS
    files = {
        name: unsigned_tx(messages, denom, price, max_gas=first_max if name == REGISTER else None)
        for name, messages in ((REGISTER, now), (DECLARE, later)) if messages
    }
    for name, tx in files.items():
        if fee_of(tx) > MAX_FEE:
            raise Refused(f"The chain node asks for a fee of {doctor.usdc(fee_of(tx))}, more than the limit of {doctor.usdc(MAX_FEE)}; that is not normal. No file was written. Use another chain node.",
                          f"The chain node asks for a fee of {doctor.usdc(fee_of(tx))}, more than the limit of {doctor.usdc(MAX_FEE)}; that is not normal. No file was written. Use another chain node.")
    for name, tx in files.items():
        journal.write(os.path.join(folder, name), json.dumps(tx, indent=1) + "\n")
    if now:
        money = (bond if facts["pays"] else 0) + (SERVICE_FUNDS if any(m["@type"].endswith("MsgSend") for m in now) else 0)
        if money:
            point(f"Fund your operator address {op} with {doctor.usdc(money)}, and {doctor.usdc(sum(map(fee_of, files.values())))} for fees.", f"Fund your operator address {op} with {doctor.usdc(money)}, and {doctor.usdc(sum(map(fee_of, files.values())))} for fees.")
        point(f"Copy {folder}/{REGISTER} to the computer that holds the operator key, compare, sign and send it. The one file holds all {len(now)} steps; they take effect together or not at all. Do not copy the key to this GPU machine; noded comes from github.com/TrueOpen/validator.",
              f"Copy {folder}/{REGISTER} to the computer that holds the operator key, compare, sign and send it. The one file holds all {len(now)} steps; they take effect together or not at all. Do not copy the key to this GPU machine; noded comes from github.com/TrueOpen/validator.")
        compare(files[REGISTER], REGISTER, op)
        show_command(net, REGISTER)
    if later:
        wait = max(0, facts["next_epoch"] - facts["height"])
        point(f"Wait for block {facts['next_epoch']} (about {wait} more), then compare, sign and send {DECLARE} the same way. A rule of the chain: a new bond counts from the next epoch, and a model can be declared only once it counts, so this cannot go into the step before.",
              f"Wait for block {facts['next_epoch']} (about {wait} more), then compare, sign and send {DECLARE} the same way. A rule of the chain: a new bond counts from the next epoch, and a model can be declared only once it counts, so this cannot go into the step before.")
        compare(files[DECLARE], DECLARE, op)
        show_command(net, DECLARE)
    if not files:
        say("The registration on chain is complete; there is nothing to sign.", "The registration on chain is complete; there is nothing to sign.", "✓")
    if int(facts.get("admission_check_rule") or 0) != 0 and int(facts.get("waived_bond") or 0) > 0:
        say("This chain credits a waived bond and requires an admission check before taking orders; cortexd requests it automatically once started.",
            "This chain credits a waived bond and requires an admission check before taking orders; cortexd requests it automatically once started.", "!")
    point(f"Start: ./node.sh start --root {root} --wait. It waits until the registration is complete and the checks pass, then starts; you can run it now.",
          f"Start: ./node.sh start --root {root} --wait. It waits until the registration is complete and the checks pass, then starts; you can run it now.")


def fee_of(tx: Dict[str, Any]) -> int:
    return sum(int(c["amount"]) for c in tx["auth_info"]["fee"]["amount"])


def compare(tx: Dict[str, Any], name: str, operator: str) -> None:
    """This file was made on a machine that may belong to somebody else, who could change it. The owner looks before signing."""
    messages = tx["body"]["messages"]
    say(f"Before you sign, read the whole file on your own computer: cat {name}. It must be exactly this; do not sign if one message more or less is there, or anything differs:",
        f"Before you sign, read the whole file on your own computer: cat {name}. It must be exactly this; do not sign if one message more or less is there, or anything differs:", "!")
    print(f"   {text('Messages', 'Messages', ' / ')}: {len(messages)}")
    for m in messages:
        print("   - " + describe(m))
    print(f"   {text('operator_address or from_address of each is your own address', 'operator_address or from_address of each is your own address', ' / ')}: {operator}")
    print(f"   {text('Fee', 'Fee', ' / ')} (auth_info.fee.amount): {doctor.usdc(fee_of(tx))}")
    print(f"   {text('memo, payer, granter and extension_options are empty', 'memo, payer, granter and extension_options are empty', ' / ')}")


def show_command(net: Dict[str, Any], name: str) -> None:
    signed = name.replace(".json", ".signed.json")
    flags = f"--chain-id {net['chain_id']} --node {net['rpc_endpoint']}"
    print(f"\n   noded tx sign {name} {flags} --from <operator-key> --output-document {signed} && noded tx broadcast {signed} --node {net['rpc_endpoint']}\n")


def describe(m: Dict[str, Any]) -> str:
    kind = m["@type"].rsplit(".", 1)[-1]
    if m["@type"] == STAKE:
        way = next(iter(m["action"]))
        return f"{kind} ({way}): {doctor.usdc(int(m['action'][way]['amount']['atomic_units']))}, {text('into the bond', 'into the bond', ' / ')}"
    if kind == "MsgSend":
        return f"{kind}: {doctor.usdc(int(m['amount'][0]['amount']))} -> {m['to_address']}, {text('the service address of this node; the only transfer', 'the service address of this node; the only transfer', ' / ')}"
    return f"{kind}: " + {"MsgSwitchServiceRoleLock": lambda: m["new_role"], "MsgDeclareOperatorEnvClass": lambda: m["env_class_id"],
                          "MsgDeclareModelSupport": lambda: m["model_id"] + " (0x" + base64.b64decode(m["model_id"]).hex() + ")"}[kind]()
