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
from typing import Any, Dict, List, Tuple

from . import doctor
from .chain import Chain, ChainError
from .journal import Journal
from .ui import Refused, say, step

REGISTER, DECLARE = "1-register.json", "2-declare-models.json"
SERVICE_FUNDS = 1_000_000  # atomic units: 1 USDC, which makes the account and pays fees that are not waived
# Four registering messages took 280,000 gas and one declaration 115,000 on the chain's own test network; this leaves several times that.
BASE_GAS, GAS_PER_MESSAGE = 300_000, 300_000
WORKER = "SERVICE_ROLE_LOCK_V1_WORKER"


def b64(hex_text: str) -> str:
    return base64.b64encode(bytes.fromhex(hex_text)).decode()


def unsigned_tx(messages: List[Dict[str, Any]], fee_denom: str, gas_price: Any) -> Dict[str, Any]:
    """Signed with `noded tx sign`, sent with `noded tx broadcast`. The fee is the node's lowest price for the gas."""
    gas = BASE_GAS + GAS_PER_MESSAGE * len(messages)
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
    now: List[Dict[str, Any]] = []
    state = chain.bond(op) if known else None
    if not known:
        action = json.loads(registration["stake_service_action"])
        action["register"]["amount"] = {"atomic_units": str(bond)}
        now.append({"@type": "/hub.v1.MsgStakeService", "operator_address": op, "action": action})
    if (state or {}).get("role_lock") != WORKER:
        now.append({"@type": "/hub.v1.MsgSwitchServiceRoleLock", "operator_address": op, "new_role": WORKER})
    for r in rows:
        env = chain.env_class(op, r["chain_model_id"])
        if (env.get("state") or {}).get("env_class_id") != r["env_class_id"]:
            now.append({"@type": "/task.v1.MsgDeclareOperatorEnvClass", "operator_address": op, "env_class_id": r["env_class_id"], "model_id": b64(r["chain_model_id"])})
    if not chain.has_account(service):
        now.append({"@type": "/cosmos.bank.v1beta1.MsgSend", "from_address": op, "to_address": service,
                    "amount": [{"denom": cfg["net"].get("fee_denom", "uusdc"), "amount": str(SERVICE_FUNDS)}]})
    models = []
    for r in rows:
        support = chain.model_support(op, r["chain_model_id"]) or {}
        if not (support.get("declared_support") and support.get("support_active")):
            models.append({"@type": "/hub.v1.MsgDeclareModelSupport", "operator_address": op, "model_id": b64(r["chain_model_id"]),
                           "inference_capability": True, "verification_capability": False, "audit_capability": False})
    height, length = chain.status()["height"], max(1, terms["epoch_blocks"])
    counts = int((state or {}).get("effective_bond_epoch") or 0) <= height // length if state else False
    together = counts or terms["stakeless"] or terms["support_min_stake"] == 0
    facts = {**terms, "registered": bool(known), "height": height,
             "next_epoch": max((height // length + 1) * length, int((state or {}).get("effective_bond_epoch") or 0) * length)}
    return (now + models, [], facts) if together else (now, models, facts)


def next_steps(cfg: Dict[str, Any], bond: int, journal: Journal) -> None:
    root, net, op = cfg["root"], cfg["net"], cfg["operator"]
    registration = json.loads(pathlib.Path(root, "keys", "registration.json").read_text())
    folder = os.path.join(root, "transactions")
    step("What you do next", "What you do next")
    try:
        now, later, facts = missing(cfg, registration, bond)
        price = Chain(net).gas_price(net.get("fee_denom", "uusdc"))
    except (ChainError, KeyError, ValueError, TypeError) as err:
        raise Refused(f"The chain could not be read, so what to sign is not known yet: {err}. Run ./node.sh next-steps --root {root} later.", f"The chain could not be read, so what to sign is not known yet: {err}. Run ./node.sh next-steps --root {root} later.") from None
    stake = not facts["registered"]
    if bond and not stake:
        say("Already registered, so --bond was not used; to add to the bond use top_up of noded tx hub stake-service.", "Already registered, so --bond was not used; to add to the bond use top_up of noded tx hub stake-service.", "!")
    if stake and bond and bond < facts["min_bond"]:
        raise Refused(f"The bond is too small: the chain asks for at least {doctor.usdc(facts['min_bond'])} now.", f"The bond is too small: the chain asks for at least {doctor.usdc(facts['min_bond'])} now.")
    count = 1
    say(f"{count}. Make sure {cfg['public_host']}:{cfg['public_port']} reaches this machine's port {cfg['ports']['keys']} from outside (router forwarding, cloud firewall).",
        f"{count}. Make sure {cfg['public_host']}:{cfg['public_port']} reaches this machine's port {cfg['ports']['keys']} from outside (router forwarding, cloud firewall).")
    journal.add("tree", path=folder)
    os.makedirs(folder, exist_ok=True)
    wanted = {name: messages for name, messages in ((REGISTER, now), (DECLARE, later)) if messages}
    for name in (REGISTER, DECLARE):
        if name not in wanted or stake and not bond:
            pathlib.Path(folder, name).unlink(missing_ok=True)
    if stake and not bond and not facts["stakeless"]:
        count += 1
        share = f"; one order is at most 1/{facts['order_multiple']} of it" if facts["order_multiple"] else ""
        say(f"{count}. Decide on the bond: the chain asks for at least {doctor.usdc(facts['min_bond'])} now{share}. Then run this, which writes the file to sign:",
            f"{count}. Decide on the bond: the chain asks for at least {doctor.usdc(facts['min_bond'])} now{share}. Then run this, which writes the file to sign:")
        print(f"\n   ./node.sh next-steps --root {root} --bond <USDC>\n")
        return
    for name, messages in wanted.items():
        journal.write(os.path.join(folder, name), json.dumps(unsigned_tx(messages, net.get("fee_denom", "uusdc"), price), indent=1) + "\n")
    if now:
        count += 1
        money = (bond if stake else 0) + (SERVICE_FUNDS if any(m["@type"].endswith("MsgSend") for m in now) else 0)
        if money:
            say(f"{count}. Fund the operator address {op} with {doctor.usdc(money)} and a little more for fees.", f"{count}. Fund the operator address {op} with {doctor.usdc(money)} and a little more for fees.")
            count += 1
        say(f"{count}. Copy {folder}/{REGISTER} to the machine that holds the operator key, sign it and send it. The one file holds all {len(now)} steps; they take effect together or not at all. Do not copy the key to this GPU machine; noded comes from github.com/TrueOpen/validator.",
            f"{count}. Copy {folder}/{REGISTER} to the machine that holds the operator key, sign it and send it. The one file holds all {len(now)} steps; they take effect together or not at all. Do not copy the key to this GPU machine; noded comes from github.com/TrueOpen/validator.")
        show_command(net, REGISTER)
        for m in now:
            print("   - " + describe(m))
    if later:
        count += 1
        wait = max(0, facts["next_epoch"] - facts["height"])
        say(f"{count}. Wait for block {facts['next_epoch']} (about {wait} more), then sign and send {DECLARE} the same way. A rule of the chain: a new bond counts from the next epoch, and a model can be declared only once it counts, so this cannot go into the step before.",
            f"{count}. Wait for block {facts['next_epoch']} (about {wait} more), then sign and send {DECLARE} the same way. A rule of the chain: a new bond counts from the next epoch, and a model can be declared only once it counts, so this cannot go into the step before.")
        show_command(net, DECLARE)
        for m in later:
            print("   - " + describe(m))
    if not wanted:
        say("The registration on chain is complete; there is nothing to sign.", "The registration on chain is complete; there is nothing to sign.", "✓")
    count += 1
    say(f"{count}. Start: ./node.sh start --root {root} --wait. It waits until the registration is complete and the checks pass, then starts; you can run it now.",
        f"{count}. Start: ./node.sh start --root {root} --wait. It waits until the registration is complete and the checks pass, then starts; you can run it now.")
    say("Note: a sampled order whose audit material is late costs 50% of the bond the first time. Do not cut the power while orders are open; run ./node.sh pause first, let them finish, then stop.",
        "Note: a sampled order whose audit material is late costs 50% of the bond the first time. Do not cut the power while orders are open; run ./node.sh pause first, let them finish, then stop.", "!")


def show_command(net: Dict[str, Any], name: str) -> None:
    signed = name.replace(".json", ".signed.json")
    flags = f"--chain-id {net['chain_id']} --node {net['rpc_endpoint']}"
    print(f"\n   noded tx sign {name} {flags} --from <operator-key> --output-document {signed} && noded tx broadcast {signed} --node {net['rpc_endpoint']}\n")


def describe(m: Dict[str, Any]) -> str:
    kind = m["@type"].rsplit(".", 1)[-1]
    detail = {"MsgStakeService": lambda: doctor.usdc(int(m["action"]["register"]["amount"]["atomic_units"])), "MsgSwitchServiceRoleLock": lambda: "WORKER",
              "MsgDeclareOperatorEnvClass": lambda: m["env_class_id"], "MsgSend": lambda: f"{m['amount'][0]['amount']}{m['amount'][0]['denom']} -> {m['to_address']}",
              "MsgDeclareModelSupport": lambda: "0x" + base64.b64decode(m["model_id"]).hex()}[kind]()
    return f"{kind}: {detail}"
