"""Matching cards with models, and the network file."""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from .ui import Refused


def card_for(table: Dict[str, Any], gpu_name: str, vram_mib: int) -> Optional[Dict[str, Any]]:
    """The card must match by its exact name and by its memory size."""
    for card in table["cards"]:
        low, high = card["vram_mib"]
        if card["gpu_name"] == gpu_name and low <= vram_mib <= high:
            return card
    return None


def model(table: Dict[str, Any], model_id: str) -> Dict[str, Any]:
    for row in table["models"]:
        if row["id"] == model_id:
            return row
    known = ", ".join(sorted(m["id"] for m in table["models"])) or "-"
    unread_zh = "".join("\n   " + r["zh"] for r in table["refused"])
    unread_en = "".join("\n   " + r["en"] for r in table["refused"])
    raise Refused(f"No package has a model {model_id}. There are: {known}{unread_en}", f"No package has a model {model_id}. There are: {known}{unread_en}")


def rows_for(table: Dict[str, Any], card: Optional[Dict[str, Any]], chain_id: Optional[str] = None) -> List[Dict[str, Any]]:
    if card is None:
        return []
    return [r for r in table["support"] if r["card"] == card["id"] and r["calibrated"] and r["registered"]
            and (chain_id is None or r["network"] == chain_id)]


def cpu_ok(row: Dict[str, Any], cpu_model: str) -> bool:
    return not row.get("cpu_model") or row["cpu_model"] == cpu_model


_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def load_network(path: str) -> Dict[str, Any]:
    try:
        with open(path, encoding="utf-8") as fh:
            net = json.load(fh)
    except FileNotFoundError:
        raise Refused(f"Network file {path} not found. Use the one TrueOpen gives you, or fill in a copy of networks/testnet.example.json.",
                      f"Network file {path} not found. Use the one TrueOpen gives you, or fill in a copy of networks/testnet.example.json.") from None
    bad = []
    for key, schemes in (("rpc_endpoint", ("https", "http")), ("rest_endpoint", ("https", "http"))):
        value = net.get(key, "")
        parts = urlsplit(value)
        host = parts.hostname or ""
        if parts.scheme not in schemes or not host or host.upper().endswith("_HOST"):
            bad.append(key)
        elif parts.scheme == "http" and host not in ("127.0.0.1", "::1", "localhost"):
            bad.append(key + " (https)")
    if not net.get("chain_id"):
        bad.append("chain_id")
    pin = net.get("node_tls_pubkey_hash", "")
    if pin and not _HEX64.match(pin):
        bad.append("node_tls_pubkey_hash")
    if bad:
        raise Refused(f"Network file {path} lacks or has malformed: {', '.join(bad)}", f"Network file {path} lacks or has malformed: {', '.join(bad)}")
    return net
