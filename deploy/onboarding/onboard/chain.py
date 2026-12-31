"""Read-only chain queries over the public REST and RPC endpoints."""
from __future__ import annotations

import datetime
import email.utils
import hashlib
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from fractions import Fraction
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

TIMEOUT = 10.0


class ChainError(Exception):
    pass


def _open(url: str, insecure: bool = False):
    ctx = ssl._create_unverified_context() if insecure else None
    req = urllib.request.Request(url, headers={"User-Agent": "gpu-node-onboarding"})
    return urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx)


def spki_sha256(host: str, port: int) -> str:
    """SHA-256 of the server key (SubjectPublicKeyInfo), as cortexd pins it. Needs openssl."""
    import subprocess
    ctx = ssl._create_unverified_context()
    with socket.create_connection((host, port), timeout=TIMEOUT) as raw, ctx.wrap_socket(raw, server_hostname=host) as tls:
        der = tls.getpeercert(binary_form=True)
    pub = subprocess.run(["openssl", "x509", "-inform", "DER", "-pubkey", "-noout"], input=der, capture_output=True, check=True).stdout
    key = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub, capture_output=True, check=True).stdout
    return hashlib.sha256(key).hexdigest()


class Chain:
    def __init__(self, net: Dict[str, Any]):
        self.net = net
        self.rest = net["rest_endpoint"].rstrip("/")
        self.rpc = net["rpc_endpoint"].rstrip("/")
        self.pin = net.get("node_tls_pubkey_hash", "")

    def _checked(self, url: str) -> bool:
        """With a pinned key the certificate chain is not used; the pin is compared instead."""
        if not self.pin or urlsplit(url).scheme != "https":
            return False
        parts = urlsplit(url)
        if spki_sha256(parts.hostname or "", parts.port or 443) != self.pin:
            raise ChainError(f"{parts.hostname}: server key differs from node_tls_pubkey_hash")
        return True

    def json(self, url: str) -> Any:
        try:
            with _open(url, insecure=self._checked(url)) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as err:
            if err.code == 404:
                return None
            raise ChainError(f"HTTP {err.code}: {err.read(300).decode(errors='replace')}") from None
        except (OSError, ValueError) as err:
            raise ChainError(str(err)) from None

    def status(self, rpc: Optional[str] = None) -> Dict[str, Any]:
        """Height, seconds since the last block, and whether the node is catching up."""
        body = self.json((rpc or self.rpc).rstrip("/") + "/status")
        info = (body or {}).get("result", {}).get("sync_info")
        if not info:
            raise ChainError("no sync_info in /status")
        return {"chain_id": body["result"]["node_info"]["network"], "height": int(info["latest_block_height"]),
                "block_age_s": time.time() - parse_time(info["latest_block_time"]), "catching_up": bool(info["catching_up"])}

    def server_time_offset(self) -> float:
        """This machine's clock minus the server's, from the HTTP Date header (1 s resolution)."""
        url = self.rpc + "/status"
        try:
            before = time.time()
            with _open(url, insecure=self._checked(url)) as resp:
                stamp = resp.headers.get("Date")
            after = time.time()
        except OSError as err:
            raise ChainError(str(err)) from None
        if not stamp:
            raise ChainError("no Date header")
        # The header is cut to whole seconds, so on average it is half a second early.
        return (before + after) / 2 - (email.utils.parsedate_to_datetime(stamp).timestamp() + 0.5)

    def builders(self) -> List[Dict[str, Any]]:
        """The gateways of the current set, with the address each one published on chain."""
        out = []
        for row in (self.json(self.rest + "/TrueOpen/hub/v1/builders") or {}).get("builders", []):
            address = row["builder_address"]
            body = self.json(f"{self.rest}/TrueOpen/hub/v1/service_descriptor/PARTICIPANT_TYPE_BUILDER/{address}") or {}
            uri = next((e["uri"] for e in body.get("descriptor", {}).get("endpoints", [])
                        if e.get("endpoint_kind") == "SERVICE_ENDPOINT_KIND_NEXUS_GRPC"), "")
            out.append({"address": address, "uri": uri})
        return out

    def has_account(self, address: str) -> bool:
        """False only when the chain answers that there is none; a failed query raises."""
        return self.json(f"{self.rest}/cosmos/auth/v1beta1/accounts/{address}") is not None

    def bond(self, operator: str) -> Optional[Dict[str, Any]]:
        body = self.json(f"{self.rest}/TrueOpen/hub/v1/service_bond/{operator}")
        return (body or {}).get("bond")

    def model_support(self, operator: str, model_hex: str) -> Optional[Dict[str, Any]]:
        body = self.json(f"{self.rest}/TrueOpen/hub/v1/model_support/{operator}/0x{model_hex}")
        return (body or {}).get("support")

    def env_class(self, operator: str, model_hex: str) -> Dict[str, Any]:
        return self.json(f"{self.rest}/TrueOpen/task/v1/operator_env_class/{operator}?model_id=0x{model_hex}") or {}

    def service_key(self, operator: str) -> str:
        """The service address the chain has for this operator, or an empty string."""
        body = self.json(f"{self.rest}/TrueOpen/hub/v1/cortex_node/{operator}")
        return ((body or {}).get("node") or {}).get("current_service_address", "")

    def profile(self, model_hex: str, version: int) -> Dict[str, Any]:
        return (self.json(f"{self.rest}/TrueOpen/hub/v1/profile/0x{model_hex}/{version}") or {}).get("profile") or {}

    def terms(self, rows: List[Dict[str, Any]]) -> Dict[str, Any]:
        """What the chain asks of a new node that serves these rows now. Amounts are in atomic units."""
        params = (self.json(self.rest + "/TrueOpen/hub/v1/params") or {}).get("params")
        if not params:
            raise ChainError("no hub parameters")
        service, support, least = params["service"], 0, 0
        floors = {f.get("resource_tier", 0): units(f.get("min_bond")) for f in service.get("worker_bond_floor_by_tier") or []}
        for r in rows:
            model = (self.json(f"{self.rest}/TrueOpen/hub/v1/model/0x{r['chain_model_id']}") or {}).get("model")
            profile = self.profile(r["chain_model_id"], r["profile_version"])
            if model is None or not profile:
                raise ChainError(f"the chain does not know the model 0x{r['chain_model_id']}, version {r['profile_version']}")
            support = max(support, int(model.get("support_min_stake") or 0), int(model.get("pending_support_min_stake") or 0))
            least = max(least, int(profile.get("min_stake") or 0), floors.get(profile.get("resource_tier", 0), 0))
        # Without a bond only where the chain has switched on stakeless admission or credits a waived_bond.
        stakeless = bool((params.get("dispatch_weight") or {}).get("stakeless_admission"))
        no_bond = params.get("no_bond") or {}
        waived = max(0, units(no_bond.get("waived_bond")))
        admission_check_rule = int(no_bond.get("admission_check_rule") or 0)
        raw_running = least if stakeless else max(least, support)
        raw_initial = least if stakeless else max(least, support, units(service.get("service_bond_min_initial")))
        running = max(0, raw_running - waived)
        initial = max(0, raw_initial - waived)
        return {"running_bond": running, "min_bond": initial, "stakeless": stakeless, "waived_bond": waived,
                "admission_check_rule": admission_check_rule, "support_min_stake": support,
                "order_multiple": int(service.get("worker_bond_order_value_multiple") or 0), "epoch_blocks": int(params["epoch"]["epoch_length_blocks"])}

    def task_rules(self) -> Dict[str, Any]:
        """The verification parameters, among them every penalty."""
        found = ((self.json(self.rest + "/TrueOpen/task/v1/params") or {}).get("params") or {}).get("verification")
        if not isinstance(found, dict):
            raise ChainError("no verification parameters")
        return found

    def block_seconds(self) -> Optional[float]:
        """The mean time of the last 1,000 blocks; None if the node does not tell."""
        try:
            now = self.status()
            past = self.json(f"{self.rpc}/block?height={max(1, now['height'] - 1000)}")["result"]["block"]["header"]
            then, blocks = parse_time(past["time"]), now["height"] - int(past["height"])
            return (time.time() - now["block_age_s"] - then) / blocks if blocks > 0 else None
        except (ChainError, KeyError, TypeError, ValueError):
            return None

    def material_endpoint_missing(self, operator: str) -> bool:
        """True where the chain pays only nodes that published their material endpoint, and this one has not."""
        params = self.json(self.rest + "/TrueOpen/task/v1/params") or {}
        if not int(find(params, "material_lock_rule") or 0):
            return False
        body = self.json(f"{self.rest}/TrueOpen/hub/v1/service_descriptor/PARTICIPANT_TYPE_CORTEX/{operator}") or {}
        return "SERVICE_ENDPOINT_KIND_WORKER_MATERIAL" not in [e.get("endpoint_kind") for e in (body.get("descriptor") or {}).get("endpoints", [])]

    def gas_price(self, denom: str) -> Fraction:
        """The node's lowest price for one unit of gas; 0 if it names none."""
        said = (self.json(self.rest + "/cosmos/base/node/v1beta1/config") or {}).get("minimum_gas_price", "")
        for part in said.split(","):
            found = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)" + re.escape(denom), part.strip())
            if found:
                return Fraction(found.group(1))
        return Fraction(0)

    def earnings(self, operator: str) -> Dict[str, Any]:
        return (self.json(f"{self.rest}/TrueOpen/hub/v1/earnings/{operator}") or {}).get("earnings", {})


def units(amount: Optional[Dict[str, Any]]) -> int:
    return int((amount or {}).get("atomic_units") or 0)


def find(value: Any, key: str) -> Any:
    """The first value under this name, however deep."""
    if isinstance(value, dict):
        if key in value:
            return value[key]
        value = list(value.values())
    for item in value if isinstance(value, list) else []:
        found = find(item, key)
        if found is not None:
            return found
    return None


def parse_time(stamp: str) -> float:
    head = stamp.rstrip("Z").split(".")
    frac = float("0." + head[1]) if len(head) > 1 else 0.0
    return datetime.datetime.strptime(head[0], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp() + frac


def host_port(url: str) -> Tuple[str, int]:
    parts = urlsplit(url)
    return parts.hostname or "", parts.port or (80 if parts.scheme == "http" else 443)
