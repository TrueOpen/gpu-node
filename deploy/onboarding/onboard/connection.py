"""How the node reaches an engine. A package says it in engine.connection; nothing here asks what the engine makes.

cortexd decides which protocols exist. A package with a known one needs no
change here; a new one needs a new cortexd first, and then an entry below.
"""
from __future__ import annotations

from typing import Any, Dict, NamedTuple, Optional

from .ui import Refused

PLAIN, TUNNEL = "plain_loopback", "mutual_tls_tunnel"
DIFFUSION, MODEL_MANAGEMENT = "diffusion", "model_management"
SERVER_NAME, CLIENT_NAME = "engine.trueopen.internal", "node.trueopen.internal"
# cortexd reads one bundle of an order's files at a time; 72 MiB was enough for openings of 48 MiB.
MIN_BUNDLE_BYTES = 75497472


class Protocol(NamedTuple):
    link: str                       # the only one cortexd accepts with this protocol
    listener: Optional[bool]        # must the node have a listener for the engine; None: either way
    credentials: Dict[str, str]     # credential of the package -> cortexd's setting for the file
    target: str = DIFFUSION         # cortexd top-level config block: "diffusion" or "model_management"


PROTOCOLS = {
    "ivc-service": Protocol(PLAIN, True, {}, DIFFUSION),
    "mm7-loopback": Protocol(TUNNEL, None, {"loopback": "mm7_loopback_secret_file", "api_key": "mm7_bearer_token_file"}, DIFFUSION),
    "openai-local": Protocol(PLAIN, False, {"api_key": "api_key_file"}, MODEL_MANAGEMENT),
}


def target(connection: Dict[str, Any]) -> str:
    """Which cortexd config block receives this connection: diffusion or model_management."""
    return PROTOCOLS[connection["protocol"]].target


def check(connection: Dict[str, Any]) -> Dict[str, Any]:
    """The connection if this installer can set it up, otherwise Refused with the reason."""
    name = connection.get("protocol")
    known = PROTOCOLS.get(name)
    if known is None:
        raise Refused(f"This installer does not know the engine protocol {name!r} (known: {', '.join(PROTOCOLS)}). Update the installer; if it is the newest, the node program does not support this model yet.",
                      f"This installer does not know the engine protocol {name!r} (known: {', '.join(PROTOCOLS)}). Update the installer; if it is the newest, the node program does not support this model yet.")
    lacking = [key for key in ("link", "credentials", "node_data_listener", "health") if connection.get(key) is None]
    if lacking:
        raise Refused(f"The package does not say yet how to reach the engine ({', '.join(lacking)}).", f"The package does not say yet how to reach the engine ({', '.join(lacking)}).")
    if connection["link"] != known.link:
        raise Refused(f"The node program speaks {name} only over {known.link}; the package says {connection['link']}.", f"The node program speaks {name} only over {known.link}; the package says {connection['link']}.")
    if known.listener is not None and bool(connection["node_data_listener"]) != known.listener:
        raise Refused(f"node_data_listener must be {known.listener} with the protocol {name}.", f"node_data_listener must be {known.listener} with the protocol {name}.")
    strange = [c for c in connection["credentials"] if c not in known.credentials]
    if strange:
        raise Refused(f"The protocol {name} has no such credentials: {', '.join(strange)}", f"The protocol {name} has no such credentials: {', '.join(strange)}")
    return connection


def tunnelled(connection: Dict[str, Any]) -> bool:
    return connection["link"] == TUNNEL


def node_settings(connection: Dict[str, Any], root: str, ports: Dict[str, int], pin: str, max_opening_bytes: int) -> Dict[str, Any]:
    """The part of cortexd's `diffusion` block that depends on the connection."""
    out: Dict[str, Any] = {}
    if tunnelled(connection):
        tls = f"{root}/secrets/tls"
        out.update({"service_url": f"https://127.0.0.1:{ports['tunnel']}", "mm7_mtls_ca_file": f"{tls}/ca.pem", "mm7_mtls_pubkey_hash": pin,
                    "mm7_mtls_client_cert_file": f"{tls}/client.crt", "mm7_mtls_client_key_file": f"{tls}/client.key", "mm7_mtls_server_name": SERVER_NAME})
    else:
        out["service_url"] = f"http://127.0.0.1:{ports['engine']}"
    if connection["node_data_listener"]:
        out.update({"data_listen": f"127.0.0.1:{ports['data']}", "data_public_base_url": f"http://127.0.0.1:{ports['data']}"})
    if connection["protocol"] == "mm7-loopback":
        out.update({"mm7_loopback": True, "mm7_max_opening_bytes": max_opening_bytes, "mm7_max_stage_bundle_bytes": max(MIN_BUNDLE_BYTES, max_opening_bytes * 3 // 2)})
    for name in connection["credentials"]:
        out[PROTOCOLS[connection["protocol"]].credentials[name]] = f"{root}/secrets/{name}"
    return out


def model_management_settings(connection: Dict[str, Any], root: str, ports: Dict[str, int], max_concurrency: int = 1) -> Dict[str, Any]:
    """The cortexd `model_management` block for a local OpenAI-compatible engine."""
    if type(max_concurrency) is not int or max_concurrency <= 0:
        raise Refused(f"model_management.max_concurrency must be a positive integer, got {max_concurrency!r}.",
                      f"model_management.max_concurrency must be a positive integer, got {max_concurrency!r}.")
    out: Dict[str, Any] = {
        "transport": "local",
        "endpoint": f"http://127.0.0.1:{ports['engine']}",
        "max_concurrency": max_concurrency,
        "infer_timeout_ms": 300000,
        "probe_timeout_ms": 5000,
    }
    for name in connection["credentials"]:
        out[PROTOCOLS[connection["protocol"]].credentials[name]] = f"{root}/secrets/{name}"
    return out
