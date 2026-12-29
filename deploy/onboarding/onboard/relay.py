"""Outbound-only reverse relay configuration, validation and TLS 1.3 SPKI probing.

When a GPU node sits behind NAT or an outbound-only firewall, it dials out to
one or more L4 TLS-SNI passthrough relays instead of opening an inbound TCP
port. Every field and invariant here mirrors cortexd's audit_material.outbound_relay.
"""
from __future__ import annotations

import errno
import hashlib
import ipaddress
import os
import pathlib
import pwd
import re
import socket
import ssl
import stat
import subprocess
from typing import Any, Dict, List, Optional, Tuple

from .ui import Refused

AUTH_SERVICE_KEY = "service_key"
AUTH_TOKEN = "token"
AUTH_MODES = (AUTH_SERVICE_KEY, AUTH_TOKEN)

DEFAULT_PUBLIC_PORT = 443
DEFAULT_GRACE_MS = 30_000
MIN_GRACE_MS = 5_000
MAX_GRACE_MS = 120_000
MIN_TOKEN_BYTES = 16
MAX_TOKEN_BYTES = 4096
TOKEN_REL_PATH = os.path.join("secrets", "relay_token")
PROBE_TIMEOUT_S = 10.0

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def deterministic_sni_prefix(chain_id: str, operator: str) -> str:
    """w-<sha256(chain_id + ':' + operator)[:16]>, matching cortexd's outboundrelay."""
    payload = f"{chain_id.strip()}:{operator.strip()}".encode("utf-8")
    return "w-" + hashlib.sha256(payload).hexdigest()[:16]


def normalize_sni_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


def validate_dns_name(host: str, field_name: str = "sni_host", min_labels: int = 2) -> str:
    h = normalize_sni_host(host)
    if not h or len(h) > 253:
        raise Refused(f"{field_name} must be a non-empty DNS hostname up to 253 bytes.",
                      f"{field_name} must be a non-empty DNS hostname up to 253 bytes.")
    try:
        ipaddress.ip_address(h.strip("[]"))
    except ValueError:
        pass
    else:
        raise Refused(f"{field_name} must be a DNS hostname, not an IP address.",
                      f"{field_name} must be a DNS hostname, not an IP address.")
    labels = h.split(".")
    if len(labels) < min_labels:
        raise Refused(f"{field_name} must be a multi-label DNS name (e.g. relay.example.com).",
                      f"{field_name} must be a multi-label DNS name (e.g. relay.example.com).")
    for label in labels:
        if not _DNS_LABEL.fullmatch(label):
            raise Refused(f"{field_name} has invalid DNS label {label!r}.",
                          f"{field_name} has invalid DNS label {label!r}.")
    return h


def sni_host_for(chain_id: str, operator: str, relay_domain: str) -> str:
    domain = validate_dns_name(relay_domain, "relay_domain", min_labels=2)
    host = f"{deterministic_sni_prefix(chain_id, operator)}.{domain}"
    return validate_dns_name(host, "sni_host", min_labels=3)


def split_host_port(address: str, field_name: str = "relay address") -> Tuple[str, int]:
    raw = address.strip()
    if not raw:
        raise Refused(f"{field_name} must be host:port.", f"{field_name} must be host:port.")
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1 or end + 2 > len(raw) or raw[end + 1] != ":":
            raise Refused(f"{field_name} must be host:port (got {address!r}).",
                          f"{field_name} must be host:port (got {address!r}).")
        host, port_text = raw[1:end], raw[end + 2:]
    else:
        if raw.count(":") != 1:
            raise Refused(f"{field_name} must be host:port (got {address!r}).",
                          f"{field_name} must be host:port (got {address!r}).")
        host, port_text = raw.split(":", 1)
    host = host.strip()
    if not host or not port_text.isdigit():
        raise Refused(f"{field_name} must be host:port (got {address!r}).",
                      f"{field_name} must be host:port (got {address!r}).")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise Refused(f"{field_name} port must be between 1 and 65535 (got {port}).",
                      f"{field_name} port must be between 1 and 65535 (got {port}).")
    return host, port


def normalize_pin(pin: str, field_name: str = "tls_pubkey_hash") -> str:
    cleaned = pin.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if not _HEX64.fullmatch(cleaned):
        raise Refused(f"{field_name} must be 64 hex characters.",
                      f"{field_name} must be 64 hex characters.")
    return cleaned


def parse_control_endpoint(spec: str) -> Dict[str, str]:
    """Parses host:port@<64-hex-spki-sha256> into a control_endpoints entry."""
    if "@" not in spec:
        raise Refused("--relay must be host:port@<64-hex-spki-sha256>.",
                      "--relay must be host:port@<64-hex-spki-sha256>.")
    addr, pin = spec.rsplit("@", 1)
    host, port = split_host_port(addr, "--relay")
    normalized_addr = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return {"address": normalized_addr, "tls_pubkey_hash": normalize_pin(pin, "--relay SPKI pin")}


def validate_token_file(path: str) -> bytes:
    """Requires a regular (non-symlink) owner-only (0600/0400) file with >= 16 bytes of secret."""
    if not path:
        raise Refused("--relay-token-file is required when --relay-auth is token.",
                      "--relay-token-file is required when --relay-auth is token.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as err:
        if err.errno == errno.ELOOP:
            raise Refused(f"Relay token file {path} must be a regular file, not a symlink or directory.",
                          f"Relay token file {path} must be a regular file, not a symlink or directory.") from None
        raise Refused(f"Cannot read relay token file {path}: {err}",
                      f"Cannot read relay token file {path}: {err}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Refused(f"Relay token file {path} must be a regular file, not a symlink or directory.",
                          f"Relay token file {path} must be a regular file, not a symlink or directory.")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise Refused(f"Relay token file {path} permissions are too open (must be mode 0600 or 0400).",
                          f"Relay token file {path} permissions are too open (must be mode 0600 or 0400).")
        if st.st_size > MAX_TOKEN_BYTES:
            raise Refused(f"Relay token file {path} exceeds {MAX_TOKEN_BYTES} bytes.",
                          f"Relay token file {path} exceeds {MAX_TOKEN_BYTES} bytes.")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(MAX_TOKEN_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > MAX_TOKEN_BYTES:
        raise Refused(f"Relay token file {path} exceeds {MAX_TOKEN_BYTES} bytes.",
                      f"Relay token file {path} exceeds {MAX_TOKEN_BYTES} bytes.")
    secret = raw.strip()
    if len(secret) < MIN_TOKEN_BYTES or b"\x00" in raw or b"\n" in secret or b"\r" in secret:
        raise Refused(f"Relay token file {path} must hold a single-line secret of at least {MIN_TOKEN_BYTES} bytes.",
                      f"Relay token file {path} must hold a single-line secret of at least {MIN_TOKEN_BYTES} bytes.")
    return secret


def install_token_file(src_path: str, root: str, user: pwd.struct_passwd) -> str:
    """Validates and copies the token file securely into <root>/secrets/relay_token (mode 0600)."""
    secret = validate_token_file(src_path)
    dest = os.path.join(root, TOKEN_REL_PATH)
    os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
    tmp = dest + ".new"
    pathlib.Path(tmp).unlink(missing_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.fchown(fd, user.pw_uid, user.pw_gid)
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(secret + b"\n")
        os.replace(tmp, dest)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        pathlib.Path(tmp).unlink(missing_ok=True)
        raise
    return dest


def build_config(
    *,
    outbound_relay: bool = False,
    relay_specs: Optional[List[str]] = None,
    relay_domain: str = "",
    relay_port: int = 0,
    relay_auth: str = "",
    relay_token_file: str = "",
    relay_grace_ms: int = 0,
    public_host: str = "",
    public_port: int = 0,
    net: Optional[Dict[str, Any]] = None,
    operator: str = "",
) -> Optional[Dict[str, Any]]:
    """Builds and validates the relay config, enforcing strict mutual exclusion with public_host."""
    specs = [s for s in (relay_specs or []) if s.strip()]
    requested = bool(outbound_relay or specs or relay_domain.strip() or relay_port or relay_auth.strip() or relay_token_file.strip() or relay_grace_ms)
    if not requested:
        return None
    if public_host.strip():
        raise Refused("--public-host and --outbound-relay are mutually exclusive; choose either direct inbound port or outbound relay.",
                      "--public-host and --outbound-relay are mutually exclusive; choose either direct inbound port or outbound relay.")
    if public_port:
        raise Refused("--public-port cannot be combined with --outbound-relay; use --relay-port instead.",
                      "--public-port cannot be combined with --outbound-relay; use --relay-port instead.")

    net_relay = (net or {}).get("outbound_relay") or {}
    endpoints: List[Dict[str, str]] = []
    if specs:
        endpoints = [parse_control_endpoint(s) for s in specs]
    else:
        for item in net_relay.get("control_endpoints") or []:
            if not isinstance(item, dict):
                raise Refused("Network file outbound_relay.control_endpoints entries must be objects.",
                              "Network file outbound_relay.control_endpoints entries must be objects.")
            host, port = split_host_port(str(item.get("address", "")), "outbound_relay.control_endpoints.address")
            norm_addr = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            endpoints.append({"address": norm_addr, "tls_pubkey_hash": normalize_pin(str(item.get("tls_pubkey_hash", "")))})
    if not endpoints:
        raise Refused("Outbound relay mode requires at least one control endpoint (--relay host:port@<64-hex-spki> or outbound_relay.control_endpoints in the network file).",
                      "Outbound relay mode requires at least one control endpoint (--relay host:port@<64-hex-spki> or outbound_relay.control_endpoints in the network file).")

    domain_raw = relay_domain.strip() or str(net_relay.get("relay_domain") or "").strip()
    if not domain_raw:
        raise Refused("Outbound relay mode requires --relay-domain (or outbound_relay.relay_domain in the network file).",
                      "Outbound relay mode requires --relay-domain (or outbound_relay.relay_domain in the network file).")
    domain = validate_dns_name(domain_raw, "--relay-domain", min_labels=2)

    port = relay_port or int(net_relay.get("public_port") or DEFAULT_PUBLIC_PORT)
    if not 1 <= port <= 65535:
        raise Refused(f"--relay-port must be between 1 and 65535 (got {port}).",
                      f"--relay-port must be between 1 and 65535 (got {port}).")

    auth_mode = relay_auth.strip() or str(net_relay.get("auth_mode") or AUTH_SERVICE_KEY).strip()
    if auth_mode not in AUTH_MODES:
        raise Refused(f"--relay-auth must be {AUTH_SERVICE_KEY!r} or {AUTH_TOKEN!r}.",
                      f"--relay-auth must be {AUTH_SERVICE_KEY!r} or {AUTH_TOKEN!r}.")
    token_file = relay_token_file.strip()
    if auth_mode == AUTH_SERVICE_KEY and token_file:
        raise Refused("--relay-token-file must not be set when --relay-auth is service_key.",
                      "--relay-token-file must not be set when --relay-auth is service_key.")
    if auth_mode == AUTH_TOKEN and not token_file:
        raise Refused("--relay-token-file is required when --relay-auth is token.",
                      "--relay-token-file is required when --relay-auth is token.")

    grace_ms = relay_grace_ms if relay_grace_ms else int(net_relay.get("disconnect_brake_grace_ms") or DEFAULT_GRACE_MS)
    if not MIN_GRACE_MS <= grace_ms <= MAX_GRACE_MS:
        raise Refused(f"--relay-grace-ms must be between {MIN_GRACE_MS} and {MAX_GRACE_MS} (got {grace_ms}).",
                      f"--relay-grace-ms must be between {MIN_GRACE_MS} and {MAX_GRACE_MS} (got {grace_ms}).")

    chain_id = str((net or {}).get("chain_id") or "").strip()
    sni_host = sni_host_for(chain_id, operator, domain) if chain_id and operator.strip() else ""
    endpoint = ""
    if sni_host:
        endpoint = f"https://{sni_host}" if port == DEFAULT_PUBLIC_PORT else f"https://{sni_host}:{port}"

    return {
        "enabled": True,
        "relay_domain": domain,
        "public_port": port,
        "sni_host": sni_host,
        "endpoint": endpoint,
        "control_endpoints": endpoints,
        "auth_mode": auth_mode,
        "token_file": token_file,
        "disconnect_brake_grace_ms": grace_ms,
    }


def spki_sha256_from_der(cert_der: bytes) -> str:
    pub = subprocess.run(["openssl", "x509", "-inform", "DER", "-pubkey", "-noout"], input=cert_der, capture_output=True, check=True).stdout
    key = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub, capture_output=True, check=True).stdout
    return hashlib.sha256(key).hexdigest()


def probe_control_endpoint(address: str, expected_pin: str, timeout_s: float = PROBE_TIMEOUT_S) -> Tuple[bool, str]:
    """Connects over TLS 1.3 to a relay control endpoint and verifies its leaf SPKI SHA-256 pin."""
    host, port = split_host_port(address, "control endpoint")
    want = normalize_pin(expected_pin)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    try:
        with socket.create_connection((host, port), timeout=timeout_s) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                proto = tls.version() or ""
                if proto != "TLSv1.3":
                    return False, f"{address}: negotiated {proto or 'unknown'}, expected TLSv1.3"
                der = tls.getpeercert(binary_form=True)
                if not der:
                    return False, f"{address}: peer sent no certificate"
                got = spki_sha256_from_der(der)
    except (OSError, ssl.SSLError, subprocess.CalledProcessError) as err:
        return False, f"{address}: TLS 1.3 handshake failed: {err}"
    if got != want:
        return False, f"{address}: SPKI pin mismatch (got {got}, expected {want})"
    return True, f"{address}: TLS 1.3 connected and SPKI pin matched"


def resolve_ips(host: str) -> List[str]:
    """Resolves A/AAAA addresses for host; raises OSError on DNS failure."""
    infos = socket.getaddrinfo(host, None, 0, socket.SOCK_STREAM)
    out: List[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in out:
            out.append(ip)
    return out


def all_global_ips(ips: List[str]) -> bool:
    return bool(ips) and all(ipaddress.ip_address(ip).is_global for ip in ips)
