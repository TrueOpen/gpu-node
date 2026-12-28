"""Proves the public port before a bond is paid.

For a few minutes a word, made up on the spot for each address that calls, is
served on the port the node will use. The owner opens it from another network
and types the word here. Nothing else is served, whatever is asked for, and it
ends by itself.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import pathlib
import secrets
import select
import socket
import sys
import threading
import time
from typing import Any, Dict, List, Optional

from . import hostinfo, relay
from .ui import Refused, say, text

LETTERS = "abcdefghjkmnpqrstuvwxyz23456789"  # none that look alike
MINUTES = 5
VALID_DAYS = 7
TRIES = 3
AT_ONCE = 16
LINE_S = 2.0


def _file(root: str) -> pathlib.Path:
    return pathlib.Path(root, "state", "port-test.json")


def _what(cfg: Dict[str, Any]) -> List[Any]:
    r = cfg.get("outbound_relay")
    if r and r.get("enabled"):
        return ["relay", r["sni_host"], r["public_port"], [[e["address"], e["tls_pubkey_hash"]] for e in r["control_endpoints"]]]
    return [cfg["public_host"], cfg["public_port"], cfg["ports"]["keys"]]


def proven(cfg: Dict[str, Any]) -> bool:
    """A test of this very address that is not old: home connections change their address."""
    try:
        known = json.loads(_file(cfg["root"]).read_text())
        return known["what"] == _what(cfg) and 0 <= time.time() - known["at"] < VALID_DAYS * 86400
    except (OSError, ValueError, KeyError, TypeError):
        return False


class Word:
    """The listener. Every address that calls gets a word of its own, so a stranger's call proves nothing for the owner."""

    def __init__(self, port: int):
        self._key = secrets.token_bytes(32)
        self.seen: Dict[str, str] = {}  # word -> the address it was given to
        self._room = threading.BoundedSemaphore(AT_ONCE)
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self.socket.bind(("0.0.0.0", port))
        except OSError:
            self.socket.close()
            raise
        self.socket.listen(AT_ONCE)
        threading.Thread(target=self._serve, daemon=True).start()

    def word_for(self, address: str) -> str:
        digest = hmac.new(self._key, address.encode(), hashlib.sha256).digest()
        return "".join(LETTERS[b % len(LETTERS)] for b in digest[:8])

    def _serve(self) -> None:
        while True:
            try:
                peer, address = self.socket.accept()
            except OSError:
                return
            if not self._room.acquire(blocking=False):
                peer.close()
                continue
            threading.Thread(target=self._answer, args=(peer, address[0]), daemon=True).start()

    def _answer(self, peer: socket.socket, address: str) -> None:
        word = self.word_for(address)
        body = word.encode() + b"\n"
        try:
            with peer:
                peer.settimeout(LINE_S)
                try:
                    peer.recv(4096)  # looked at by nobody: the answer is the same for everything
                except OSError:
                    pass
                if len(self.seen) < 10000:
                    self.seen[word] = address
                peer.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
        except OSError:
            pass
        finally:
            self._room.release()

    def close(self) -> None:
        try:
            self.socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.socket.close()


def from_outside(address: str, own: List[str]) -> bool:
    """A public address that is neither this machine's nor its router's."""
    return ipaddress.ip_address(address).is_global and address not in own


def own_addresses(host: str) -> List[str]:
    rc, out = hostinfo.run(["ip", "-o", "addr", "show"])
    mine = [cell.split("/")[0] for line in out.splitlines() for cell in line.split()[3:4]] if rc == 0 else []
    try:
        return mine + [info[4][0] for info in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)]
    except OSError:
        return mine


class Keyboard:
    """Lines of the standard input with a deadline."""

    def __init__(self) -> None:
        self.rest = b""

    def line(self, until: float) -> Optional[str]:
        """None when the time is up or the input has ended."""
        while b"\n" not in self.rest:
            left = until - time.time()
            if left <= 0 or not select.select([sys.stdin.fileno()], [], [], left)[0]:
                return None
            block = os.read(sys.stdin.fileno(), 1024)
            if not block:
                return None
            self.rest += block
        line, _, self.rest = self.rest.partition(b"\n")
        return line.decode(errors="replace").strip().lower()


def _run_relay(cfg: Dict[str, Any], through_gateway: bool = False) -> bool:
    """Verifies TLS 1.3 + SPKI pin on every configured relay control endpoint and public DNS for sni_host."""
    r = cfg["outbound_relay"]
    all_ok = True
    for ep in r["control_endpoints"]:
        ok, msg = relay.probe_control_endpoint(ep["address"], ep["tls_pubkey_hash"])
        say(msg, msg, "✓" if ok else "✗")
        if not ok:
            all_ok = False
    if not all_ok:
        return False
    sni_host = r["sni_host"]
    if not through_gateway:
        try:
            ips = relay.resolve_ips(sni_host)
        except OSError as err:
            say(f"DNS lookup for {sni_host} failed: {err}. Configure wildcard DNS *.{r['relay_domain']} pointing to the relay public IP (or pass --through-gateway for split-horizon tests).",
                f"DNS lookup for {sni_host} failed: {err}. Configure wildcard DNS *.{r['relay_domain']} pointing to the relay public IP (or pass --through-gateway for split-horizon tests).", "✗")
            return False
        if not relay.all_global_ips(ips):
            say(f"{sni_host} resolved to non-public address ({', '.join(ips)}). Wildcard DNS *.{r['relay_domain']} must point to the relay public IP.",
                f"{sni_host} resolved to non-public address ({', '.join(ips)}). Wildcard DNS *.{r['relay_domain']} must point to the relay public IP.", "✗")
            return False
        say(f"{sni_host} resolves to public address {', '.join(ips)}.", f"{sni_host} resolves to public address {', '.join(ips)}.", "✓")
    else:
        say(f"Skipped public DNS check for {sni_host} because --through-gateway was given.",
            f"Skipped public DNS check for {sni_host} because --through-gateway was given.", "!")
    _file(cfg["root"]).write_text(json.dumps({"what": _what(cfg), "at": int(time.time())}) + "\n")
    say("Outbound relay connection and SPKI pins verified.", "Outbound relay connection and SPKI pins verified.", "✓")
    return True


def run(cfg: Dict[str, Any], minutes: int = MINUTES, through_gateway: bool = False) -> bool:
    _file(cfg["root"]).unlink(missing_ok=True)
    if cfg.get("outbound_relay") and cfg["outbound_relay"].get("enabled"):
        return _run_relay(cfg, through_gateway=through_gateway)
    port = cfg["ports"]["keys"]
    try:
        served = Word(port)
    except OSError as err:
        raise Refused(f"Port {port} cannot be used: {err}. If the node is running, stop it first.", f"Port {port} cannot be used: {err}. If the node is running, stop it first.") from None
    until = time.time() + minutes * 60
    try:
        say(f"From another network (a phone with Wi-Fi off, on mobile data) open http://{cfg['public_host']}:{cfg['public_port']}/ and type the 8 characters you see here. It ends by itself after {minutes} minutes.",
            f"From another network (a phone with Wi-Fi off, on mobile data) open http://{cfg['public_host']}:{cfg['public_port']}/ and type the 8 characters you see here. It ends by itself after {minutes} minutes.")
        keyboard = Keyboard()
        for _ in range(TRIES):
            print(text("What you see", "What you see", " / ") + ": ", end="", flush=True)
            typed = keyboard.line(until)
            if typed is None:
                break
            address = served.seen.get(typed)
            if address is None:
                say("That is not it; look again.", "That is not it; look again.", "!")
                continue
            if not from_outside(address, own_addresses(cfg["public_host"])) and not through_gateway:
                say(f"The word is right, but it was given to {address}, which is not an outside address: it may have been opened inside the same network, which proves nothing. Try again on mobile data. If a device in front of this machine rewrites addresses (Docker port mapping does) and you did use another network, run it again with --through-gateway.",
                    f"The word is right, but it was given to {address}, which is not an outside address: it may have been opened inside the same network, which proves nothing. Try again on mobile data. If a device in front of this machine rewrites addresses (Docker port mapping does) and you did use another network, run it again with --through-gateway.", "!")
                return False
            _file(cfg["root"]).write_text(json.dumps({"what": _what(cfg), "at": int(time.time())}) + "\n")
            say("The port can be reached from outside.", "The port can be reached from outside.", "✓")
            return True
    finally:
        served.close()
    say(f"Not proven, and the port is closed again. Check the router's forwarding and the cloud firewall: {cfg['public_host']}:{cfg['public_port']} has to lead to port {port} of this machine.", f"Not proven, and the port is closed again. Check the router's forwarding and the cloud firewall: {cfg['public_host']}:{cfg['public_port']} has to lead to port {port} of this machine.", "✗")
    return False
