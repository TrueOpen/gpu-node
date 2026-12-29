"""Unit tests for outbound relay mode, fail-closed drain, check-update, upgrade, and downgrade.

Runs inside tests/offline.sh (offline container without a network, no host ports).
"""
import copy
import hashlib
import http.server
import io
import json
import os
import pathlib
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]

import world  # noqa: E402
from onboard import chain, cli, doctor, engine, fetch, hostinfo, install, journal, packages, plan, porttest, relay, rollout, services, upgrade  # noqa: E402
from onboard.ui import Refused  # noqa: E402

PRO = {"index": 0, "name": "NVIDIA RTX PRO 6000 Blackwell Server Edition", "vram_mib": 97887, "free_mib": 97000, "driver": "595.112.07", "cuda": "13.0"}
EMBER = "ember-small"
OPERATOR = world.OPERATOR
PIN_A = "a" * 64
PIN_B = "b" * 64


def quiet():
    return redirect_stdout(io.StringIO())


def make_self_signed_cert(folder: str) -> tuple:
    """Generates a local EC cert/key and returns (cert_path, key_path, spki_sha256)."""
    cert = os.path.join(folder, "relay.crt")
    key = os.path.join(folder, "relay.key")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-nodes", "-days", "2", "-subj", "/CN=relay.test", "-keyout", key, "-out", cert],
        check=True, capture_output=True,
    )
    pub = subprocess.run(["openssl", "x509", "-in", cert, "-pubkey", "-noout"], check=True, capture_output=True).stdout
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub, check=True, capture_output=True).stdout
    return cert, key, hashlib.sha256(der).hexdigest()


class _TLSStubServer:
    """Minimal TLS 1.3 TCP server on 127.0.0.1:0 for relay SPKI probe tests."""

    def __init__(self, cert: str, key: str):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ctx.load_cert_chain(cert, key)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                break
            try:
                with self.ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.settimeout(1.0)
                    try:
                        tls.recv(16)
                    except OSError:
                        pass
            except OSError:
                conn.close()

    def close(self) -> None:
        self._stop = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


class _UnixHTTPServer(socketserver.UnixStreamServer):
    allow_reuse_address = True


class RelayConfigTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.token_path = os.path.join(self.tmp, "tok")
        pathlib.Path(self.token_path).write_text("super-secret-relay-token-123456\n")
        os.chmod(self.token_path, 0o600)
        self.net = {"chain_id": "trueopen-testnet-1", "rpc_endpoint": "http://127.0.0.1:1", "rest_endpoint": "http://127.0.0.1:1"}

    def test_deterministic_sni_prefix_matches_spec(self):
        want = "w-" + hashlib.sha256(f"trueopen-testnet-1:{OPERATOR}".encode()).hexdigest()[:16]
        self.assertEqual(relay.deterministic_sni_prefix("trueopen-testnet-1", OPERATOR), want)
        self.assertEqual(relay.sni_host_for("trueopen-testnet-1", OPERATOR, "Relay.Example.COM."), f"{want}.relay.example.com")

    def test_mutual_exclusion_with_public_host_and_port(self):
        with self.assertRaises(Refused) as err:
            relay.build_config(outbound_relay=True, relay_specs=[f"relay.example.com:8443@{PIN_A}"], relay_domain="relay.example.com", public_host="1.2.3.4", net=self.net, operator=OPERATOR)
        self.assertIn("mutually exclusive", err.exception.en)
        with self.assertRaises(Refused) as err2:
            relay.build_config(outbound_relay=True, relay_specs=[f"relay.example.com:8443@{PIN_A}"], relay_domain="relay.example.com", public_port=18464, net=self.net, operator=OPERATOR)
        self.assertIn("--relay-port", err2.exception.en)

    def test_dns_validation_rejects_ip_literal_and_bad_labels(self):
        for bad in ("", "1.2.3.4", "::1", "localhost", "-bad.example.com", "a..example.com", "bad_.example.com", "a" * 64 + ".example.com"):
            with self.assertRaises(Refused):
                relay.validate_dns_name(bad)

    def test_control_endpoint_parsing(self):
        ep = relay.parse_control_endpoint(f"relay.example.com:8443@0x{PIN_A.upper()}")
        self.assertEqual(ep, {"address": "relay.example.com:8443", "tls_pubkey_hash": PIN_A})
        for bad in ("relay.example.com:8443", f"relay.example.com@{PIN_A}", f"relay.example.com:0@{PIN_A}", f"relay.example.com:70000@{PIN_A}", "relay.example.com:8443@short"):
            with self.assertRaises(Refused):
                relay.parse_control_endpoint(bad)

    def test_auth_mode_mutual_exclusion_and_token_file_guards(self):
        # service_key with token_file refused
        with self.assertRaises(Refused):
            relay.build_config(outbound_relay=True, relay_specs=[f"r.example.com:8443@{PIN_A}"], relay_domain="r.example.com", relay_auth="service_key", relay_token_file=self.token_path, net=self.net, operator=OPERATOR)
        # token without token_file refused
        with self.assertRaises(Refused):
            relay.build_config(outbound_relay=True, relay_specs=[f"r.example.com:8443@{PIN_A}"], relay_domain="r.example.com", relay_auth="token", net=self.net, operator=OPERATOR)
        # loose permissions (0644) refused
        loose = os.path.join(self.tmp, "loose")
        pathlib.Path(loose).write_text("0123456789abcdef0123")
        os.chmod(loose, 0o644)
        with self.assertRaises(Refused) as err:
            relay.validate_token_file(loose)
        self.assertIn("0600", err.exception.en)
        # symlink refused
        link = os.path.join(self.tmp, "link")
        os.symlink(self.token_path, link)
        with self.assertRaises(Refused) as err2:
            relay.validate_token_file(link)
        self.assertIn("regular file", err2.exception.en)
        # short secret refused
        short = os.path.join(self.tmp, "short")
        pathlib.Path(short).write_text("too-short")
        os.chmod(short, 0o600)
        with self.assertRaises(Refused) as err3:
            relay.validate_token_file(short)
        self.assertIn("16", err3.exception.en)
        # valid 0600 secret passes
        self.assertEqual(relay.validate_token_file(self.token_path), b"super-secret-relay-token-123456")

    def test_grace_ms_bounds(self):
        for bad in (1, 4999, 120001):
            with self.assertRaises(Refused):
                relay.build_config(outbound_relay=True, relay_specs=[f"r.example.com:8443@{PIN_A}"], relay_domain="r.example.com", relay_grace_ms=bad, net=self.net, operator=OPERATOR)
        for ok_val in (5000, 30000, 120000):
            rcfg = relay.build_config(outbound_relay=True, relay_specs=[f"r.example.com:8443@{PIN_A}"], relay_domain="r.example.com", relay_grace_ms=ok_val, net=self.net, operator=OPERATOR)
            self.assertEqual(rcfg["disconnect_brake_grace_ms"], ok_val)

    def test_node_config_relay_emits_empty_listen_and_outbound_relay_block(self):
        rcfg = relay.build_config(
            outbound_relay=True,
            relay_specs=[f"r1.example.com:8443@{PIN_A}", f"r2.example.com:8443@{PIN_B}"],
            relay_domain="relay.example.com",
            relay_port=8444,
            relay_auth="token",
            relay_token_file="/opt/node/secrets/relay_token",
            relay_grace_ms=45000,
            net=self.net,
            operator=OPERATOR,
        )
        cfg = {
            "root": "/opt/node",
            "engine": "ember-engine",
            "net": self.net,
            "operator": OPERATOR,
            "builders": [OPERATOR],
            "ports": {k: 18460 + v for k, v in install.PORTS.items()},
            "public_host": "",
            "public_port": 8444,
            "max_opening_bytes": 100,
            "connection": {"protocol": "ivc-service", "link": "plain_loopback", "credentials": [], "node_data_listener": True, "health": {"path": "/alive", "passes": "HTTP 200."}},
            "rows": [{"chain_model_id": "ab" * 32, "profile_version": 1, "profile_kind": "llm_text_v1", "registry_sha256": "cd" * 32, "min_price_bid": 10}],
            "outbound_relay": rcfg,
        }
        rendered = install.node_config(cfg, "")
        am = rendered["audit_material"]
        self.assertEqual(am["key_service_listen"], "")
        self.assertEqual(am["key_service_endpoint"], f"https://{rcfg['sni_host']}:8444")
        self.assertEqual(am["outbound_relay"]["enabled"], True)
        self.assertEqual(am["outbound_relay"]["sni_host"], rcfg["sni_host"])
        self.assertEqual(am["outbound_relay"]["auth_mode"], "token")
        self.assertEqual(am["outbound_relay"]["token_file"], "/opt/node/secrets/relay_token")
        self.assertEqual(am["outbound_relay"]["disconnect_brake_grace_ms"], 45000)
        self.assertEqual(len(am["outbound_relay"]["control_endpoints"]), 2)

    def test_doctor_check_ports_relay_skips_keys_port_and_checks_dns_and_token(self):
        rcfg = relay.build_config(
            outbound_relay=True,
            relay_specs=[f"r1.example.com:8443@{PIN_A}"],
            relay_domain="relay.example.com",
            relay_auth="token",
            relay_token_file=self.token_path,
            net=self.net,
            operator=OPERATOR,
        )
        target = doctor.Target(table={"cards": [], "models": [], "support": [], "packages": {}, "refused": []}, root=self.tmp, models=[], ports=(18460, 18461, 18462, 18463, 18464, 18465), relay=rcfg)
        checked_ports = []
        with mock.patch.object(hostinfo, "port_free", side_effect=lambda p: checked_ports.append(p) or True), \
             mock.patch.object(hostinfo, "tcp_probe", return_value={"median_ms": 12.0, "failed": 0, "count": 3}), \
             mock.patch.object(relay, "resolve_ips", return_value=["1.1.1.1"]):
            rows = doctor.check_ports(target)
        # Port index 4 (18464) MUST NOT be checked in relay mode.
        self.assertNotIn(18464, checked_ports)
        self.assertEqual(len(checked_ports), 5)
        self.assertEqual([r.level for r in rows if r.name == "relay-auth"], [doctor.PASS])
        self.assertEqual([r.level for r in rows if r.name == "relay-endpoint"], [doctor.PASS])
        self.assertEqual([r.level for r in rows if r.name == "public-port"], [doctor.WARN])

        # Non-global IP must FAIL.
        with mock.patch.object(hostinfo, "port_free", return_value=True), \
             mock.patch.object(hostinfo, "tcp_probe", return_value={"median_ms": 12.0, "failed": 0, "count": 3}), \
             mock.patch.object(relay, "resolve_ips", return_value=["127.0.0.1"]):
            rows_priv = doctor.check_ports(target)
        self.assertEqual([r.level for r in rows_priv if r.name == "public-port"], [doctor.FAIL])

        # Proven port-test passes.
        target.proven_port = True
        with mock.patch.object(hostinfo, "port_free", return_value=True), \
             mock.patch.object(hostinfo, "tcp_probe", return_value={"median_ms": 12.0, "failed": 0, "count": 3}):
            rows_proven = doctor.check_ports(target)
        self.assertEqual([r.level for r in rows_proven if r.name == "public-port"], [doctor.PASS])

    def test_relay_port_test_tls13_spki_match_and_mismatch(self):
        cert, key, spki = make_self_signed_cert(self.tmp)
        srv = _TLSStubServer(cert, key)
        self.addCleanup(srv.close)
        root = os.path.join(self.tmp, "node")
        os.makedirs(os.path.join(root, "state"), exist_ok=True)
        rcfg = relay.build_config(
            outbound_relay=True,
            relay_specs=[f"127.0.0.1:{srv.port}@{spki}"],
            relay_domain="relay.example.com",
            net=self.net,
            operator=OPERATOR,
        )
        cfg = {"root": root, "public_host": "", "public_port": 443, "ports": {"keys": 18464}, "outbound_relay": rcfg}
        with quiet(), mock.patch.object(relay, "resolve_ips", return_value=["1.1.1.1"]):
            self.assertTrue(porttest.run(cfg))
        self.assertTrue(porttest.proven(cfg))

        # Private DNS fails without --through-gateway, passes with --through-gateway.
        with quiet(), mock.patch.object(relay, "resolve_ips", return_value=["127.0.0.1"]):
            self.assertFalse(porttest.run(cfg, through_gateway=False))
            self.assertFalse(porttest.proven(cfg))
            self.assertTrue(porttest.run(cfg, through_gateway=True))
            self.assertTrue(porttest.proven(cfg))

        # SPKI mismatch fails even with --through-gateway.
        bad_cfg = copy.deepcopy(cfg)
        bad_cfg["outbound_relay"]["control_endpoints"][0]["tls_pubkey_hash"] = "0" * 64
        with quiet():
            self.assertFalse(porttest.run(bad_cfg, through_gateway=True))
            self.assertFalse(porttest.proven(bad_cfg))


class DrainTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.root = os.path.join(self.tmp, "root")
        os.makedirs(os.path.join(self.root, "state"), exist_ok=True)
        os.makedirs(os.path.join(self.root, "run"), exist_ok=True)
        os.makedirs(os.path.join(self.root, "etc"), exist_ok=True)
        self._write_cortexd_yaml(intake_gate=True, memory_only=False)

        self.metrics_status = 200
        self.metrics_body = (
            'cortex_build_info{version="1.0"} 1\n'
            'cortex_intake_gate_accepting 0\n'
            'cortex_diffusion_engine_generations_in_flight 0\n'
            'cortex_panel_open_duties 0\n'
        )
        self.uds_status = 200
        self.uds_body = {"rows": []}

        outer = self

        class MetricsHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                if self.path == "/metrics":
                    data = outer.metrics_body.encode("utf-8")
                    self.send_response(outer.metrics_status)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                else:
                    self.send_response(404)
                    self.end_headers()

        self.http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MetricsHandler)
        self.addCleanup(self.http_srv.server_close)
        self.addCleanup(self.http_srv.shutdown)
        threading.Thread(target=self.http_srv.serve_forever, daemon=True).start()

        class UDSHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                data = json.dumps(outer.uds_body).encode("utf-8")
                self.send_response(outer.uds_status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.uds_path = os.path.join(self.root, "run", "cortexd.sock")
        self.uds_srv = _UnixHTTPServer(self.uds_path, UDSHandler)
        self.addCleanup(self.uds_srv.server_close)
        self.addCleanup(self.uds_srv.shutdown)
        threading.Thread(target=self.uds_srv.serve_forever, daemon=True).start()

        self.cfg = {
            "root": self.root,
            "operator": OPERATOR,
            "net": {"chain_id": "trueopen-testnet-1", "rpc_endpoint": "http://127.0.0.1:1", "rest_endpoint": "http://127.0.0.1:1"},
            "ports": {"health": self.http_srv.server_port, "engine": 18460},
        }

    def _write_cortexd_yaml(self, intake_gate: bool, memory_only: bool) -> None:
        doc = {
            "dispatch": {"intake_gate": {"file": f"{self.root}/run/intake.json"}} if intake_gate else {},
            "signer": {"password_file": f"{self.root}/keys/password"},
            "audit_material": {"enabled": True, "memory_only": memory_only},
        }
        pathlib.Path(self.root, "etc", "cortexd.yaml").write_text("# header\n" + json.dumps(doc))

    def test_parse_prometheus_handles_labels_and_rejects_nan_inf(self):
        parsed = rollout.parse_prometheus('# HELP x y\ncortex_task_queue_rows{role="worker",status="pending"} 2\ncortex_build_info{v="a } b"} 1 170000\ngo_gc_duration_seconds{quantile="0.5"} NaN\n')
        self.assertEqual(parsed["cortex_task_queue_rows"], [2.0])
        self.assertEqual(parsed["cortex_build_info"], [1.0])
        self.assertNotIn("go_gc_duration_seconds", parsed)
        with self.assertRaises(ValueError):
            rollout.parse_prometheus("cortex_task_queue_rows NaN\n")
        with self.assertRaises(ValueError):
            rollout.parse_prometheus("cortex_task_queue_rows +Inf\n")

    def test_drain_passes_when_all_zero_and_non_diffusion_omits_generations(self):
        self.assertEqual(rollout.drain_snapshot(self.cfg)[0], True)
        # Non-diffusion node omits cortex_diffusion_engine_generations_in_flight & panel duties.
        self.metrics_body = 'cortex_build_info{version="1.0"} 1\ncortex_intake_gate_accepting 0\n'
        self.assertEqual(rollout.drain_snapshot(self.cfg)[0], True)

    def test_drain_fail_closed_on_each_signal_and_error(self):
        # 1. HTTP 500 on /metrics
        self.metrics_status = 500
        ok, msg = rollout.drain_snapshot(self.cfg)
        self.assertFalse(ok)
        self.assertIn("500", msg)
        self.metrics_status = 200

        # 2. Missing cortex_build_info
        self.metrics_body = "cortex_intake_gate_accepting 0\n"
        ok, msg = rollout.drain_snapshot(self.cfg)
        self.assertFalse(ok)
        self.assertIn("cortex_build_info", msg)

        # 3. Intake gate still accepting
        self.metrics_body = 'cortex_build_info{v="1"} 1\ncortex_intake_gate_accepting 1\n'
        ok, msg = rollout.drain_snapshot(self.cfg)
        self.assertFalse(ok)
        self.assertIn("cortex_intake_gate_accepting", msg)

        # 4. Intake gate metric missing while configured
        self.metrics_body = 'cortex_build_info{v="1"} 1\n'
        ok, msg = rollout.drain_snapshot(self.cfg)
        self.assertFalse(ok)
        self.assertIn("cortex_intake_gate_accepting", msg)

        # 5. Task queue rows non-zero
        self.metrics_body = 'cortex_build_info{v="1"} 1\ncortex_intake_gate_accepting 0\ncortex_task_queue_rows{role="worker",status="running"} 2\n'
        ok, msg = rollout.drain_snapshot(self.cfg)
        self.assertFalse(ok)
        self.assertIn("cortex_task_queue_rows", msg)

        # 6. Diffusion generations in flight non-zero (exact metric name!)
        self.metrics_body = 'cortex_build_info{v="1"} 1\ncortex_intake_gate_accepting 0\ncortex_diffusion_engine_generations_in_flight 1\n'
        ok, msg = rollout.drain_snapshot(self.cfg)
        self.assertFalse(ok)
        self.assertIn("cortex_diffusion_engine_generations_in_flight", msg)

        # 7. Panel open duties non-zero
        self.metrics_body = 'cortex_build_info{v="1"} 1\ncortex_intake_gate_accepting 0\ncortex_panel_open_duties 1\n'
        ok, msg = rollout.drain_snapshot(self.cfg)
        self.assertFalse(ok)
        self.assertIn("cortex_panel_open_duties", msg)

        # 8. UDS reports active row even when /metrics says 0
        self.metrics_body = 'cortex_build_info{v="1"} 1\ncortex_intake_gate_accepting 0\n'
        self.uds_body = {"rows": [{"queue_id": "q1", "task_id": "t1"}]}
        ok, msg = rollout.drain_snapshot(self.cfg)
        self.assertFalse(ok)
        self.assertIn("UDS", msg)
        self.uds_body = {"rows": []}

        # 9. UDS returns HTTP 500
        self.uds_status = 500
        ok, msg = rollout.drain_snapshot(self.cfg)
        self.assertFalse(ok)
        self.uds_status = 200

        # 10. UDS socket missing
        os.unlink(self.uds_path)
        ok, msg = rollout.drain_snapshot(self.cfg)
        self.assertFalse(ok)
        self.assertIn("socket", msg)

    def test_drain_timeout_keeps_state_pause_active_and_force_drain_overrides(self):
        self.metrics_body = 'cortex_build_info{v="1"} 1\ncortex_intake_gate_accepting 0\ncortex_diffusion_engine_generations_in_flight 1\n'
        pause = os.path.join(self.root, "state", "pause")
        self.assertFalse(os.path.exists(pause))
        with self.assertRaises(Refused) as err:
            rollout.wait_drain(self.cfg, timeout_s=0, poll_s=0.01)
        self.assertIn("remains paused", err.exception.en)
        self.assertTrue(os.path.exists(pause))
        # --force-drain overrides with warning
        with quiet():
            rollout.wait_drain(self.cfg, timeout_s=0, force_drain=True)

    def test_ram_only_bond_guard(self):
        # Disk-backed node passes without confirm
        rollout.check_ram_only_bond(self.cfg, confirm_ram_stop=False)
        # RAM-only node with bond on chain fails without --confirm-ram-stop
        self._write_cortexd_yaml(intake_gate=True, memory_only=True)
        with mock.patch.object(chain.Chain, "bond", return_value={"active_bond": "5000000000"}):
            with self.assertRaises(Refused) as err:
                rollout.check_ram_only_bond(self.cfg, confirm_ram_stop=False)
            self.assertIn("--confirm-ram-stop", err.exception.en)
            with quiet():
                rollout.check_ram_only_bond(self.cfg, confirm_ram_stop=True)
        # RAM-only node with unreachable chain also fails without --confirm-ram-stop
        with mock.patch.object(chain.Chain, "bond", side_effect=chain.ChainError("down")):
            with self.assertRaises(Refused):
                rollout.check_ram_only_bond(self.cfg, confirm_ram_stop=False)


class _FakeManager:
    def __init__(self, state_box: dict):
        self.box = state_box

    def status(self):
        return dict(self.box["services"])

    def start(self):
        self.box["starts"] += 1
        if self.box.get("fail_on_engine_version") == self.box["current_version"]():
            self.box["services"] = {"engine": "failed", "tunnel": "active", "gate": "active", "node": "active"}
        else:
            self.box["services"] = {"engine": "active", "tunnel": "active", "gate": "active", "node": "active"}

    def stop(self):
        self.box["stops"] += 1
        self.box["services"] = {"engine": "inactive", "tunnel": "inactive", "gate": "inactive", "node": "inactive"}

    def install(self, _journal):
        pass


class UpgradeDowngradeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

        class Handler(world.Chain):
            files, folder, served = {}, self.tmp, self.tmp

        self.handler = Handler
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.net = {"chain_id": "trueopen-testnet-1", "rpc_endpoint": self.url, "rest_endpoint": self.url}
        self.package = world.build(self.tmp, self.url)

        # Build v2 engine tarball and v2 packages directory
        self.v2_raw = world.engine({"format": 1, "one_card_visible": True, "shm_min_gb": 0}, "2")
        pathlib.Path(self.tmp, "engine2.tar.gz").write_bytes(self.v2_raw)
        v2_pkg = copy.deepcopy(self.package)
        p1 = v2_pkg["engine"]["packages"][0]
        v2_pkg["engine"]["packages"].append({
            **p1, "version": "2", "url": self.url + "/engine2.tar.gz", "sha256": world.sha(self.v2_raw), "published_on": "2026-12-02"
        })
        self.v2_dir = os.path.join(self.tmp, "v2_packages")
        os.makedirs(self.v2_dir, exist_ok=True)
        pathlib.Path(self.v2_dir, "ember-hologram.json").write_text(json.dumps(v2_pkg))
        # Symlink tests/ next to v2_packages so selftest cases resolve
        os.symlink(os.path.join(self.tmp, "tests"), os.path.join(self.tmp, "v2_tests"))

        # Seed a realistic installed v1 node under self.root
        self.root = os.path.join(self.tmp, "root")
        for d in ("state", "bin", "etc", "lib/packages", "lib/onboard", "registry", "cache", "transactions", "weights/parts", "data/engine", "run", "keys", "secrets/tls", "engine/bin"):
            os.makedirs(os.path.join(self.root, d), exist_ok=True)
        self.bin_dir = os.path.join(self.tmp, "bins")
        os.makedirs(self.bin_dir, exist_ok=True)
        for name, content in (("cortexd", b"#!/bin/sh\n# v1\n"), ("cortexctl", b"#!/bin/sh\n# v1\n")):
            p = pathlib.Path(self.bin_dir, name)
            p.write_bytes(content)
            os.chmod(p, 0o755)
            shutil_dst = pathlib.Path(self.root, "bin", name)
            shutil_dst.write_bytes(content)
            os.chmod(shutil_dst, 0o755)

        reg_src = pathlib.Path(self.tmp, "registry.json").read_bytes()
        pathlib.Path(self.root, "registry", "registry.json").write_bytes(reg_src)
        for rel, body in (("parts/one.bin", b"1" * 3000), ("parts/two.bin", b"2" * 5000), ("extra/guard/guard.bin", b"g" * 100)):
            fp = pathlib.Path(self.root, "weights", rel)
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_bytes(body)

        # Unpack v1 engine into root/engine
        v1_pkg = self.package["engine"]["packages"][0]
        fetch.unpack(os.path.join(self.tmp, "engine.tar.gz"), os.path.join(self.root, "engine"))
        pathlib.Path(self.root, "engine", ".package").write_text(v1_pkg["sha256"])
        pathlib.Path(self.root, "engine", ".installed").write_text(v1_pkg["sha256"])
        pathlib.Path(self.root, "engine", "ready").touch()

        cat = packages.Catalog()
        cat.add("ember-hologram.json", json.dumps(self.package).encode(), self.tmp)
        packages.save(cat.table, "ember-hologram", os.path.join(self.root, "lib", "packages"))
        pathlib.Path(doctor.accepted_file(self.root)).write_text(packages.licence_mark(self.package) + "\n")

        row = {**cat.table["support"][0], "profile_kind": "llm_text_v1"}
        self.cfg = {
            "format": 1, "root": self.root, "instance": "test-node", "engine": "ember-engine",
            "engine_package": v1_pkg, "connection": self.package["engine"]["connection"],
            "telemetry_env": self.package["privacy"]["telemetry_env"], "package": "ember-hologram",
            "operator": OPERATOR, "net": self.net, "rows": [row], "gpu": 0, "builders": [OPERATOR],
            "ports": {k: 18460 + v for k, v in install.PORTS.items()}, "public_host": "1.0.0.1", "public_port": 18464,
            "card": PRO["name"], "max_opening_bytes": 100663296, "user": "root", "systemd": False, "services": [],
        }
        pathlib.Path(self.root, "etc", "cortexd.yaml").write_text("# yaml\n" + json.dumps(install.node_config(self.cfg, "0" * 64)))
        pathlib.Path(self.root, "state", "install.json").write_text(json.dumps(self.cfg, indent=1))
        # Register the standard installed directories in journal.json just like install.py does.
        j = journal.Journal(self.root)
        for name, kind in journal.LAYOUT.items():
            if name not in ("engine.last-good", "weights.last-good"):
                j.add(kind, path=os.path.join(self.root, name))

        # Mark v1 selftest as passed
        with mock.patch.object(hostinfo, "gpus", return_value=[PRO]):
            st_path, st_val = engine._state(self.cfg)
            pathlib.Path(st_path).write_text(st_val + "\n")

        self.box = {
            "services": {"engine": "active", "tunnel": "active", "gate": "active", "node": "active"},
            "starts": 0, "stops": 0, "fail_on_engine_version": None,
            "current_version": lambda: pathlib.Path(self.root, "engine", "version").read_text().strip(),
        }

        # Patch host checks so tests run without root/GPU
        patches = [
            mock.patch.object(hostinfo, "gpus", return_value=[PRO]),
            mock.patch.object(hostinfo, "cpu_model", return_value="Some CPU"),
            mock.patch.object(hostinfo, "cpu_quota", return_value=(8, 8.0)),
            mock.patch.object(hostinfo, "ram_gb", return_value=64.0),
            mock.patch.object(hostinfo, "disk_free_gb", return_value=200.0),
            mock.patch.object(hostinfo, "fsync_latency_ms", return_value={"p50": 1.0, "p99": 2.0}),
            mock.patch.object(hostinfo, "mount_type", return_value="tmpfs"),
            mock.patch.object(hostinfo, "disk_total_gb", return_value=32.0),
            mock.patch.object(hostinfo, "swap_on", return_value=False),
            mock.patch.object(install, "os_packages"),
            mock.patch.object(install, "ensure_user", return_value=mock.Mock(pw_uid=os.getuid(), pw_gid=os.getgid())),
            mock.patch.object(rollout, "_existing_tls_pin", return_value="0" * 64),
            mock.patch.object(services, "manager", side_effect=lambda _cfg: _FakeManager(self.box)),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def _patch_selftest(self, succeed_versions):
        def fake_selftest(cfg, _maker):
            ver = cfg["engine_package"]["version"]
            if ver in succeed_versions:
                st_path, st_val = engine._state(cfg)
                pathlib.Path(st_path).write_text(st_val + "\n")
                return True
            return False
        return mock.patch.object(engine, "selftest", side_effect=fake_selftest)

    def test_check_update_noop_and_diff(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = rollout.check_update(self.cfg, packages_dir=os.path.join(self.tmp, "packages"), bin_dir=self.bin_dir, as_json=True)
        self.assertEqual(rc, 0)
        self.assertFalse(json.loads(out.getvalue())["has_updates"])

        out2 = io.StringIO()
        with redirect_stdout(out2):
            rc2 = rollout.check_update(self.cfg, packages_dir=self.v2_dir, bin_dir=self.bin_dir, as_json=True)
        self.assertEqual(rc2, 0)
        data = json.loads(out2.getvalue())
        self.assertTrue(data["has_updates"])
        self.assertIn("engine", data["changes"])

    def test_upgrade_refuses_pending_transaction(self):
        os.makedirs(os.path.join(self.root, "state", "before-upgrade"), exist_ok=True)
        pathlib.Path(self.root, "state", "before-upgrade", "complete").touch()
        with self.assertRaises(Refused) as err:
            rollout.run_upgrade(self.cfg, packages_dir=self.v2_dir, bin_dir=self.bin_dir, drain_timeout=0)
        self.assertIn("pending", err.exception.en)

    def test_upgrade_refuses_env_class_change_without_flag(self):
        v2_env = json.loads(pathlib.Path(self.v2_dir, "ember-hologram.json").read_text())
        new_env = "ee" * 32
        v2_env["support"][0]["env_class_id"] = new_env
        v2_env["engine"]["packages"][-1]["env_class_ids"] = [new_env]
        env_dir = os.path.join(self.tmp, "v2_env")
        os.makedirs(env_dir, exist_ok=True)
        pathlib.Path(env_dir, "ember-hologram.json").write_text(json.dumps(v2_env))
        with self.assertRaises(Refused) as err:
            rollout.run_upgrade(self.cfg, packages_dir=env_dir, bin_dir=self.bin_dir, drain_timeout=0)
        self.assertIn("--allow-env-change", err.exception.en)

    def test_upgrade_refuses_licence_change_without_flag(self):
        v2_lic = json.loads(pathlib.Path(self.v2_dir, "ember-hologram.json").read_text())
        v2_lic["engine"]["licences"][0]["licence"]["name"] = "Acme-2.0"
        lic_dir = os.path.join(self.tmp, "v2_lic")
        os.makedirs(lic_dir, exist_ok=True)
        pathlib.Path(lic_dir, "ember-hologram.json").write_text(json.dumps(v2_lic))
        with self.assertRaises(Refused) as err:
            rollout.run_upgrade(self.cfg, packages_dir=lic_dir, bin_dir=self.bin_dir, drain_timeout=0)
        self.assertIn("--accept-licences", err.exception.en)

    def test_upgrade_noop_does_not_pause_or_stop(self):
        with quiet():
            rc = rollout.run_upgrade(self.cfg, packages_dir=os.path.join(self.tmp, "packages"), bin_dir=self.bin_dir)
        self.assertEqual(rc, 0)
        self.assertEqual(self.box["stops"], 0)
        self.assertFalse(os.path.exists(os.path.join(self.root, "state", "pause")))

    def test_upgrade_drain_timeout_aborts_without_stopping_and_keeps_pause(self):
        with quiet(), mock.patch.object(rollout, "drain_snapshot", return_value=(False, "active task")):
            with self.assertRaises(Refused) as err:
                rollout.run_upgrade(self.cfg, packages_dir=self.v2_dir, bin_dir=self.bin_dir, drain_timeout=0)
        self.assertIn("remains paused", err.exception.en)
        self.assertEqual(self.box["stops"], 0)
        self.assertTrue(os.path.exists(os.path.join(self.root, "state", "pause")))
        self.assertEqual(pathlib.Path(self.root, "engine", "version").read_text().strip(), "1")

    def test_upgrade_keep_previous_isolates_last_good_and_downgrade_restores(self):
        with quiet(), \
             mock.patch.object(rollout, "drain_snapshot", return_value=(True, "drained")), \
             mock.patch.object(rollout, "_http_200", return_value=(True, "HTTP 200")), \
             self._patch_selftest({"1", "2"}):
            rc = rollout.run_upgrade(self.cfg, packages_dir=self.v2_dir, bin_dir=self.bin_dir, keep_previous=True, drain_timeout=5, health_timeout=5)
        self.assertEqual(rc, 0)
        self.assertEqual(pathlib.Path(self.root, "engine", "version").read_text().strip(), "2")
        self.assertFalse(upgrade.pending(self.root))
        self.assertTrue(upgrade.has_last_good(self.root))
        self.assertTrue(os.path.isdir(os.path.join(self.root, "engine.last-good")))
        self.assertFalse(os.path.exists(os.path.join(self.root, "engine.previous")))
        self.assertFalse(os.path.exists(os.path.join(self.root, "state", "pause")))

        # Downgrade back to v1 cleanly
        cfg2 = services.load(self.root)
        with quiet(), \
             mock.patch.object(rollout, "drain_snapshot", return_value=(True, "drained")), \
             mock.patch.object(rollout, "_http_200", return_value=(True, "HTTP 200")), \
             self._patch_selftest({"1", "2"}):
            rc_down = rollout.run_downgrade(cfg2, drain_timeout=5, health_timeout=5)
        self.assertEqual(rc_down, 0)
        self.assertEqual(pathlib.Path(self.root, "engine", "version").read_text().strip(), "1")
        self.assertFalse(upgrade.pending(self.root))
        self.assertFalse(upgrade.has_last_good(self.root))
        self.assertFalse(os.path.exists(os.path.join(self.root, "engine.last-good")))
        self.assertEqual(self.box["services"]["node"], "active")

    def test_upgrade_selftest_failure_rolls_back_clears_tx_and_restarts_old(self):
        pathlib.Path(self.root, "transactions", "1-register.json").write_text("{}")
        with quiet(), \
             mock.patch.object(rollout, "drain_snapshot", return_value=(True, "drained")), \
             self._patch_selftest({"1"}):
            rc = rollout.run_upgrade(self.cfg, packages_dir=self.v2_dir, bin_dir=self.bin_dir, drain_timeout=5)
        self.assertEqual(rc, 1)
        self.assertEqual(pathlib.Path(self.root, "engine", "version").read_text().strip(), "1")
        self.assertFalse(os.path.exists(os.path.join(self.root, "transactions", "1-register.json")))
        self.assertFalse(upgrade.pending(self.root))
        self.assertEqual(self.box["services"]["engine"], "active")
        self.assertFalse(os.path.exists(os.path.join(self.root, "state", "pause")))

    def test_upgrade_post_start_health_failure_rolls_back_and_restarts_old(self):
        # Case 1: /readyz returns 503 -> health timeout -> auto-rollback + restart v1
        with quiet(), \
             mock.patch.object(rollout, "drain_snapshot", return_value=(True, "drained")), \
             mock.patch.object(rollout, "_http_200", side_effect=lambda u: (True, "HTTP 200") if "/alive" in u else (False, "HTTP 503")), \
             self._patch_selftest({"1", "2"}):
            rc = rollout.run_upgrade(self.cfg, packages_dir=self.v2_dir, bin_dir=self.bin_dir, drain_timeout=5, health_timeout=0)
        self.assertEqual(rc, 1)
        self.assertEqual(pathlib.Path(self.root, "engine", "version").read_text().strip(), "1")
        self.assertEqual(self.box["services"]["engine"], "active")
        self.assertFalse(upgrade.pending(self.root))

        # Case 2: engine enters failed state immediately -> instant rollback + restart v1
        self.box["fail_on_engine_version"] = "2"
        with quiet(), \
             mock.patch.object(rollout, "drain_snapshot", return_value=(True, "drained")), \
             mock.patch.object(rollout, "_http_200", return_value=(True, "HTTP 200")), \
             self._patch_selftest({"1", "2"}):
            rc2 = rollout.run_upgrade(self.cfg, packages_dir=self.v2_dir, bin_dir=self.bin_dir, drain_timeout=5, health_timeout=30)
        self.assertEqual(rc2, 1)
        self.assertEqual(pathlib.Path(self.root, "engine", "version").read_text().strip(), "1")
        self.assertEqual(self.box["services"]["engine"], "active")

    def test_downgrade_health_failure_rolls_back_to_v2_and_preserves_last_good(self):
        with quiet(), \
             mock.patch.object(rollout, "drain_snapshot", return_value=(True, "drained")), \
             mock.patch.object(rollout, "_http_200", return_value=(True, "HTTP 200")), \
             self._patch_selftest({"1", "2"}):
            self.assertEqual(rollout.run_upgrade(self.cfg, packages_dir=self.v2_dir, bin_dir=self.bin_dir, keep_previous=True, drain_timeout=5, health_timeout=5), 0)
        cfg2 = services.load(self.root)
        # Fail health check during downgrade -> must roll back to v2 and keep last-good intact!
        with quiet(), \
             mock.patch.object(rollout, "drain_snapshot", return_value=(True, "drained")), \
             mock.patch.object(rollout, "_http_200", return_value=(False, "HTTP 503")), \
             self._patch_selftest({"1", "2"}):
            rc = rollout.run_downgrade(cfg2, drain_timeout=5, health_timeout=0)
        self.assertEqual(rc, 1)
        self.assertEqual(pathlib.Path(self.root, "engine", "version").read_text().strip(), "2")
        self.assertTrue(upgrade.has_last_good(self.root))
        self.assertTrue(os.path.isdir(os.path.join(self.root, "engine.last-good")))
        self.assertEqual(self.box["services"]["engine"], "active")

    def test_binary_only_upgrade_keep_previous_then_failing_downgrade_preserves_engine(self):
        # Upgrade only cortexd binary while keeping the exact same engine (v1 -> v1b).
        bin_v2 = os.path.join(self.tmp, "bins_v2")
        os.makedirs(bin_v2, exist_ok=True)
        for name, content in (("cortexd", b"#!/bin/sh\n# v2-binary\n"), ("cortexctl", b"#!/bin/sh\n# v1\n")):
            p = pathlib.Path(bin_v2, name)
            p.write_bytes(content)
            os.chmod(p, 0o755)
        with quiet(), \
             mock.patch.object(rollout, "drain_snapshot", return_value=(True, "drained")), \
             mock.patch.object(rollout, "_http_200", return_value=(True, "HTTP 200")), \
             self._patch_selftest({"1"}):
            rc_up = rollout.run_upgrade(self.cfg, packages_dir=os.path.join(self.tmp, "packages"), bin_dir=bin_v2, keep_previous=True, drain_timeout=5, health_timeout=5)
        self.assertEqual(rc_up, 0)
        self.assertIn(b"# v2-binary", pathlib.Path(self.root, "bin", "cortexd").read_bytes())
        self.assertTrue(upgrade.has_last_good(self.root))
        self.assertFalse(os.path.exists(os.path.join(self.root, "engine.last-good")))

        # Now downgrade fails post-start health check: must NOT move the only engine/ into engine.last-good/,
        # must cleanly roll back to v2 binary, keep engine/ intact, and restart v2!
        cfg2 = services.load(self.root)
        with quiet(), \
             mock.patch.object(rollout, "drain_snapshot", return_value=(True, "drained")), \
             mock.patch.object(rollout, "_http_200", return_value=(False, "HTTP 503")), \
             self._patch_selftest({"1"}):
            rc_down = rollout.run_downgrade(cfg2, drain_timeout=5, health_timeout=0)
        self.assertEqual(rc_down, 1)
        self.assertTrue(os.path.isdir(os.path.join(self.root, "engine")))
        self.assertFalse(os.path.exists(os.path.join(self.root, "engine.last-good")))
        self.assertEqual(pathlib.Path(self.root, "engine", "version").read_text().strip(), "1")
        self.assertIn(b"# v2-binary", pathlib.Path(self.root, "bin", "cortexd").read_bytes())
        self.assertFalse(upgrade.pending(self.root))
        self.assertTrue(upgrade.has_last_good(self.root))
        self.assertEqual(self.box["services"]["engine"], "active")

    def test_cli_upgrade_and_downgrade_enforce_require_own(self):
        # Place an unmanaged engine.last-good dir inside an already-journaled root.
        unmanaged = os.path.join(self.root, "engine.last-good")
        os.makedirs(unmanaged, exist_ok=True)
        marker = pathlib.Path(unmanaged, "owner-file.txt")
        marker.write_text("do not delete")

        for argv in (
            ["upgrade", "--root", self.root, "--packages", self.v2_dir, "--bin-dir", self.bin_dir],
            ["downgrade", "--root", self.root],
        ):
            args = cli.parser().parse_args(argv)
            with self.assertRaises(Refused) as err:
                cli.run(args)
            self.assertIn("engine.last-good", err.exception.en)
        self.assertTrue(marker.is_file())

        # Also verify direct rollout calls refuse when journal.json is missing while install.json exists.
        pathlib.Path(unmanaged, "owner-file.txt").unlink()
        os.rmdir(unmanaged)
        pathlib.Path(self.root, "state", "journal.json").unlink()
        with self.assertRaises(Refused) as err_up:
            rollout.run_upgrade(self.cfg, packages_dir=self.v2_dir, bin_dir=self.bin_dir, drain_timeout=0)
        self.assertIn("already holds other things", err_up.exception.en)
        with self.assertRaises(Refused) as err_down:
            rollout.run_downgrade(self.cfg, drain_timeout=0)
        self.assertIn("already holds other things", err_down.exception.en)

    def test_save_last_good_invalidates_old_complete_before_replacing_engine(self):
        # Seed an existing v0 last-good snapshot and a pending v1 before-upgrade snapshot with engine.previous.
        lg_dir = pathlib.Path(upgrade.last_good_folder(self.root))
        (lg_dir / "state").mkdir(parents=True, exist_ok=True)
        (lg_dir / "state" / "install.json").write_text(json.dumps(self.cfg))
        (lg_dir / "complete").touch()
        self.assertTrue(upgrade.has_last_good(self.root))

        upgrade.begin(self.root, force=True)
        os.makedirs(os.path.join(self.root, "engine.previous"), exist_ok=True)
        real_rename = os.rename

        def interrupt_on_engine_rename(src, dst):
            if os.path.basename(dst) == "engine.last-good":
                # At the exact moment engine.last-good is about to be overwritten, old complete MUST already be gone.
                self.assertFalse(upgrade.has_last_good(self.root))
                raise OSError("simulated power cut")
            return real_rename(src, dst)

        with mock.patch.object(os, "rename", side_effect=interrupt_on_engine_rename):
            with self.assertRaises(OSError):
                upgrade.save_last_good(self.root, journal.Journal(self.root))
        self.assertFalse(upgrade.has_last_good(self.root))


if __name__ == "__main__":
    unittest.main()
