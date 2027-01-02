"""The install itself. Every step checks what is already done, so it can be run again."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import pathlib
import pwd
import re
import secrets
import shutil
import subprocess
from typing import Any, Dict, List

from . import connection, doctor, engine, fetch, hostinfo, packages, plan, relay, services, table as tables, upgrade
from .chain import Chain, ChainError
from .connection import CLIENT_NAME, SERVER_NAME
from .doctor import Target
from .journal import LAYOUT, Journal, require_own
from .ui import Refused, say, step

SERVICE_USER = "trueopen"
PORTS = {"engine": 0, "tunnel": 1, "health": 2, "data": 3, "keys": 4, "engine_aux": 5}
# Audit material is kept this long at most. cortexd does not start with less than the chain's max_audit_lifecycle_blocks.
LIFECYCLE_CAP_BLOCKS = 275000
# git: some engines are a checkout and report their version with it, also at run time.
PACKAGES = {"openssl": "openssl", "git": "git"}
ADDRESS = re.compile(r"^[a-z]+1[02-9ac-hj-np-z]{38,58}$")


def sh(args: List[str], **kw: Any) -> str:
    r = subprocess.run(args, capture_output=True, text=True, **kw)
    if r.returncode != 0:
        raise Refused(f"Command failed: {args[0]} {args[1] if len(args) > 1 else ''}: {(r.stderr or r.stdout)[-600:]}",
                      f"Command failed: {args[0]} {args[1] if len(args) > 1 else ''}: {(r.stderr or r.stdout)[-600:]}")
    return r.stdout


def pick_rows(target: Target) -> List[Dict[str, Any]]:
    """The rows to install: the chosen models, or the only possible choice (doctor.settle_models)."""
    found = doctor.groups(target)
    rows = next(iter(found.values())) if len(found) == 1 else []
    missing = set(target.models) - {r["model"] for r in rows}
    if not target.models or not rows or missing:
        ids = " | ".join(sorted(", ".join(sorted({r["model"] for r in g})) for g in found.values())) or "-"
        raise Refused(f"Choose what to run with --models; one install takes models that share one engine package and one registration. Possible (separated by |): {ids}",
                      f"Choose what to run with --models; one install takes models that share one engine package and one registration. Possible (separated by |): {ids}")
    return rows


def source_of(net: Dict[str, Any], group: str, name: str) -> Dict[str, str]:
    source = net.get(group, {}).get(name) or {}
    if not source.get("url") or not re.fullmatch(r"[0-9a-f]{64}", source.get("sha256", "")):
        raise Refused(f"The network file names no package for {name} ({group}.{name} needs url and sha256). If it is not published yet, ask TrueOpen for it. Nothing was installed.",
                      f"The network file names no package for {name} ({group}.{name} needs url and sha256). If it is not published yet, ask TrueOpen for it. Nothing was installed.")
    return source


def os_packages(tunnel: bool) -> None:
    missing = [pkg for cmd, pkg in {**PACKAGES, **({"stunnel": "stunnel4"} if tunnel else {})}.items() if not shutil.which(cmd) and not shutil.which(cmd + "4")]
    if not missing:
        say("System packages are present.", "System packages are present.", "✓")
        return
    if not shutil.which("apt-get"):
        raise Refused(f"Install these first: {', '.join(missing)}", f"Install these first: {', '.join(missing)}")
    env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
    sh(["apt-get", "update", "-qq"], env=env)
    sh(["apt-get", "install", "-y", "-qq", "--no-install-recommends", *missing], env=env)
    say(f"Installed: {', '.join(missing)} (a rollback leaves them)", f"Installed: {', '.join(missing)} (a rollback leaves them)", "✓")


def ensure_user() -> pwd.struct_passwd:
    try:
        return pwd.getpwnam(SERVICE_USER)
    except KeyError:
        sh(["useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", SERVICE_USER])
        return pwd.getpwnam(SERVICE_USER)


def write_secret(path: str, value: str, user: pwd.struct_passwd) -> None:
    """Creates a 0600 file once; an existing one is left as it is."""
    if os.path.exists(path):
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(value)
    os.chown(path, user.pw_uid, user.pw_gid)


def make_keys(cfg: Dict[str, Any], user: pwd.struct_passwd, journal: Journal) -> Dict[str, Any]:
    """The service key: made here, encrypted, 0600, never printed. The operator key never comes to this machine."""
    keys = os.path.join(cfg["root"], "keys")
    record, keystore = os.path.join(keys, "registration.json"), os.path.join(keys, "service.json")
    if os.path.exists(record):
        reg = json.loads(pathlib.Path(record).read_text())
        if reg["operator_address"] != cfg["operator"] or reg["chain_id"] != cfg["net"]["chain_id"]:
            raise Refused(f"The keys in {keys} belong to another operator or chain. Use another --root.", f"The keys in {keys} belong to another operator or chain. Use another --root.")
        say("The service key exists and is kept.", "The service key exists and is kept.", "✓")
        return reg
    if os.path.exists(keystore):
        raise Refused(f"{keystore} exists without its registration record and will not be overwritten. Back it up and move it away first.", f"{keystore} exists without its registration record and will not be overwritten. Back it up and move it away first.")
    write_secret(os.path.join(keys, "password"), secrets.token_urlsafe(32), user)
    out = sh([os.path.join(cfg["root"], "bin", "cortexctl"), "onboard", "--chain-id", cfg["net"]["chain_id"], "--operator", cfg["operator"],
              "--keystore", keystore, "--password-file", os.path.join(keys, "password"), "--format", "json"])
    reg = json.loads(out)
    fd = os.open(record, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(reg, fh, indent=1)
    for path in (record, keystore):
        os.chmod(path, 0o600)
        os.chown(path, user.pw_uid, user.pw_gid)
    say(f"Service key made and stored encrypted in {keystore} (mode 600). Back up the whole {keys} directory.",
        f"Service key made and stored encrypted in {keystore} (mode 600). Back up the whole {keys} directory.", "✓")
    return reg


def make_certificates(folder: str, user: pwd.struct_passwd) -> str:
    """A private CA with one server and one client certificate for the engine link. Returns the server key pin."""
    def f(name: str) -> str:
        return os.path.join(folder, name)

    if not all(os.path.exists(f(n)) for n in ("ca.pem", "server.crt", "server.key", "client.crt", "client.key")):
        sh(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "825", "-subj", "/CN=TrueOpen node local CA",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", f("ca.key"), "-out", f("ca.pem")])
        for who, name, use, extra in (("server", SERVER_NAME, "serverAuth", ",IP:127.0.0.1"), ("client", CLIENT_NAME, "clientAuth", "")):
            sh(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-subj", f"/CN={name}", "-keyout", f(who + ".key"), "-out", f(who + ".csr")])
            pathlib.Path(f(who + ".ext")).write_text(
                f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={use}\nsubjectAltName=DNS:{name}{extra}\n")
            sh(["openssl", "x509", "-req", "-days", "825", "-in", f(who + ".csr"), "-CA", f("ca.pem"), "-CAkey", f("ca.key"), "-CAcreateserial", "-extfile", f(who + ".ext"), "-out", f(who + ".crt")])
            os.unlink(f(who + ".csr"))
            os.unlink(f(who + ".ext"))
        os.unlink(f("ca.key"))  # no further certificate is ever signed with it
    for name in os.listdir(folder):
        os.chmod(f(name), 0o600)
        os.chown(f(name), user.pw_uid, user.pw_gid)
    pub = subprocess.run(["openssl", "x509", "-in", f("server.crt"), "-pubkey", "-noout"], capture_output=True, check=True).stdout
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub, capture_output=True, check=True).stdout
    return hashlib.sha256(der).hexdigest()


def node_config(cfg: Dict[str, Any], pin: str) -> Dict[str, Any]:
    """cortexd's configuration. Written as JSON, which is valid YAML."""
    root, net, rows = cfg["root"], cfg["net"], cfg["rows"]
    ref = [f"{r['chain_model_id']}@{r['profile_version']}" for r in rows]
    data = os.path.join(root, "data")
    node: Dict[str, Any] = {"rpc_endpoint": net["rpc_endpoint"], "rest_endpoint": net["rest_endpoint"]}
    if net.get("node_tls_pubkey_hash"):
        node["tls"] = {"pubkey_hash": net["node_tls_pubkey_hash"]}
    is_model_mgmt = connection.target(cfg["connection"]) == connection.MODEL_MANAGEMENT
    model_manifest: Dict[str, Any] = {"cache_dir": f"{data}/manifests"}
    if is_model_mgmt:
        model_manifest["hf_hub_cache"] = f"{root}/weights/hf-hub"
        model_management = connection.model_management_settings(cfg["connection"], root, cfg["ports"], cfg.get("max_concurrency", 1))
        diffusion: Dict[str, Any] = {}
    else:
        model_management = {"max_concurrency": 1}
        diffusion = {
            "registry_path": f"{root}/registry/registry.json", "registry_sha256": rows[0]["registry_sha256"], "state_dir": f"{data}/diffusion",
            "generate_queue_wait_ms": 120000, "opening_poll_ms": 3000}
        diffusion.update(connection.node_settings(cfg["connection"], root, cfg["ports"], pin, cfg["max_opening_bytes"]))
    relay_cfg = cfg.get("outbound_relay")
    if relay_cfg and relay_cfg.get("enabled"):
        audit_material: Dict[str, Any] = {
            "enabled": True,
            "key_dir": f"{root}/ram/audit-keys",
            "lifecycle_cap_blocks": LIFECYCLE_CAP_BLOCKS,
            "key_service_listen": "",
            "key_service_endpoint": relay_cfg["endpoint"],
            "outbound_relay": {
                "enabled": True,
                "control_endpoints": relay_cfg["control_endpoints"],
                "sni_host": relay_cfg["sni_host"],
                "auth_mode": relay_cfg["auth_mode"],
                "token_file": relay_cfg.get("token_file", ""),
                "disconnect_brake_grace_ms": relay_cfg["disconnect_brake_grace_ms"],
            },
        }
    else:
        audit_material = {
            "enabled": True,
            "key_dir": f"{root}/ram/audit-keys",
            "lifecycle_cap_blocks": LIFECYCLE_CAP_BLOCKS,
            "key_service_listen": f"0.0.0.0:{cfg['ports']['keys']}",
            "key_service_endpoint": f"https://{cfg['public_host']}:{cfg['public_port']}",
        }
    out: Dict[str, Any] = {
        "mode": "real", "chain_id": net["chain_id"], "admin": {"uds_path": f"{root}/run/cortexd.sock"}, "node": node,
        "keeper": {"poll_interval_ms": 500, "event_fetch_concurrency": 4, "max_lag_blocks": 40, "read_behind_blocks": 1, "fast_join_lookback_blocks": 7200},
        "task_execution": {"retry_delay_ms": 2000, "max_retry_delay_ms": 15000, "max_retry_attempts": 1000, "max_output_bytes": 67108864, "input_resolver": "nexus"},
        "nexus": {"allow_insecure_descriptor": False},
        "tx": {"enabled": True, "max_fee_amount": 2000000, "fee_denom": net.get("fee_denom", "uusdc"), "max_attempts": 5, "poll_attempts": 450, "gas_limit": 2000000},
        "artifacts": {"root": f"{data}/evidence"}, "store": {"path": f"{data}/store"}, "model_manifest": model_manifest,
        "signer": {"uri": f"file://{root}/keys", "password_file": f"{root}/keys/password", "readiness_proof_interval_ms": 30000},
        "self_rescue": {"enabled": False}, "challenge_verifier": {"enabled": False}, "health": {"bind": f"127.0.0.1:{cfg['ports']['health']}"},
        "local_identity": {"operator_address": cfg["operator"], "service_key_ref": "service.json", "model_service_id": f"onboarding-{cfg['engine']}",
                           "supported_model_profiles": [f"{x}={r['profile_kind']}" for x, r in zip(ref, rows)]},
        "model_management": model_management,
        "dispatch": {
            "builders": cfg["builders"], "retiring_builders": [], "evidence_retention_blocks": 201600,
            "handraise": {"heartbeat_ms": 10000, "ttl_ms": 30000, "min_change_interval_ms": 500}, "min_price_bid": {x: r["min_price_bid"] for x, r in zip(ref, rows)},
            "stream": {"keepalive_ms": 15000, "max_missed": 3}, "receipt_rescue_margin_blocks": 20, "omission": {"roster_grace_blocks": 20, "challenge_margin_blocks": 5},
            "honour_chain_pause": True, "intake_gate": {"file": f"{root}/run/intake.json", "max_age_s": 15}},
        "audit_material": audit_material}
    if not is_model_mgmt:
        out["diffusion"] = diffusion
    return out


def stunnel_config(cfg: Dict[str, Any]) -> str:
    tls = f"{cfg['root']}/secrets/tls"
    return f"""foreground = yes
pid =
socket = l:TCP_NODELAY=1
socket = r:TCP_NODELAY=1
[engine]
client = no
accept = 127.0.0.1:{cfg['ports']['tunnel']}
connect = 127.0.0.1:{cfg['ports']['engine']}
sslVersionMin = TLSv1.3
CAfile = {tls}/ca.pem
cert = {tls}/server.crt
key = {tls}/server.key
verifyChain = yes
checkHost = {CLIENT_NAME}
TIMEOUTbusy = 720
TIMEOUTidle = 720
"""


def service_specs(cfg: Dict[str, Any]) -> List[Dict[str, Any]]:
    root, link = cfg["root"], "engine"
    eng_env = engine.variables(cfg)
    eng_spec: Dict[str, Any] = {"name": "engine", "argv": [f"{root}/engine/bin/start"], "env": eng_env, "after": [], "writable": [f"{root}/data", "/dev/shm"], "final_exits": engine.FINAL_EXITS}
    if cfg.get("container_runtime"):
        rt = hostinfo.container_runtime_status(cfg.get("user", SERVICE_USER))
        if rt["available"] and rt["rootless"]:
            # Route A: rootless Podman/Docker owned by trueopen (keeps writable XDG_RUNTIME_DIR under root/run).
            eng_spec["container_rootless"] = True
            eng_spec["writable"] = [f"{root}/data", f"{root}/run", "/dev/shm"]
            eng_env["XDG_RUNTIME_DIR"] = f"{root}/run/engine-rt"
            if rt["kind"]:
                eng_env["TRUEOPEN_CONTAINER_RUNTIME"] = rt["kind"]
        elif rt["available"] and not rt["rootless"]:
            # Route B: isolate rootful Docker daemon behind a narrow root-owned unit; never add trueopen to host docker group.
            eng_spec["run_as_root_container_wrapper"] = True
            if rt["kind"]:
                eng_env["TRUEOPEN_CONTAINER_RUNTIME"] = rt["kind"]
            try:
                u = pwd.getpwnam(cfg.get("user", SERVICE_USER))
                eng_env["TRUEOPEN_ENGINE_CONTAINER_UID"] = str(u.pw_uid)
                eng_env["TRUEOPEN_ENGINE_CONTAINER_GID"] = str(u.pw_gid)
            except KeyError:
                pass
    out = [eng_spec]
    if connection.tunnelled(cfg["connection"]):
        link = "tunnel"
        out.append({"name": "tunnel", "argv": [shutil.which("stunnel4") or shutil.which("stunnel") or "stunnel", f"{root}/etc/stunnel.conf"], "env": {}, "after": ["engine"], "writable": [f"{root}/run"]})
    out.append({"name": "gate", "argv": [shutil.which("python3") or "python3", "-m", "onboard", "gate", "--root", root],
                "env": {"PYTHONPATH": f"{root}/lib", "PYTHONDONTWRITEBYTECODE": "1"}, "after": [], "writable": [f"{root}/run"]})
    out.append({"name": "node", "argv": [f"{root}/bin/cortexd", "-config", f"{root}/etc/cortexd.yaml"], "env": {"CORTEX_RELEASE_SLOT_AT_DELIVERY": "true", "HOME": f"{root}/data"},
                "after": ["gate", link], "writable": [f"{root}/data", f"{root}/run", f"{root}/ram"]})
    return out


FOLDERS = (("state", 0o755, False), ("bin", 0o755, False), ("etc", 0o755, False), ("lib", 0o755, False), ("registry", 0o755, False), ("cache", 0o755, False), ("transactions", 0o755, False),
           ("weights", 0o755, False), ("data", 0o750, True), ("data/engine", 0o750, True), ("log", 0o755, True), ("run", 0o755, True), ("keys", 0o700, True), ("secrets", 0o700, True), ("secrets/tls", 0o700, True))


def make_folders(root: str, user: pwd.struct_passwd) -> None:
    """The node's folders with their owners. Only after require_own: everything under them is the installer's."""
    for name, mode, owned in FOLDERS:
        path = os.path.join(root, name)
        os.makedirs(path, exist_ok=True)
        os.chmod(path, mode)
        if owned:
            # All of it: a new container may give the user another number.
            for base, folders, names in os.walk(path):
                for item in [base] + [os.path.join(base, n) for n in folders + names]:
                    os.lchown(item, user.pw_uid, user.pw_gid)


def reachable_by_service_user(root: str) -> bool:
    """The services do not run as root, so every directory above must be open to them."""
    parents = [p for p in pathlib.Path(root).parents if p.exists()]
    return all(p.stat().st_mode & 0o001 for p in parents)


def install(target: Target, operator: str, port_base: int, bin_dir: str = "", bond: int = 0, repair_engine: bool = False) -> int:
    if target.net is None:
        raise Refused("Give the network file with --network.", "Give the network file with --network.")
    prefix = target.net.get("address_prefix", "trueopen")
    if not ADDRESS.match(operator) or not operator.startswith(prefix + "1"):
        raise Refused(f"--operator must be an address starting with {prefix}1.", f"--operator must be an address starting with {prefix}1.")
    if target.relay:
        if target.public_host:
            raise Refused("--public-host and --outbound-relay are mutually exclusive; choose either direct inbound port or outbound relay.",
                          "--public-host and --outbound-relay are mutually exclusive; choose either direct inbound port or outbound relay.")
        sni_host = relay.sni_host_for(target.net["chain_id"], operator, target.relay["relay_domain"])
        rport = target.relay["public_port"]
        target.relay = {**target.relay, "sni_host": sni_host, "endpoint": f"https://{sni_host}" if rport == relay.DEFAULT_PUBLIC_PORT else f"https://{sni_host}:{rport}"}
        if target.relay["auth_mode"] == relay.AUTH_TOKEN:
            relay.validate_token_file(target.relay["token_file"])
    else:
        if not target.public_host:
            raise Refused("Give the address reachable from outside with --public-host (or use --outbound-relay).",
                          "Give the address reachable from outside with --public-host (or use --outbound-relay).")
        if not re.fullmatch(r"[A-Za-z0-9.-]+", target.public_host):
            raise Refused("--public-host must be an IPv4 address or a host name.",
                          "--public-host must be an IPv4 address or a host name.")
    root = target.root
    require_own(root)
    if not re.fullmatch(r"/[A-Za-z0-9._/-]+", root):
        raise Refused("--root must be an absolute path without spaces.", "--root must be an absolute path without spaces.")
    if not reachable_by_service_user(root) or (hostinfo.has_systemd() and root.startswith(("/home/", "/root/", "/run/user/"))):
        raise Refused(f"The services run as an ordinary user that cannot enter {root}. Put --root under /opt or on a data volume of its own.", f"The services run as an ordinary user that cannot enter {root}. Put --root under /opt or on a data volume of its own.")
    if target.installed and "active" in services.manager(services.load(root)).status().values():
        raise Refused("The node is running. ./node.sh pause, let its orders finish, stop, then install again.", "The node is running. ./node.sh pause, let its orders finish, stop, then install again.")

    step("1/8 Checking this machine (nothing is changed yet)", "1/8 Checking this machine (nothing is changed yet)")
    target.installing = True
    if not doctor.report(target):
        raise Refused("The check failed and nothing was installed. Fix the points above and run this again.", "The check failed and nothing was installed. Fix the points above and run this again.")
    rows = pick_rows(target)
    specs = [tables.model(target.table, r["model"]) for r in rows]
    maker = target.table["packages"][rows[0]["package"]]
    if maker["data"]["lifecycle"]["state"] not in ("testnet", "open"):
        raise Refused("This model is a draft or retired and cannot be installed.", "This model is a draft or retired and cannot be installed.")
    link = connection.check(maker["data"]["engine"]["connection"])
    package = packages.engine_package(target.table, rows[0])[0]
    assert package is not None  # the check would have failed
    rows = [{**r, "profile_kind": s["profile_kind"]} for r, s in zip(rows, specs)]
    if bin_dir:
        programs = {}
        for name in ("cortexd", "cortexctl"):
            path = os.path.join(bin_dir, name)
            if not os.path.isfile(path):
                raise Refused(f"--bin-dir holds no {name}. Nothing was installed.", f"--bin-dir holds no {name}. Nothing was installed.")
            programs[name] = {"url": path, "sha256": fetch.sha256_file(path)}
    else:
        programs = {name: source_of(target.net, "programs", name) for name in ("cortexd", "cortexctl")}
    try:
        builders = [b["address"] for b in Chain(target.net).builders()]
    except ChainError as err:
        raise Refused(f"Could not read the gateway list: {err}", f"Could not read the gateway list: {err}") from None
    cfg: Dict[str, Any] = {
        "format": 1, "root": root, "instance": services.instance_of(root), "engine": maker["data"]["engine"]["name"], "engine_package": package, "connection": link, "telemetry_env": maker["data"]["privacy"]["telemetry_env"], "package": rows[0]["package"], "operator": operator, "net": target.net, "rows": rows, "gpu": target.gpu_index,
        "builders": builders, "ports": {k: port_base + v for k, v in PORTS.items()}, "public_host": "" if target.relay else target.public_host, "public_port": target.relay["public_port"] if target.relay else target.public_port, "card": next(g["name"] for g in hostinfo.gpus() if g["index"] == target.gpu_index),
        "max_opening_bytes": max(s["max_opening_bytes"] for s in specs), "user": SERVICE_USER, "systemd": hostinfo.has_systemd()}
    if target.relay:
        cfg["outbound_relay"] = copy.deepcopy(target.relay)

    services.require_free(cfg)

    step("2/8 System packages, user and directories", "2/8 System packages, user and directories")
    os_packages(connection.tunnelled(link))
    user = ensure_user()
    os.makedirs(root, exist_ok=True)
    journal = Journal(root)
    # Noted before they are made: an interruption in between leaves a note without a folder, never a folder without a note.
    for name, kind in LAYOUT.items():
        journal.add(kind, path=os.path.join(root, name))
    make_folders(root, user)
    if repair_engine:
        engine.clear_tested(root)
    else:
        upgrade.begin(root)
    try:
        return replace(target, cfg, maker, programs, user, journal, bond, repair_engine)
    except Refused:
        # Whatever went wrong: a node that worked, and may have open orders, must be able to start again.
        upgrade.undo_and_say(root, journal)
        raise


def replace(target: Target, cfg: Dict[str, Any], maker: Dict[str, Any], programs: Dict[str, Dict[str, str]], user: pwd.struct_passwd, journal: Journal, bond: int, repair_engine: bool = False) -> int:
    """Steps 2 to 8, which change what is installed."""
    root, rows, link = cfg["root"], cfg["rows"], cfg["connection"]
    pathlib.Path(doctor.accepted_file(root)).write_text(packages.licence_mark(maker["data"]) + "\n")
    shutil.copytree(pathlib.Path(__file__).parent, os.path.join(root, "lib", "onboard"), dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__"))
    packages.save(target.table, cfg["package"], os.path.join(root, "lib", "packages"))
    # Before anything large is downloaded: the engine package, and what it asks of the machine.
    archive = engine.fetch_package(cfg, repair=repair_engine)
    target.engine_needs = archive.needs
    cfg["max_concurrency"] = archive.needs.get("max_concurrency", 1)
    cfg["container_runtime"] = bool(archive.needs.get("container_runtime"))
    late = [r for r in doctor.check_gpu(target) + doctor.check_memory_disk(target) + doctor.check_container_runtime(target) if r.level == doctor.FAIL]
    if late:
        doctor.show(late)
        raise Refused("The engine package asks for something this machine lacks; nothing large was downloaded.", "The engine package asks for something this machine lacks; nothing large was downloaded.")

    step("3/8 Node programs", "3/8 Node programs")
    for name, source in programs.items():
        dest = os.path.join(root, "bin", name)
        fetch.fetch_or_copy(source, dest, name)
        os.chmod(dest, 0o755)

    step("4/8 Registration file and model files (may take long; run again if interrupted)", "4/8 Registration file and model files (may take long; run again if interrupted)")
    weights_prev = os.path.join(root, "weights.previous") if upgrade.pending(root) else ""
    if rows[0]["registry_url"]:
        registry = os.path.join(root, "registry", "registry.json")
        fetch.fetch_or_copy({"url": rows[0]["registry_url"], "sha256": rows[0]["registry_sha256"]}, registry, "registry.json")
        entries = json.loads(pathlib.Path(registry).read_text())["models"]
        items = list(dict.fromkeys(i for r in rows for i in packages.weight_items(target.table, r, entries[r["registry_entry"]])))
        fetch.fetch_weights(items, os.path.join(root, "weights"), weights_prev)
    else:
        manifest_path = os.path.join(root, "registry", "manifest.canonical.json")
        fetch.fetch_or_copy({"url": rows[0]["manifest_url"], "sha256": rows[0]["manifest_sha256"]}, manifest_path, "manifest.canonical.json")
        manifest_doc = json.loads(pathlib.Path(manifest_path).read_text())
        items, msrc = packages.manifest_weight_items(target.table, rows[0], manifest_doc)
        cfg["manifest_source"] = msrc
        fetch.fetch_weights(items, os.path.join(root, "weights"), weights_prev)
        packages.write_hf_ref(os.path.join(root, "weights"), msrc["model_root"], msrc["revision"])

    step("5/8 Inference engine", "5/8 Inference engine")
    engine.install(cfg, archive, journal, repair=repair_engine)

    step("6/8 Keys and certificates (written on this machine only, never shown)", "6/8 Keys and certificates (written on this machine only, never shown)")
    make_keys(cfg, user, journal)
    for name in ("loopback", "verifier_token", "api_key"):
        write_secret(os.path.join(root, "secrets", name), secrets.token_hex(32), user)
    if cfg.get("outbound_relay") and cfg["outbound_relay"]["auth_mode"] == relay.AUTH_TOKEN:
        cfg["outbound_relay"]["token_file"] = relay.install_token_file(cfg["outbound_relay"]["token_file"], root, user)
    pin = make_certificates(os.path.join(root, "secrets", "tls"), user) if connection.tunnelled(link) else ""

    step("7/8 Configuration and services", "7/8 Configuration and services")
    cfg["services"] = service_specs(cfg)
    journal.write(f"{root}/etc/cortexd.yaml", "# Written by deploy/onboarding. JSON is valid YAML.\n" + json.dumps(node_config(cfg, pin), indent=1) + "\n")
    if connection.tunnelled(link):
        journal.write(f"{root}/etc/stunnel.conf", stunnel_config(cfg))
    journal.write(f"{root}/state/install.json", json.dumps(cfg, indent=1) + "\n")
    services.manager(cfg).install(journal)
    say("Services are written and not started." if cfg["systemd"] else "There is no systemd here; the built-in supervisor will run the services. Nothing is started yet.",
        "Services are written and not started." if cfg["systemd"] else "There is no systemd here; the built-in supervisor will run the services. Nothing is started yet.", "✓")

    step("8/8 Self-test with the real model (may take tens of minutes)", "8/8 Self-test with the real model (may take tens of minutes)")
    passed = engine.selftest(cfg, maker)
    if passed:
        upgrade.finish(root)
    elif upgrade.undo_and_say(root, journal):
        return 1
    else:
        say("The self-test did not pass, and the node will not start. Settle this before you pay a bond, then run the install again.",
            "The self-test did not pass, and the node will not start. Settle this before you pay a bond, then run the install again.", "!")
        return 1
    plan.next_steps(cfg, bond, journal)
    return 0
