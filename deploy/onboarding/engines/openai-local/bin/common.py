"""Shared runtime, digest verification, and container hardening helpers for the openai-local engine package."""
from __future__ import annotations

import json
import os
import pathlib
import re
import shlex
import shutil
import stat
import subprocess
from typing import Any, Dict, List, Mapping, Tuple

_IMAGE_DIGEST_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*@sha256:([0-9a-f]{64})$")
_ENGINE_ID_RE = re.compile(r"^[0-9a-f]{12}$")
_GPU_INDEX_RE = re.compile(r"^[0-9]+$")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$")
_SHM_SIZE_RE = re.compile(r"^[1-9][0-9]*[gmGM]$")


class EngineConfigError(ValueError):
    """Non-retryable configuration or security policy violation (exit code 3)."""


def package_root() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parent.parent


def load_image_config(root: pathlib.Path | None = None) -> Dict[str, Any]:
    path = (root or package_root()) / "image.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as err:
        raise EngineConfigError(f"cannot read image.json: {err}") from None
    if not isinstance(data, dict) or data.get("format") != 1:
        raise EngineConfigError("image.json must be a JSON object with format=1")
    validate_image_ref(str(data.get("image") or ""))
    shm_size = str(data.get("shm_size") or "4g")
    if not _SHM_SIZE_RE.fullmatch(shm_size):
        raise EngineConfigError(f"invalid shm_size in image.json: {shm_size!r}")
    for key in ("tool_call_parser", "reasoning_parser", "kv_cache_dtype", "logprobs_mode"):
        val = data.get(key)
        if val and not _SAFE_TOKEN_RE.fullmatch(str(val)):
            raise EngineConfigError(f"invalid {key} in image.json: {val!r}")
    max_lp = data.get("max_logprobs", 20)
    if type(max_lp) is not int or max_lp < 20:
        raise EngineConfigError(f"max_logprobs must be an integer >= 20, got {max_lp!r}")
    return data


def validate_image_ref(ref: str) -> str:
    """Enforces immutable repo@sha256:<64-hex> references (never mutable tags)."""
    if not isinstance(ref, str) or ":" in ref.split("@", 1)[0]:
        raise EngineConfigError(f"image reference must pin @sha256 without a mutable tag: {ref!r}")
    match = _IMAGE_DIGEST_RE.fullmatch(ref)
    if not match:
        raise EngineConfigError(f"image reference must match <repo>@sha256:<64-hex>: {ref!r}")
    return "sha256:" + match.group(1)


def parse_loopback_listen(listen: str) -> Tuple[str, int]:
    """Strictly requires 127.0.0.1:<port> so the engine can never bind 0.0.0.0 on the host."""
    if not isinstance(listen, str) or ":" not in listen:
        raise EngineConfigError(f"invalid listen address: {listen!r}")
    host, port_s = listen.rsplit(":", 1)
    if host != "127.0.0.1" or not port_s.isdigit():
        raise EngineConfigError(f"listen address must be 127.0.0.1:<port>, got {listen!r}")
    port = int(port_s)
    if not (1024 <= port <= 65535):
        raise EngineConfigError(f"listen port out of range (1024..65535): {port}")
    return host, port


def detect_runtime(env: Mapping[str, str], *, allow_install_root: bool = False) -> Tuple[str, bool]:
    """Returns (runtime_bin, is_rootless).

    Route A: rootless Podman or rootless Docker (non-root service user).
    Route B: rootful Docker ONLY (isolated behind a narrow root-owned unit; never rootful Podman under ProtectSystem=strict,
    and never non-root access to a rootful Docker daemon).
    """
    forced = env.get("TRUEOPEN_CONTAINER_RUNTIME", "").strip()
    if forced and forced not in ("podman", "docker"):
        raise EngineConfigError(f"unsupported TRUEOPEN_CONTAINER_RUNTIME: {forced!r}")
    candidates = [forced] if forced else ["podman", "docker"]
    for name in candidates:
        binary = shutil.which(name)
        if not binary:
            continue
        if name == "podman":
            if allow_install_root and env.get("TRUEOPEN_ENGINE_CONTAINER_ROOTLESS") == "1":
                return binary, True
            res = subprocess.run([binary, "info", "--format", "{{.Host.Security.Rootless}}"], capture_output=True, text=True, timeout=10)
            if res.returncode != 0:
                continue
            rootless = os.geteuid() != 0 and res.stdout.strip().lower() == "true"
            if not rootless:
                if forced == "podman":
                    raise EngineConfigError(
                        "Rootful podman is not supported under ProtectSystem=strict; configure rootless Podman "
                        "(subuid/subgid for the service user, Route A) or use Docker (Route B)."
                    )
                continue
            return binary, True
        res = subprocess.run([binary, "info", "--format", "{{json .SecurityOptions}}"], capture_output=True, text=True, timeout=10)
        if res.returncode != 0:
            continue
        rootless = "rootless" in res.stdout.lower()
        if not rootless and os.geteuid() != 0 and not allow_install_root:
            raise EngineConfigError(
                "Rootful docker detected under a non-root user. Never add the service user to the host docker group; "
                "use rootless Podman/Docker (Route A) or the isolated root-owned systemd wrapper unit (Route B)."
            )
        return binary, rootless
    raise EngineConfigError("no usable container runtime (rootless podman or docker) found")


def verify_pulled_digest(runtime: str, image_ref: str, *, run_as: Tuple[int, int] | None = None, env: Mapping[str, str] | None = None) -> None:
    """Verifies post-pull image RepoDigests/Id matches the pinned immutable sha256 digest."""
    expected = validate_image_ref(image_ref)
    kw: Dict[str, Any] = {"capture_output": True, "text": True, "timeout": 30}
    if run_as is not None and os.geteuid() == 0:
        kw["user"], kw["group"], kw["extra_groups"] = run_as[0], run_as[1], []
    if env is not None:
        kw["env"] = dict(env)
    res = subprocess.run([runtime, "image", "inspect", "--format", "{{json .RepoDigests}}\n{{json .Id}}", image_ref], **kw)
    if res.returncode != 0:
        raise EngineConfigError(f"failed to inspect pulled image {image_ref}: {(res.stderr or res.stdout).strip()}")
    lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    if not lines:
        raise EngineConfigError(f"empty inspect output for {image_ref}")
    repo_digests = json.loads(lines[0]) or []
    img_id = json.loads(lines[1]) if len(lines) > 1 else ""
    matched = any(isinstance(d, str) and d.endswith("@" + expected) for d in repo_digests) or img_id == expected
    if not matched:
        raise EngineConfigError(f"pulled image digest mismatch: expected {expected}, got RepoDigests={repo_digests!r} Id={img_id!r}")


def container_name(env: Mapping[str, str], suffix: str = "") -> str:
    eng_id = env.get("TRUEOPEN_ENGINE_ID", "")
    if not _ENGINE_ID_RE.fullmatch(eng_id):
        raise EngineConfigError(f"TRUEOPEN_ENGINE_ID must be 12 lowercase hex chars, got {eng_id!r}")
    if suffix and not re.fullmatch(r"[a-z0-9-]+", suffix):
        raise EngineConfigError(f"invalid container name suffix: {suffix!r}")
    return f"trueopen-engine-{eng_id}" + (f"-{suffix}" if suffix else "")


def validate_secret_file(path: str, env: Mapping[str, str] | None = None) -> str:
    """Checks API key file and parent directory against symlinks, loose permissions, and unexpected ownership."""
    if not path or not os.path.isabs(path):
        raise EngineConfigError(f"TRUEOPEN_ENGINE_API_KEY_FILE must be an absolute path, got {path!r}")
    parent = os.path.dirname(path)
    try:
        pst = os.lstat(parent)
    except OSError as err:
        raise EngineConfigError(f"cannot stat API key parent directory {parent}: {err}") from None
    if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
        raise EngineConfigError(f"API key parent directory must be a real non-symlink directory: {parent}")
    if stat.S_IMODE(pst.st_mode) & 0o022:
        raise EngineConfigError(f"API key parent directory must not be group/world writable: {parent}")
    # Also reject any symlink anywhere in the path's directory prefix.
    if os.path.realpath(parent) != os.path.normpath(parent):
        raise EngineConfigError(f"refusing symlink component in API key parent path: {parent}")
    try:
        st = os.lstat(path)
    except OSError as err:
        raise EngineConfigError(f"cannot stat API key file {path}: {err}") from None
    if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
        raise EngineConfigError(f"API key file must be a regular non-symlink file: {path}")
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise EngineConfigError(f"API key file must be mode 0600 (no group/world permissions): {path}")
    allowed_uids = {0, os.geteuid()}
    if env:
        uid_s = env.get("TRUEOPEN_ENGINE_CONTAINER_UID", "")
        if uid_s.isdigit() and int(uid_s) > 0:
            allowed_uids.add(int(uid_s))
    if st.st_uid not in allowed_uids or pst.st_uid not in allowed_uids:
        raise EngineConfigError(f"API key file or parent directory has unexpected owner uid ({st.st_uid}/{pst.st_uid})")
    return path


def read_api_key(path: str, env: Mapping[str, str] | None = None) -> str:
    validate_secret_file(path, env)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as err:
        raise EngineConfigError(f"cannot open API key file {path}: {err}") from None
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        key = fh.read().strip()
    if not key:
        raise EngineConfigError(f"API key file is empty: {path}")
    return key


def container_user_args(runtime: str, rootless: bool, env: Mapping[str, str]) -> List[str]:
    """Maps container execution user safely across Route A (rootless Podman/Docker) and Route B (rootful Docker)."""
    if os.path.basename(runtime) == "podman" and rootless:
        return ["--userns=keep-id"]
    if rootless:
        # Rootless Docker (RootlessKit) maps container UID 0 directly to the unprivileged host service user,
        # so mounted 0600 secrets and 0750 cache directories appear owned by 0:0 inside the user namespace.
        # Passing --user <host_uid>:<host_gid> would map into a subuid and break 0600 secret access.
        return []
    uid_s = env.get("TRUEOPEN_ENGINE_CONTAINER_UID", "")
    gid_s = env.get("TRUEOPEN_ENGINE_CONTAINER_GID", "")
    if not (uid_s.isdigit() and gid_s.isdigit() and int(uid_s) > 0 and int(gid_s) > 0):
        raise EngineConfigError(
            "Rootful container mode (Route B) requires non-zero TRUEOPEN_ENGINE_CONTAINER_UID and TRUEOPEN_ENGINE_CONTAINER_GID."
        )
    return ["--user", f"{uid_s}:{gid_s}"]


def _prepare_safe_cache_tree(data_dir: str, chown_ids: Tuple[int, int] | None) -> Tuple[str, str, str]:
    """Creates container-cache/{home,tmp} under data_dir while refusing symlinks and using O_NOFOLLOW + fchown."""
    try:
        st_data = os.lstat(data_dir)
    except OSError as err:
        raise EngineConfigError(f"cannot stat TRUEOPEN_ENGINE_DATA {data_dir}: {err}") from None
    if stat.S_ISLNK(st_data.st_mode) or not stat.S_ISDIR(st_data.st_mode):
        raise EngineConfigError(f"TRUEOPEN_ENGINE_DATA must be a real non-symlink directory: {data_dir!r}")
    data_real = os.path.realpath(data_dir)

    cache_dir = os.path.join(data_dir, "container-cache")
    home_dir = os.path.join(cache_dir, "home")
    tmp_dir = os.path.join(cache_dir, "tmp")

    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    # Pass 1: reject any pre-existing symlink or non-directory before mutating or fchowning anything.
    for d in (cache_dir, home_dir, tmp_dir):
        if os.path.islink(d):
            raise EngineConfigError(f"refusing symlink cache directory: {d}")
        try:
            st = os.lstat(d)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise EngineConfigError(f"refusing non-directory or symlink cache path: {d}")
        except FileNotFoundError:
            pass
        except OSError as err:
            raise EngineConfigError(f"cannot stat cache directory {d}: {err}") from None

    # Pass 2: create missing dirs, open all with O_DIRECTORY | O_NOFOLLOW, verify containment, then fchown.
    fds: List[int] = []
    try:
        for d in (cache_dir, home_dir, tmp_dir):
            try:
                os.mkdir(d, 0o750)
            except FileExistsError:
                pass
            except OSError as err:
                raise EngineConfigError(f"cannot create cache directory {d}: {err}") from None
            try:
                fd = os.open(d, flags)
            except OSError as err:
                raise EngineConfigError(f"refusing unsafe cache directory {d}: {err}") from None
            fds.append(fd)
            fst = os.fstat(fd)
            if not stat.S_ISDIR(fst.st_mode):
                raise EngineConfigError(f"cache path is not a directory: {d}")
            d_real = os.path.realpath(d)
            if not d_real.startswith(data_real + os.sep):
                raise EngineConfigError(f"cache directory escapes TRUEOPEN_ENGINE_DATA: {d}")
        if chown_ids is not None:
            for fd in fds:
                os.fchown(fd, chown_ids[0], chown_ids[1])
    finally:
        for fd in fds:
            os.close(fd)
    return cache_dir, home_dir, tmp_dir


def build_run_args(runtime: str, rootless: bool, image_cfg: Mapping[str, Any], env: Mapping[str, str], listen: str, name: str) -> List[str]:
    """Builds hardened foreground container invocation. API key is NEVER placed on host CLI argv."""
    image_ref = str(image_cfg["image"])
    validate_image_ref(image_ref)
    _, port = parse_loopback_listen(listen)
    served_model = env.get("TRUEOPEN_ENGINE_SERVED_MODEL", "")
    if not served_model or not _SAFE_TOKEN_RE.fullmatch(served_model) or ".." in served_model:
        raise EngineConfigError(f"invalid TRUEOPEN_ENGINE_SERVED_MODEL: {served_model!r}")
    hf_cache = env.get("TRUEOPEN_ENGINE_HF_HUB_CACHE", "")
    if not hf_cache or not os.path.isabs(hf_cache) or os.path.islink(hf_cache):
        raise EngineConfigError(f"TRUEOPEN_ENGINE_HF_HUB_CACHE must be an absolute non-symlink directory: {hf_cache!r}")
    data_dir = env.get("TRUEOPEN_ENGINE_DATA", "")
    if not data_dir or not os.path.isabs(data_dir) or os.path.islink(data_dir):
        raise EngineConfigError(f"TRUEOPEN_ENGINE_DATA must be an absolute non-symlink directory: {data_dir!r}")
    api_key_file = validate_secret_file(env.get("TRUEOPEN_ENGINE_API_KEY_FILE", ""), env)
    gpu_idx = env.get("CUDA_VISIBLE_DEVICES", "0").strip()
    if not _GPU_INDEX_RE.fullmatch(gpu_idx):
        raise EngineConfigError(f"CUDA_VISIBLE_DEVICES must be a single numeric GPU index, got {gpu_idx!r}")

    user_args = container_user_args(runtime, rootless, env)
    chown_ids: Tuple[int, int] | None = None
    if not rootless and os.geteuid() == 0:
        uid_s = env.get("TRUEOPEN_ENGINE_CONTAINER_UID", "")
        gid_s = env.get("TRUEOPEN_ENGINE_CONTAINER_GID", "")
        if uid_s.isdigit() and gid_s.isdigit() and int(uid_s) > 0 and int(gid_s) > 0:
            chown_ids = (int(uid_s), int(gid_s))
    cache_dir, _, _ = _prepare_safe_cache_tree(data_dir, chown_ids)

    # Pin vLLM --model directly to the verified snapshot directory inside /weights/hf-hub when provided.
    model_arg = served_model
    model_dir = env.get("TRUEOPEN_ENGINE_MODEL_DIR", "")
    if model_dir:
        if not os.path.isabs(model_dir) or os.path.islink(model_dir):
            raise EngineConfigError(f"TRUEOPEN_ENGINE_MODEL_DIR must be an absolute non-symlink path: {model_dir!r}")
        hf_real = os.path.realpath(hf_cache)
        model_real = os.path.realpath(model_dir)
        if not (model_real.startswith(hf_real + os.sep)):
            raise EngineConfigError(f"TRUEOPEN_ENGINE_MODEL_DIR must reside inside TRUEOPEN_ENGINE_HF_HUB_CACHE: {model_dir!r}")
        rel_model = os.path.relpath(model_real, hf_real).replace(os.sep, "/")
        if ".." in rel_model.split("/"):
            raise EngineConfigError(f"Unsafe relative model dir: {rel_model!r}")
        model_arg = f"/weights/hf-hub/{rel_model}"

    gpu_args = ["--device", f"nvidia.com/gpu={gpu_idx}"] if os.path.basename(runtime) == "podman" else ["--gpus", f"device={gpu_idx}"]
    shm_size = str(image_cfg.get("shm_size") or "4g")

    # Inner command fails closed under POSIX /bin/sh if /run/secrets/api_key is unreadable or empty (never launches unauthenticated).
    serve_argv = [
        "python3", "-m", "vllm.entrypoints.openai.api_server",
        "--host", "0.0.0.0",
        "--port", str(port),
        "--model", model_arg,
        "--served-model-name", served_model,
        "--logprobs-mode", str(image_cfg.get("logprobs_mode") or "raw_logprobs"),
        "--max-logprobs", str(int(image_cfg.get("max_logprobs", 20))),
        "--enable-prompt-tokens-details",
        "--no-enable-log-requests",
    ]
    if image_cfg.get("kv_cache_dtype"):
        serve_argv += ["--kv-cache-dtype", str(image_cfg["kv_cache_dtype"])]
    if image_cfg.get("tool_call_parser"):
        serve_argv += ["--enable-auto-tool-choice", "--tool-call-parser", str(image_cfg["tool_call_parser"])]
    if image_cfg.get("reasoning_parser"):
        serve_argv += ["--reasoning-parser", str(image_cfg["reasoning_parser"])]
    inner_cmd = (
        'set -eu; VLLM_API_KEY="$(tr -d "\\r\\n" < /run/secrets/api_key)"; '
        '[ -n "$VLLM_API_KEY" ]; export VLLM_API_KEY; exec ' + shlex.join(serve_argv)
    )

    args: List[str] = [
        runtime, "run", "--rm", "--pull=never", "--name", name,
        *user_args,
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=1g",
        "--shm-size", shm_size,
        "-p", f"127.0.0.1:{port}:{port}",
        *gpu_args,
        "-v", f"{hf_cache}:/weights/hf-hub:ro",
        "-v", f"{api_key_file}:/run/secrets/api_key:ro",
        "-v", f"{cache_dir}:/cache:rw",
        "-e", "HOME=/cache/home",
        "-e", "TMPDIR=/cache/tmp",
        "-e", "CUDA_DEVICE_ORDER=PCI_BUS_ID",
        "-e", "HF_HUB_OFFLINE=1",
        "-e", "TRANSFORMERS_OFFLINE=1",
        "-e", "VLLM_NO_USAGE_STATS=1",
        "-e", "DO_NOT_TRACK=1",
        "-e", "HF_HUB_DISABLE_TELEMETRY=1",
        "-e", "HF_HUB_CACHE=/weights/hf-hub",
        "-e", "XDG_CACHE_HOME=/cache",
        "-e", "TRITON_CACHE_DIR=/cache/triton",
        "-e", "TORCHINDUCTOR_CACHE_DIR=/cache/inductor",
        "-e", "FLASHINFER_WORKSPACE_BASE=/cache/flashinfer",
        "--entrypoint", "/bin/sh",
        image_ref, "-c", inner_cmd,
    ]
    return args


def cleanup_container(runtime: str, name: str) -> None:
    """Stops and removes any stale or exiting container with this exact name; never raises on timeout."""
    try:
        subprocess.run([runtime, "rm", "-f", name], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        pass
