"""Downloads with resume; nothing is used before its SHA-256 matches."""
from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
import pathlib
import shutil
import tarfile
import time
import urllib.error
import urllib.request
from typing import Any, BinaryIO, Dict, List, NamedTuple, Optional
from urllib.parse import urlsplit

from .ui import Refused, say

AGENT = {"User-Agent": "gpu-node-onboarding"}
CHUNK = 1 << 20
ATTEMPTS = 6
PROGRESS_S = 15.0


class TooLarge(Refused):
    """A file that is too large to be looked at before the install."""


class Item(NamedTuple):
    repo: str
    revision: str
    repo_path: str   # path inside the repository
    dest: str        # path under the weights directory
    size: Optional[int]
    sha256: str


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(16 * CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def copy_shown(source: Any, to: BinaryIO, have: int, label: str) -> None:
    """Copies the answer and says every few seconds how far it is, so that a long download does not look stuck."""
    length = source.headers.get("Content-Length", "")
    total = have + int(length) if length.isdigit() else 0
    begin = last = time.monotonic()
    done = have
    for block in iter(lambda: source.read(CHUNK), b""):
        to.write(block)
        done += len(block)
        now = time.monotonic()
        if now - last >= PROGRESS_S:
            last, speed = now, (done - have) / (now - begin) / 1e6
            size = f"{done / 1e9:.1f}" + (f"/{total / 1e9:.1f}" if total else "")
            print(f"   {label}: {size} GB, {speed:.0f} MB/s", flush=True)
    if done < total:
        raise OSError(f"the connection ended after {done} of {total} bytes")  # what is here is kept and continued


def download(url: str, dest: str, sha256: str, label: str = "", aside: str = "") -> bool:
    """Fetches url to dest unless dest already has that hash. True when it downloaded. Another file at dest is moved to `aside`, if given."""
    label = label or os.path.basename(dest)
    path = pathlib.Path(dest)
    if path.exists():
        if sha256_file(dest) == sha256:
            say(f"Present, hash matches: {label}", f"Present, hash matches: {label}", "✓")
            return False
        say(f"Present but the hash differs, downloading again: {label}", f"Present but the hash differs, downloading again: {label}", "!")
        if aside:
            os.makedirs(os.path.dirname(aside), exist_ok=True)
            os.replace(path, aside)
        else:
            path.unlink()
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_name(path.name + ".part")
    last = ""
    for attempt in range(ATTEMPTS):
        have = part.stat().st_size if part.exists() else 0
        req = urllib.request.Request(url, headers={**AGENT, **({"Range": f"bytes={have}-"} if have else {})})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                mode = "ab" if have and resp.status == 206 else "wb"
                with open(part, mode) as fh:
                    copy_shown(resp, fh, have if mode == "ab" else 0, label)
        except urllib.error.HTTPError as err:
            if err.code == 404:
                raise FileNotFoundError(url) from None
            last = f"HTTP {err.code}"
            if err.code == 416:  # the part is already complete, or too long
                pass
            elif err.code in (401, 403):
                raise Refused(f"Not allowed to download {label} ({last}).", f"Not allowed to download {label} ({last}).") from None
            else:
                time.sleep(min(30, 2 ** attempt))
                continue
        except (OSError, http.client.HTTPException) as err:
            last = str(err)
            time.sleep(min(30, 2 ** attempt))
            continue
        got = sha256_file(str(part))
        if got == sha256:
            os.replace(part, path)
            say(f"Downloaded, hash matches: {label}", f"Downloaded, hash matches: {label}", "✓")
            return True
        last = f"sha256 {got}, expected {sha256}"
        part.unlink()
    raise Refused(f"Download failed: {label} ({last}). Try another network, or a mirror in HF_ENDPOINT; the part already fetched is reused.",
                  f"Download failed: {label} ({last}). Try another network, or a mirror in HF_ENDPOINT; the part already fetched is reused.")


def is_remote(url: str, label: str) -> bool:
    if "://" not in url:
        return False
    parts = urlsplit(url)
    if not parts.hostname or parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in ("127.0.0.1", "localhost")):
        raise Refused(f"The address of {label} must be https.", f"The address of {label} must be https.")
    return True


def small(source: Dict[str, str], label: str, limit: int) -> bytes:
    """A small file in memory, checked, for the checks before anything is changed. source as for fetch_or_copy."""
    url, sha256 = source.get("url", ""), source.get("sha256", "")
    raw, last = b"", ""
    for attempt in range(ATTEMPTS - 3 if is_remote(url, label) else 1):
        try:
            if "://" in url:
                with urllib.request.urlopen(urllib.request.Request(url, headers=AGENT), timeout=30) as resp:
                    raw = resp.read(limit + 1)
            else:
                with open(url, "rb") as fh:
                    raw = fh.read(limit + 1)
            break
        except (OSError, ValueError, http.client.HTTPException) as err:
            last = str(err)
            if getattr(err, "code", None) == 404:
                raise Refused(f"There is no {label} at its address (404): {url}", f"There is no {label} at its address (404): {url}") from None
            if attempt + 1 < ATTEMPTS - 3 and "://" in url:
                time.sleep(2 ** attempt)
    else:
        raise Refused(f"Cannot read {label}: {last}", f"Cannot read {label}: {last}")
    if len(raw) > limit:
        raise TooLarge(f"{label} is larger than {limit >> 20} MiB.", f"{label} is larger than {limit >> 20} MiB.")
    if hashlib.sha256(raw).hexdigest() != sha256:
        raise Refused(f"The hash of {label} is not the stated one; it was not used.", f"The hash of {label} is not the stated one; it was not used.")
    return raw


def fetch_or_copy(source: Dict[str, str], dest: str, label: str) -> None:
    """source is {"url", "sha256"}; a url may also be a local path."""
    url = source["url"]
    if is_remote(url, label):
        try:
            download(url, dest, source["sha256"], label)
        except FileNotFoundError:
            raise Refused(f"There is no {label} at its address (404): {url}. Update the model package or the network file.", f"There is no {label} at its address (404): {url}. Update the model package or the network file.") from None
        return
    if not os.path.isfile(url):
        raise Refused(f"{label} not found: {url}", f"{label} not found: {url}")
    if sha256_file(url) != source["sha256"]:
        raise Refused(f"The hash of {label} is not the stated one.", f"The hash of {label} is not the stated one.")
    pathlib.Path(dest).parent.mkdir(parents=True, exist_ok=True)
    if not os.path.exists(dest) or sha256_file(dest) != source["sha256"]:
        shutil.copyfile(url, dest)


def hf_url(item: Item, path: Optional[str] = None) -> str:
    base = os.environ.get("HF_ENDPOINT", "https://huggingface.co").rstrip("/")
    return f"{base}/{item.repo}/resolve/{item.revision}/{path or item.repo_path}"


def find_moved(item: Item) -> str:
    """Repositories move files between folders; the hash, not the path, is registered."""
    base = os.environ.get("HF_ENDPOINT", "https://huggingface.co").rstrip("/")
    with urllib.request.urlopen(urllib.request.Request(f"{base}/api/models/{item.repo}/revision/{item.revision}", headers=AGENT), timeout=60) as resp:
        names = [s["rfilename"] for s in json.loads(resp.read()).get("siblings", [])]
    tail = "/" + os.path.basename(item.repo_path)
    hits = [n for n in names if ("/" + n).endswith(tail)]
    if not hits:
        raise Refused(f"{item.repo_path} not found in {item.repo}", f"{item.repo_path} not found in {item.repo}")
    return hits[0]


def assert_no_symlinks(base: str, rel: str) -> str:
    """Rejects any symlink component between base and base/rel so downloads never escape the weights root."""
    cur = pathlib.Path(base)
    if cur.is_symlink():
        raise Refused(f"Refusing symlink directory: {cur}", f"Refusing symlink directory: {cur}")
    for part in rel.split("/"):
        if part in ("", ".", ".."):
            raise Refused(f"Unsafe relative path: {rel!r}", f"Unsafe relative path: {rel!r}")
        cur = cur / part
        if cur.is_symlink():
            raise Refused(f"Refusing symlink target path: {cur}", f"Refusing symlink target path: {cur}")
    return str(cur)


def fetch_weights(items: List[Item], folder: str, aside: str = "") -> None:
    for i, item in enumerate(items, 1):
        dest = assert_no_symlinks(folder, item.dest)
        label = f"[{i}/{len(items)}] {item.dest}"
        # Only the first one replaced is the one that worked before.
        old = os.path.join(aside, item.dest) if aside and not os.path.exists(os.path.join(aside, item.dest)) else ""
        try:
            download(hf_url(item), dest, item.sha256, label, old)
        except FileNotFoundError:
            download(hf_url(item, find_moved(item)), dest, item.sha256, label, old)


# What an engine may ask of the machine, in engine.json at the top of its package. All are optional.
DECLARABLE = {"format": int, "one_card_visible": bool, "shm_min_gb": int, "swap_off": bool, "container_runtime": bool, "max_concurrency": int}


def read_declaration(raw: Optional[bytes]) -> Dict[str, Any]:
    """An engine's own demands. One this installer does not know is refused rather than passed over."""
    if raw is None:
        return {}
    try:
        data = json.loads(raw.decode("utf-8"))
        unknown = sorted(set(data) - set(DECLARABLE))
        if data.get("format") != 1 or unknown:
            raise Refused(f"This installer does not know what the engine package asks for (engine.json): {', '.join(unknown) or 'format'}. Update the installer.",
                          f"This installer does not know what the engine package asks for (engine.json): {', '.join(unknown) or 'format'}. Update the installer.")
        if any(type(data[key]) is not DECLARABLE[key] for key in data):
            raise ValueError
        if "max_concurrency" in data and data["max_concurrency"] <= 0:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise Refused("engine.json in the engine package is malformed.", "engine.json in the engine package is malformed.") from None
    return data


def mark(folder: str, name: str) -> str:
    """The hash of the engine package that .package (unpacked) or .installed (finished) in this folder names."""
    try:
        return pathlib.Path(folder, name).read_text().strip()
    except OSError:
        return ""


def unpacked(folder: str, sha256: str) -> Optional[Dict[str, Any]]:
    """What the engine in this folder asks of the machine, if it is this package; otherwise None."""
    if mark(folder, ".package") != sha256:
        return None
    path = pathlib.Path(folder, "engine.json")
    return read_declaration(path.read_bytes() if path.exists() else None)


def _declared(tar: tarfile.TarFile) -> Dict[str, Any]:
    for member in tar:
        if member.name in ("engine.json", "./engine.json"):
            if not member.isfile() or member.size > CHUNK:
                raise Refused("engine.json in the engine package is too large, or not a plain file.", "engine.json in the engine package is too large, or not a plain file.")
            return read_declaration(tar.extractfile(member).read())  # type: ignore[union-attr]
    return {}


def declaration(raw: bytes) -> Dict[str, Any]:
    """engine.json out of a package that has not been unpacked."""
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
            return _declared(tar)
    except (tarfile.TarError, EOFError, OSError):
        raise Refused("The engine package is not a complete tar.gz.", "The engine package is not a complete tar.gz.") from None


def declaration_of(path: str) -> Dict[str, Any]:
    try:
        with tarfile.open(path, "r:gz") as tar:
            return _declared(tar)
    except (tarfile.TarError, EOFError, OSError):
        raise Refused("The engine package is not a complete tar.gz.", "The engine package is not a complete tar.gz.") from None


def unpack(archive: str, folder: str) -> None:
    """Extracts a tar.gz, refusing entries that would leave the folder.

    Each entry is checked against what is on the disk by then, right before it is written: two links that are
    harmless one by one can lead outside together.
    """
    os.makedirs(folder, exist_ok=True)
    base = os.path.realpath(folder)

    def inside(path: str) -> bool:
        real = os.path.realpath(path)
        return real == base or real.startswith(base + os.sep)

    with tarfile.open(archive, "r:gz") as tar:
        # The checks are ours; the default of newer Python versions refuses some harmless links.
        trusted = getattr(tarfile, "fully_trusted_filter", None)
        if trusted is not None:
            tar.extraction_filter = trusted
        for member in tar:
            target = os.path.join(base, member.name)
            link = os.path.join(os.path.dirname(target), member.linkname) if member.issym() else os.path.join(base, member.linkname) if member.islnk() else target
            if not (inside(target) and inside(os.path.dirname(target)) and inside(link)) or not (member.isfile() or member.isdir() or member.issym() or member.islnk()):
                raise Refused(f"The package holds an unsafe entry: {member.name}", f"The package holds an unsafe entry: {member.name}")
            # Whoever built the archive, on this machine its files are root's and nobody else can change them.
            member.uid = member.gid = 0
            member.uname = member.gname = ""
            member.mode = (member.mode or 0o644) & 0o755
            tar.extract(member, base)
