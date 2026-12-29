#!/usr/bin/env python3
"""Builds a reproducible openai-local-engine.tar.gz matching engines/README.md."""
from __future__ import annotations

import gzip
import hashlib
import io
import os
import pathlib
import sys
import tarfile

HERE = pathlib.Path(__file__).resolve().parent
FILES = (
    ("engine.json", 0o644),
    ("image.json", 0o644),
    ("README.md", 0o644),
    ("bin/common.py", 0o644),
    ("bin/install", 0o755),
    ("bin/start", 0o755),
    ("bin/selftest", 0o755),
)


def build(out_path: pathlib.Path) -> str:
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for rel, mode in FILES:
                data = (HERE / rel).read_bytes()
                info = tarfile.TarInfo(rel)
                info.size = len(data)
                info.mode = mode
                info.uid = 0
                info.gid = 0
                info.uname = "root"
                info.gname = "root"
                info.mtime = 0
                tar.addfile(info, io.BytesIO(data))
    raw = buf.getvalue()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def main() -> int:
    out = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "openai-local-engine.tar.gz"
    digest = build(out)
    print(f"{digest}  {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
