"""Which registration a card may use.

The environment class id a node declares on chain is the SHA-256 of the
environment written in the public registration file, card name included. So the
id follows from the card, and the operator never types it. The chain accepts it
only if the model allows it. This module checks a support table row against its
registration file. `python3 -m onboard.binding` does so for the whole table.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from typing import Any, Dict, List, Optional

from . import table as tables
from .ui import Refused


def env_class_id(env: Dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(env, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def problems(row: Dict[str, Any], card: Dict[str, Any], registry: Dict[str, Any]) -> List[str]:
    """What keeps this registration from being the one for this card. Empty: it is."""
    env = registry.get("env_class")
    if not isinstance(env, dict):
        return ["the registration has no env_class"]
    out = []
    # The engines write the card in one of two places.
    gpu, hardware = env.get("gpu") or {}, env.get("hardware") or {}
    names = {n for n in (gpu.get("name"), env.get("gpu_name"), hardware.get("gpu_name")) if n}
    if names != {card["gpu_name"]}:
        out.append(f"registered for {', '.join(sorted(names)) or 'no card'}, not {card['gpu_name']}")
    if env_class_id(env) != registry.get("env_class_id"):
        out.append("env_class_id is not the hash of env_class")
    if registry.get("env_class_id") != row["env_class_id"]:
        out.append(f"env_class_id is {registry.get('env_class_id')}, the table has {row['env_class_id']}")
    if (hardware.get("cpu_model") or None) != row.get("cpu_model"):
        out.append(f"CPU is {hardware.get('cpu_model')}, the table has {row.get('cpu_model')}")
    if row["registry_entry"] not in registry.get("models", {}):
        out.append(f"no model {row['registry_entry']}")
    return out


def require(rows: List[Dict[str, Any]], card: Dict[str, Any], registry: Dict[str, Any]) -> None:
    bad = [p for r in rows for p in problems(r, card, registry)]
    # One operator declares one environment class.
    if len({r["env_class_id"] for r in rows}) != 1:
        bad.append("the chosen models have different environment classes")
    if bad:
        raise Refused(f"登记文件和这张显卡对不上，没有继续安装：{'; '.join(bad)}",
                      f"The registration does not match this card; the install stopped: {'; '.join(bad)}")


def verify(table: Dict[str, Any]) -> List[str]:
    """Every row against the file it names."""
    cards, seen, bad = {c["id"]: c for c in table["cards"]}, {}, []
    for r in table["support"]:
        url, name = r["registry_url"], f"{r['card']} / {r['model']}"
        try:
            if url not in seen:
                with urllib.request.urlopen(url, timeout=30) as resp:
                    seen[url] = resp.read()
        except OSError as err:
            bad.append(f"{name}: {url}: {err}")
            continue
        if hashlib.sha256(seen[url]).hexdigest() != r["registry_sha256"]:
            bad.append(f"{name}: {url} has another SHA-256")
            continue
        bad += [f"{name}: {p}" for p in problems(r, cards[r["card"]], json.loads(seen[url]))]
    return bad


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="python3 -m onboard.binding", description="Fetch every registration file the table names and compare")
    p.add_argument("--table")
    bad = verify(tables.load_table(p.parse_args(argv).table))
    for line in bad:
        print(line, file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
