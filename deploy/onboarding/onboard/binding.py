"""Which registration a card may use.

The environment class id a node declares on chain is the SHA-256 of the
environment written in the public registration file, card name included. So the
id follows from the card, and the operator never types it. The chain accepts it
only if the model allows it. This module checks a support table row against its
registration file, and writes the page of supported cards from the table.

    python3 -m onboard.binding verify           fetch every registration file and compare
    python3 -m onboard.binding page [--check]   write the pages, or fail if they are out of date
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

PAGES = {"zh": "SUPPORTED_GPUS.zh-CN.md", "en": "SUPPORTED_GPUS.md"}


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


TEXT = {
    "zh": {"title": "支持的显卡型号", "made": "由 `support-table.json` 生成，不要手改：`python3 -m onboard.binding page`。更新日期",
           "head": "| 显卡（`nvidia-smi` 显示的名称） | 显存 | 模型 | 状态 |", "open": "可接入", "ask_first": "暂不对外开放",
           "none": "- 没有列出的显卡都不支持。名称必须完全一致，同系列的其他版本也不算，例如：{0}。",
           "rules": ["- 核验在同型号显卡上重算结果，所以只开放做过标定并登记的组合。",
                     "- 安装程序按显卡名称和显存选登记项，不需要也不能手填型号。环境类编号由公开登记文件的内容算出，显卡名称是其中一部分。",
                     "- 节点声明环境类时、以及每次派单时，链都会检查该模型是否允许这个编号；不允许就不派单。",
                     "- 一个操作者地址同时只能声明一个环境类。同一张卡要跑两种引擎，需要两个操作者地址，分别安装。"]},
    "en": {"title": "Supported cards", "made": "Generated from `support-table.json`; do not edit: `python3 -m onboard.binding page`. Updated",
           "head": "| Card (as `nvidia-smi` names it) | Memory | Model | Status |", "open": "open", "ask_first": "not open to operators yet",
           "none": "- Every card not listed is unsupported. The name must match exactly; other editions of the same series do not count, for example: {0}.",
           "rules": ["- Results are checked by computing them again on the same card model, so only calibrated and registered pairs are open.",
                     "- The installer picks the registration from the card's name and memory. The model of the card is never typed in. The environment class id is computed from the public registration file, and the card's name is part of it.",
                     "- The chain checks that the model allows the id when a node declares it and again at every dispatch; otherwise the node gets no order.",
                     "- An operator address declares one environment class at a time. To run two engines on one card, use two operator addresses and install each."]}}


def page(table: Dict[str, Any], lang: str) -> str:
    t, models = TEXT[lang], {m["id"]: m for m in table["models"]}
    lines = [f"# {t['title']}", "", f"{t['made']} {table['updated']}.", "", t["head"], "|---|---|---|---|"]
    for card in table["cards"]:
        for m in models:
            states = {r["onboarding"] for r in table["support"] if r["card"] == card["id"] and r["model"] == m and r["calibrated"] and r["registered"]}
            if states:
                lines.append(f"| {card['gpu_name']} | {card['memory_gb']} GB | {models[m]['label'][lang]} | {t['open' if 'open' in states else 'ask_first']} |")
    others = ", ".join(e["gpu_name"] for e in table["known_unsupported_examples"])
    return "\n".join(lines + ["", t["none"].format(others)] + t["rules"]) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="python3 -m onboard.binding")
    p.add_argument("command", choices=("verify", "page"))
    p.add_argument("--check", action="store_true")
    p.add_argument("--table")
    a = p.parse_args(argv)
    table = tables.load_table(a.table)
    if a.command == "verify":
        bad = verify(table)
    else:
        bad = []
        for lang, name in PAGES.items():
            path, want = tables.HERE / name, page(table, lang)
            if not a.check:
                path.write_text(want, encoding="utf-8")
            elif not path.exists() or path.read_text(encoding="utf-8") != want:
                bad.append(f"{name} is out of date: run python3 -m onboard.binding page")
    for line in bad:
        print(line, file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
