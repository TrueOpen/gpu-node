#!/usr/bin/env python3
"""Summarise the output of `go test -json`: counts, failures, skipped tests.

Usage: test_report.py <tests.json> <title>

The report does not decide whether the run passed; `go test` does.
"""
import collections
import json
import sys

FAILED_LINES = 200  # lines printed for each failing test


def main():
    path, title = sys.argv[1], sys.argv[2]
    counts = collections.Counter()
    packages = set()
    failed, skipped = [], []
    output = collections.defaultdict(list)
    plain = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                event = json.loads(line)
            except ValueError:
                plain.append(line.rstrip())
                continue
            key = (event.get("Package") or event.get("ImportPath", ""), event.get("Test", ""))
            action = event["Action"]
            if action in ("output", "build-output"):
                output[key].append(event.get("Output", "").rstrip("\n"))
            elif action in ("pass", "fail", "skip"):
                if key[1]:
                    counts[action] += 1
                else:
                    packages.add(key[0])
                if action == "fail":
                    failed.append(key)
                elif action == "skip" and key[1]:
                    skipped.append(key)
            elif action == "build-fail":
                failed.append(key)

    print(f"### {title}")
    print(f"{counts['pass']} passed, {counts['fail']} failed, "
          f"{counts['skip']} skipped, {len(packages)} packages")
    if skipped:
        print(f"\n<details><summary>Skipped ({len(skipped)})</summary>\n")
        for package, test in sorted(skipped):
            print(f"- `{package}` {test}")
        print("\n</details>")
    for key in failed:
        print(f"\n#### FAIL {' '.join(key)}\n```")
        print("\n".join(output[key][-FAILED_LINES:]))
        print("```")
    if plain:
        print("\n```")
        print("\n".join(plain[-FAILED_LINES:]))
        print("```")


if __name__ == "__main__":
    main()
