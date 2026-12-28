#!/usr/bin/env python3
"""Compare a Worker's generation with a Verifier's recompute on served engines.

The other scripts of this directory build a vLLM engine in the process and feed
it raw prompts. A node does neither: it sends chat requests to a running server
and recomputes over the token ids it got back. Thresholds measured on another
engine configuration, or without the chat template, reject honest nodes. This
script sends the node's own requests to the servers the node would use:

  generate   POST /v1/chat/completions   internal/modelservice/local_chat.go
  render     POST /tokenize              internal/modelservice/order_tokenize.go
  recompute  POST /v1/completions        internal/modelservice/local.go, Verify

and writes one row per order with the comparison of every generated position.
Only the standard library is needed.

  served_pair.py run --worker-url http://127.0.0.1:8000 --model NAME \
      --prompts prompts.jsonl --output rows.jsonl --concurrency 8

A prompt row is {"id": ..., "messages": [...]}, optionally with "group",
"max_tokens" and "tools". An output row never holds text, only ids and numbers.
With --keep-ids false it holds numbers only.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import http.client
import json
import math
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

SCALE = 1_000_000


# ---- the comparison of one position (internal/metric/compare.go, leaf_v3.go) ----


def fp(value: float) -> int:
    """Round half away from zero to millionths, as the node frames a value."""
    scaled = abs(value) * SCALE
    rounded = math.floor(scaled + 0.5)
    return int(rounded if value >= 0 else -rounded)


def token_id(key: str) -> int:
    text = key.strip()
    if text.startswith("token_id:"):
        text = text[len("token_id:"):]
    value = int(text)
    if str(value) != text or value < 0:
        raise ValueError(f"top-logprobs key {key!r} is not a vocabulary id")
    return value


def framed(entries: Sequence[Tuple[int, float]]) -> List[Tuple[int, float]]:
    """Both sides are compared as framed in fixed point (value_leaves.go)."""
    return [(tid, fp(lp) / SCALE) for tid, lp in entries]


def worker_position(emitted: int, logprob: Optional[float],
                    row: Sequence[Tuple[int, float]], k: int) -> Optional[dict]:
    """The Worker's value of a position, or None when the engine gave none.

    The row holds k entries, or k+1 with the sampled token when that fell outside
    the top k; the extra entry is dropped and the token has rank 0.
    """
    if logprob is None or not row or not math.isfinite(logprob):
        return None
    if len(row) not in (k, k + 1):
        raise ValueError(f"top-logprobs hold {len(row)} entries, want {k} or {k + 1}")
    entries = sorted(row, key=lambda item: -item[1])  # stable
    if len(entries) == k + 1:
        kept = [item for item in entries if item[0] != emitted]
        if len(kept) != k:
            raise ValueError("no emitted token to drop from the extra top-logprobs entry")
        entries = kept
    rank = next((i + 1 for i, item in enumerate(entries) if item[0] == emitted), 0)
    return {"logprob": logprob, "rank": rank, "top": framed(entries)}


def verifier_position(emitted: int, row: Optional[Dict[str, dict]], k: int) -> Optional[dict]:
    """The Verifier's value of a position from a prompt_logprobs row."""
    if not row:
        return None
    entries = sorted(((int(v["rank"]), token_id(key), float(v["logprob"])) for key, v in row.items()))
    own = next((item for item in entries if item[1] == emitted), None)
    if own is None or not math.isfinite(own[2]):
        return None
    top = [(tid, lp) for _, tid, lp in entries][:k]
    if len(top) < k:
        raise ValueError(f"prompt_logprobs hold {len(top)} entries, want at least {k}")
    return {"logprob": own[2], "rank": own[0] if own[0] <= k else 0, "top": framed(top)}


def jaccard(a: Sequence[Tuple[int, float]], b: Sequence[Tuple[int, float]]) -> float:
    left, right = {t for t, _ in a}, {t for t, _ in b}
    union = left | right
    return len(left & right) / len(union) if union else 1.0


def union_js(a: Sequence[Tuple[int, float]], b: Sequence[Tuple[int, float]]) -> float:
    order = list(dict.fromkeys([t for t, _ in a] + [t for t, _ in b]))

    def probabilities(side: Sequence[Tuple[int, float]]) -> List[float]:
        values = {t: lp for t, lp in side if math.isfinite(lp)}
        if not values:
            raise ValueError("a top-k list without a finite logprob")
        top = max(values.values())
        raw = [math.exp(values[t] - top) if t in values else 0.0 for t in order]
        total = sum(raw)
        return [x / total for x in raw]

    p, q = probabilities(a), probabilities(b)
    js = 0.0
    for x, y in zip(p, q):
        m = 0.5 * (x + y)
        if x > 0:
            js += 0.5 * x * math.log(x / m)
        if y > 0:
            js += 0.5 * y * math.log(y / m)
    return max(js, 0.0)


def compare(worker: Optional[dict], verifier: Optional[dict]) -> Optional[List[int]]:
    """[abs diff, rank changed, jaccard, union JS] in millionths; None is missing."""
    if worker is None:
        return None
    if verifier is None:
        raise ValueError("the Verifier has no value where the Worker has one")
    return [
        abs(fp(worker["logprob"]) - fp(verifier["logprob"])),
        int(worker["rank"] != verifier["rank"]),
        fp(jaccard(worker["top"], verifier["top"])),
        fp(union_js(worker["top"], verifier["top"])),
    ]


# ---- requests --------------------------------------------------------------------


class Server:
    """Keep-alive JSON client of one engine; one connection per thread."""

    def __init__(self, url: str, timeout: float) -> None:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "http" or not parts.hostname:
            raise ValueError(f"engine url must be http://host:port, got {url!r}")
        self.host, self.port, self.timeout = parts.hostname, parts.port or 80, timeout
        self.local = threading.local()

    def _connection(self) -> http.client.HTTPConnection:
        conn = getattr(self.local, "conn", None)
        if conn is None:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
            self.local.conn = conn
        return conn

    def open(self, path: str, body: dict) -> http.client.HTTPResponse:
        payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
        for attempt in (0, 1):
            conn = self._connection()
            try:
                conn.request("POST", path, payload, {"Content-Type": "application/json"})
                resp = conn.getresponse()
                break
            except (http.client.RemoteDisconnected, BrokenPipeError, ConnectionResetError):
                # A kept connection the server had closed; a new one is tried once.
                conn.close()
                self.local.conn = None
                if attempt:
                    raise
        if resp.status != 200:
            detail = resp.read(2000).decode("utf-8", "replace")
            raise RuntimeError(f"{path} answered {resp.status}: {detail}")
        return resp

    def post(self, path: str, body: dict) -> dict:
        return json.loads(self.open(path, body).read())


def events(resp: http.client.HTTPResponse) -> Iterator[dict]:
    for raw in resp:
        line = raw.strip()
        if not line.startswith(b"data:"):
            continue
        data = line[5:].strip()
        if data == b"[DONE]":
            resp.read()
            return
        yield json.loads(data)
    raise RuntimeError("the stream ended without [DONE]")


def generate(server: Server, args: argparse.Namespace, prompt: dict, seed: int) -> dict:
    body = {
        "model": args.model,
        "messages": prompt["messages"],
        "temperature": args.temperature,
        "top_p": args.top_p,
        "top_k": args.top_k,
        "max_completion_tokens": int(prompt.get("max_tokens") or args.max_tokens),
        "seed": seed,
        "stream": True,
        "stream_options": {"include_usage": True},
        "logprobs": True,
        "top_logprobs": args.top_k,
        "return_token_ids": True,
        "return_tokens_as_token_ids": True,
        "skip_special_tokens": False,
    }
    if prompt.get("tools"):
        body["tools"] = prompt["tools"]
    started = time.monotonic()
    first: Optional[float] = None
    prompt_ids: List[int] = []
    ids: List[int] = []
    content: List[dict] = []
    finish = None
    for event in events(server.open("/v1/chat/completions", body)):
        if event.get("error"):
            raise RuntimeError(f"engine error in the stream: {event['error']}")
        if event.get("prompt_token_ids"):
            prompt_ids = event["prompt_token_ids"]
        for choice in event.get("choices") or []:
            if choice.get("prompt_token_ids"):
                prompt_ids = choice["prompt_token_ids"]
            got = choice.get("token_ids") or []
            if got and first is None:
                first = time.monotonic() - started
            ids.extend(got)
            content.extend((choice.get("logprobs") or {}).get("content") or [])
            finish = choice.get("finish_reason") or finish
    if not prompt_ids:
        raise RuntimeError("the engine returned no prompt_token_ids")
    if len(content) != len(ids):
        raise RuntimeError(f"{len(content)} logprob entries for {len(ids)} generated tokens")
    return {"prompt_ids": prompt_ids, "ids": ids, "content": content, "finish": finish,
            "first_s": first, "total_s": time.monotonic() - started}


def recompute(server: Server, args: argparse.Namespace, prompt_ids: List[int], ids: List[int]) -> List[Optional[dict]]:
    body = {
        "model": args.model,
        "prompt": list(prompt_ids) + list(ids),
        "max_tokens": 1,
        "repetition_penalty": 1,
        "temperature": args.temperature,
        "top_p": args.top_p,
        "top_k": args.top_k,
        "seed": 0,
        "prompt_logprobs": args.top_k,
        "stream": False,
        "return_token_ids": True,
        "return_tokens_as_token_ids": True,
        "skip_special_tokens": False,
    }
    rows = server.post("/v1/completions", body)["choices"][0].get("prompt_logprobs") or []
    return [rows[len(prompt_ids) + i] if len(prompt_ids) + i < len(rows) else None for i in range(len(ids))]


def digest(ids: Sequence[int]) -> str:
    return hashlib.sha256(b"".join(int(i).to_bytes(4, "big") for i in ids)).hexdigest()


def positions(content: Sequence[dict], ids: Sequence[int], rows: Sequence[Optional[dict]], k: int) -> Tuple[List[Any], int]:
    """The compared positions, and how many the Verifier could not value."""
    out: List[Any] = []
    unvalued = 0
    for emitted, entry, row in zip(ids, content, rows):
        if token_id(entry["token"]) != emitted:
            raise ValueError("a logprob entry names another token than token_ids")
        top = [(token_id(t["token"]), float(t["logprob"])) for t in entry.get("top_logprobs") or []]
        worker = worker_position(emitted, entry.get("logprob"), top, k)
        verifier = verifier_position(emitted, row, k)
        if worker is not None and verifier is None:
            unvalued += 1
            out.append("verifier_missing")
            continue
        out.append(compare(worker, verifier))
    return out, unvalued


def order(worker: Server, verifiers: Sequence[Server], recompute_slots: threading.Semaphore,
          args: argparse.Namespace, index: int, prompt: dict) -> dict:
    seed = args.seed + index
    gen = generate(worker, args, prompt, seed)
    row = {
        "id": prompt["id"], "group": prompt.get("group", ""), "seed": seed, "concurrency": args.concurrency,
        "input_tokens": len(gen["prompt_ids"]), "output_tokens": len(gen["ids"]), "finish": gen["finish"],
        "first_s": gen["first_s"], "total_s": gen["total_s"], "ids_sha256": digest(gen["ids"]),
    }
    if args.keep_ids:
        row["prompt_ids"], row["ids"] = gen["prompt_ids"], gen["ids"]
    rendered_body = {"model": args.model, "messages": prompt["messages"], "add_generation_prompt": True}
    if prompt.get("tools"):
        rendered_body["tools"] = prompt["tools"]
    checks = []
    for verifier in verifiers:
        rendered = verifier.post("/tokenize", rendered_body)["tokens"]
        with recompute_slots:
            started = time.monotonic()
            values = recompute(verifier, args, gen["prompt_ids"], gen["ids"]) if gen["ids"] else []
            took = time.monotonic() - started
        compared, unvalued = positions(gen["content"], gen["ids"], values, args.top_k)
        checks.append({"rendering_equal": rendered == gen["prompt_ids"], "rendered_tokens": len(rendered),
                       "recompute_s": took, "verifier_missing": unvalued, "positions": compared})
    row["checks"] = checks
    return row


def read_prompts(path: Path, limit: int) -> List[dict]:
    prompts = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                prompts.append(json.loads(line))
            if limit and len(prompts) >= limit:
                break
    ids = [p["id"] for p in prompts]
    if len(set(ids)) != len(ids):
        raise ValueError("prompt ids repeat")
    return prompts


def run(args: argparse.Namespace) -> int:
    prompts = read_prompts(Path(args.prompts), args.limit)
    output = Path(args.output)
    done = set()
    if output.exists():
        if not args.resume:
            raise SystemExit(f"{output} exists; use --resume or another name")
        with output.open(encoding="utf-8") as handle:
            done = {json.loads(line)["id"] for line in handle if line.strip()}
    worker = Server(args.worker_url, args.timeout)
    verifiers = [Server(url, args.timeout) for url in (args.verifier_url or [args.worker_url])]
    slots = threading.Semaphore(args.recompute_concurrency)
    failed = written = 0
    started = time.monotonic()
    with output.open("a", encoding="utf-8") as handle, \
            concurrent.futures.ThreadPoolExecutor(args.concurrency) as pool:
        jobs = {pool.submit(order, worker, verifiers, slots, args, i, p): p["id"]
                for i, p in enumerate(prompts) if p["id"] not in done}
        for job in concurrent.futures.as_completed(jobs):
            try:
                row = job.result()
            except Exception as err:  # every failure is counted and named
                failed += 1
                print(f"FAILED {jobs[job]}: {type(err).__name__}: {err}", file=sys.stderr, flush=True)
                continue
            handle.write(json.dumps(row, separators=(",", ":")) + "\n")
            handle.flush()
            written += 1
            if written % 50 == 0:
                print(f"{written}/{len(jobs)} orders, {failed} failed, {time.monotonic() - started:.0f} s", flush=True)
    print(f"done: {written} orders written, {failed} failed, {len(done)} kept, {time.monotonic() - started:.0f} s")
    return 1 if failed else 0


# ---- report: the anomaly-budget judgment (internal/metric/summary_v1panel.go) ----


def binom_budget(n: int) -> int:
    """t(n): anomalous positions allowed before a hard reject; floor(n/5) from 256."""
    if n >= 256:
        return n // 5
    tail, c = 0.0, n + 1
    while c > 1:  # least c with P[Bin(n, 5%) >= c] <= 1e-10
        term = math.comb(n, c - 1) * 0.05 ** (c - 1) * 0.95 ** (n - c + 1)
        if tail + term > 1e-10:
            break
        tail, c = tail + term, c - 1
    return min(n, max(c - 1, n // 5))


BUDGETS = [binom_budget(n) for n in range(256)]


def half_up(total: int, n: int) -> int:
    return (2 * total + n) // (2 * n)


def nearest_rank(percent: int, ordered: Sequence[int]) -> int:
    return ordered[(percent * len(ordered) + 99) // 100 - 1] if ordered else 0


def summary(values: Sequence[Optional[List[int]]]) -> dict:
    """The panel summary of one sample, in millionths; None is a missing position."""
    finite = [v for v in values if v is not None]
    n, missing = len(finite), len(values) - len(finite)
    allowed = BUDGETS[len(values)] if len(values) < 256 else len(values) // 5
    out = {"n": n, "missing": missing, "over": missing > allowed}
    if not n:
        return out
    trim = 0 if out["over"] else allowed - missing
    diffs = sorted(v[0] for v in finite)[:max(0, n - trim)]
    js = sorted(v[3] for v in finite)[:max(0, n - trim)]
    out.update(mean=half_up(sum(min(v[0], SCALE) for v in finite), n), p95=nearest_rank(95, diffs),
               p99=nearest_rank(99, diffs), rank=half_up(sum(v[1] for v in finite) * SCALE, n),
               jaccard=half_up(sum(v[2] for v in finite), n), js_p99=nearest_rank(99, js))
    return out


def percentile(ordered: Sequence[float], q: float) -> float:
    return ordered[min(len(ordered) - 1, int(len(ordered) * q))] if ordered else 0.0


def report(args: argparse.Namespace) -> int:
    """Honest distributions by output length, and the spread between two recomputes."""
    checks, seats, short, bad_render, unvalued = [], [], [], 0, 0
    for name in args.rows:
        with open(name, encoding="utf-8") as handle:
            for line in handle:
                row = json.loads(line)
                mine = []
                for check in row["checks"]:
                    bad_render += not check["rendering_equal"]
                    unvalued += check["verifier_missing"]
                    if check["verifier_missing"]:
                        continue  # such a Verifier commits no sample
                    mine.append(check["positions"])
                    checks.append(check["positions"])
                seats.append(mine)
                short.append(row["output_tokens"])
    print(f"orders {len(seats)} recomputes {len(checks)} rendering differs {bad_render} positions the Verifier lacks {unvalued}")
    every = [v for c in checks for v in c if v is not None]
    for bar in (100_000, 200_000, 400_000, 1_000_000, 2_000_000, 5_000_000):
        print(f"positions with abs diff >= {bar / SCALE:.1f}: {sum(v[0] >= bar for v in every) / max(1, len(every)):.4%}")
    fields = ("mean", "p95", "p99", "rank", "jaccard", "js_p99")
    print("prefix  samples  " + "  ".join(f"{f + ' p50/p99/worst':>28}" for f in fields))
    for length in args.lengths:
        got = [summary(c[:length]) for c in checks if len(c) >= length]
        got = [g for g in got if g["n"]]
        if not got:
            continue
        cells = []
        for f in fields:
            values = sorted((g[f] / SCALE for g in got), reverse=f == "jaccard")
            cells.append(f"{percentile(values, .5):.4f}/{percentile(values, .99):.4f}/{values[-1]:.4f}".rjust(28))
        print(f"{length:6d}  {len(got):7d}  " + "  ".join(cells))
    gaps = {f: [] for f in ("mean", "rank", "jaccard")}
    for mine in seats:
        got = [summary(c) for c in mine]
        for i, a in enumerate(got):
            for b in got[i + 1:]:
                if a["n"] and b["n"]:
                    for f in gaps:
                        gaps[f].append(abs(a[f] - b[f]) / SCALE)
    if gaps["mean"]:
        for f, values in gaps.items():
            values.sort()
            print(f"between two recomputes, {f}: p50 {percentile(values, .5):.5f} p99 {percentile(values, .99):.5f} worst {values[-1]:.5f} ({len(values)} pairs)")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("run", help="generate, recompute and compare")
    p.add_argument("--worker-url", required=True)
    p.add_argument("--verifier-url", action="append", help="repeat for more seats; default: the Worker's engine")
    p.add_argument("--model", required=True, help="served model name")
    p.add_argument("--prompts", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--concurrency", type=int, default=8, help="orders in flight")
    p.add_argument("--recompute-concurrency", type=int, default=3, help="recomputes in flight over all orders")
    p.add_argument("--top-k", type=int, default=5, help="required_top_k of the profile")
    p.add_argument("--max-tokens", type=int, default=512)
    p.add_argument("--temperature", type=float, default=1.0)
    p.add_argument("--top-p", type=float, default=0.95)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--timeout", type=float, default=900)
    p.add_argument("--limit", type=int, default=0)
    p.add_argument("--resume", action="store_true")
    p.add_argument("--keep-ids", action=argparse.BooleanOptionalAction, default=True)
    p.set_defaults(func=run)
    r = sub.add_parser("report", help="judge the rows of run as the chain would")
    r.add_argument("rows", nargs="+")
    r.add_argument("--lengths", type=int, nargs="+", default=[8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096])
    r.set_defaults(func=report)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
