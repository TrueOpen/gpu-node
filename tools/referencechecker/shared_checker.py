#!/usr/bin/env python3
"""One recompute per order for several Checker identities of one host.

cortexd calls it in place of a step checker:
    shared_checker.py --dir DIR [--log FILE] [--env K=V ...] -- PROGRAM ARGS... verify --reg R --model M --tasks T --out O

- The first identity runs the real checker; the others wait and take its result. The key covers the request, the steps,
  the committed hashes, the bytes of every file, the model and registry.json, so another order or another file never
  shares a result.
- PASS is shared at once. FAIL is given out, and shared, only when a second fresh run fails in the same way.
- Two runs that differ give VERIFIER_FAIL (no vote) and the log says DISAGREE: look at the card. From the first failed run
  on, an order gets an answer, PASS too, only from two runs in a row that agree. The last run is kept on disk, so a second
  run that was killed at the deadline is made up for by the next try and a slow check cannot hide a failure.
- Nothing else is shared: an abstention, a failure of this host or a wrong environment stays with the identity that met it.
Two runs on one card do not find a card that is wrong every time."""
import contextlib, fcntl, hashlib, json, os, subprocess, sys, time

PATHS = ("opening", "delivered", "input_file")      # local copies: their bytes count, not their paths
DIRS = ("lora_dir", "cas_dir")                       # LoRA files, a cloned voice: likewise
LOCAL = PATHS + DIRS + ("label",)
MARGIN_S = 5


def file_sha(path):
    if not path:
        return None
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while b := f.read(1 << 22):
            h.update(b)
    return h.hexdigest()


def dir_sha(path):
    return sorted({file_sha(os.path.join(p, f)) for p, _, fs in os.walk(path) for f in fs}) if path else None


def key_of(task, model, reg):
    reg = os.path.join(reg, "registry.json") if os.path.isdir(reg) else reg
    body = {"task": {k: v for k, v in task.items() if k not in LOCAL}, "files": {k: file_sha(task.get(k)) for k in PATHS},
            "dirs": {k: dir_sha(task.get(k)) for k in DIRS},
            "model": model, "registry": file_sha(reg), "registration": os.environ.get("CORTEX_EXPECTED_REGISTRATION_HASH", "")}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@contextlib.contextmanager
def locked(path, until):
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if until and time.time() > until:
                    raise TimeoutError("another identity still computes this order")
                time.sleep(0.1)
        yield
    finally:
        os.close(fd)


def last_row(out):
    for line in reversed(out.decode(errors="replace").strip().splitlines()):
        with contextlib.suppress(ValueError):
            row = json.loads(line)
            row = row[0] if isinstance(row, list) and len(row) == 1 else row
            return row if isinstance(row, dict) else None
    return None


def main():
    argv, cut = sys.argv[1:], sys.argv[1:].index("--")
    opts, cmd, d, log, env = argv[:cut], argv[cut + 1:], None, None, dict(os.environ)
    for name, value in zip(opts[::2], opts[1::2], strict=True):
        if name == "--dir":
            d = value
        elif name == "--log":
            log = value
        elif name == "--env":
            env.update([value.split("=", 1)])
        else:
            sys.exit(3)
    env.pop("IVCW_SHARED_RESULTS", None)             # a second run must be a fresh one
    args = {a: b for a, b in zip(cmd, cmd[1:]) if a in ("--tasks", "--out", "--model", "--reg")}
    tasks = json.load(open(args["--tasks"])) if "verify" in cmd and len(args) == 4 else []
    if len(tasks) != 1:                              # not one order: run it, share nothing
        os.execvpe(cmd[0], cmd, env)
    task, t0 = tasks[0], time.time()
    deadline = float(env.get("CORTEX_CHECKER_DEADLINE_UNIX") or 0)

    def note(event, row=None):
        if log:
            with open(log, "a") as f:
                f.write(json.dumps({"t": round(time.time(), 1), "s": round(time.time() - t0, 1), "event": event,
                                    "request": task["request"].get("request_id"), "vote": (row or {}).get("vote"),
                                    "kind": (row or {}).get("kind")}) + "\n")

    def run():
        p = subprocess.run(cmd, env=env, stdout=subprocess.PIPE)
        row = last_row(p.stdout)
        note("run", row)
        return row, p.returncode, p.stdout

    def answer(row, how):
        row = dict(row, label=task.get("label", ""))
        note(how, row)
        json.dump([row], open(args["--out"], "w"))
        print(json.dumps(row), flush=True)
        sys.exit(0 if row["vote"] == "PASS" else 1)

    def save(name, row):
        tmp = f"{path}.{os.getpid()}.tmp"
        json.dump(row, open(tmp, "w"))
        os.replace(tmp, path + name)

    def load(name):
        with contextlib.suppress(OSError, ValueError):
            return json.load(open(path + name))

    def no_vote(reason):
        answer({"request_id": task["request"].get("request_id", ""), "vote": "VERIFIER_FAIL", "kind": "verifier",
                "reason": reason, "sampled": [], "replay": {}}, "no_vote")

    os.makedirs(d, mode=0o700, exist_ok=True)
    for name in os.listdir(d):                       # results are needed for minutes; keep two days
        with contextlib.suppress(OSError):
            if time.time() - os.path.getmtime(os.path.join(d, name)) > 172800:
                os.unlink(os.path.join(d, name))
    path = os.path.join(d, key_of(task, args["--model"], args["--reg"]))
    try:
        with locked(path + ".lock", deadline and deadline - MARGIN_S):
            if row := load(".json"):
                answer(row, "shared")
            last = load(".last")                     # the last run of an order that failed once and has no answer yet
            while True:
                row, code, out = run()
                if not row or (row.get("vote"), code) not in (("PASS", 0), ("FAIL", 1)):
                    if last:
                        no_vote("a run after a failed one gave no verdict")
                    sys.stdout.buffer.write(out)     # as the checker said it, shared with nobody
                    sys.stdout.flush()
                    sys.exit(code)
                if last or row["vote"] == "FAIL":
                    save(".last", row)
                if not last and row["vote"] == "FAIL":
                    last = row
                    continue
                if last and any(last.get(k) != row.get(k) for k in ("vote", "kind", "replay")):
                    note("DISAGREE", row)
                    no_vote("two runs of one order differ")
                break
            save(".json", row)
            answer(row, "own")
    except TimeoutError as e:
        no_vote(str(e))


if __name__ == "__main__":
    main()
