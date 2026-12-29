#!/usr/bin/env python3
"""One recompute per order for several Checker identities of one host.

cortexd calls it in place of a step checker:
    shared_checker.py --dir DIR --fresh PROGRAM [--log FILE] [--env K=V ...] [--run-s 600] [--fail on]
                      -- PROGRAM ARGS... verify --reg R --model M --tasks T --out O

- The first identity runs the real checker; the others wait and take its result. The key covers the request, the steps,
  the committed hashes, the bytes of every file, the model, registry.json, the checker command with its --env and the
  preset voices, so another order, another file or another checker never shares a result.
- PASS is shared at once. FAIL is given out, and shared, only when a second fresh run fails in the same way.
- Two runs that differ give VERIFIER_FAIL (no vote) and the log says DISAGREE: look at the card. From the first failed run
  on, an order gets an answer, PASS too, only from two runs in a row that agree. The last run is kept on disk, so a second
  run that was cut off is made up for by the next try and a slow check cannot hide a failure.
- --fresh is run before every run that follows a failed one. It must leave nothing of the earlier runs in memory (cached
  results, loaded weights), or an error kept there confirms itself. If it does not exit 0 there is no vote and the log
  says FRESH_FAILED: until that is repaired no FAIL can be given.
  Use `true` only for a checker that starts from nothing each time.
- Nothing else is shared: an abstention, a failure of this host or a wrong environment stays with the identity that met it.
- No FAIL leaves this program without `--fail on`: it becomes no vote, and the log says FAIL_WITHHELD. An output that is not
  understood is no vote either.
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


def key_of(task, model, reg, command):
    reg = os.path.join(reg, "registry.json") if os.path.isdir(reg) else reg
    env = os.environ
    code = lambda c: os.path.isfile(c) and (c.endswith(".py") or os.access(c, os.X_OK))     # not a log that grows
    body = {"command": [(c, file_sha(c) if code(c) else None) for c in command], "voices": dir_sha(env.get("TRUEOPEN_VOICE_REF_DIR")),
            "task": {k: v for k, v in task.items() if k not in LOCAL}, "files": {k: file_sha(task.get(k)) for k in PATHS},
            "dirs": {k: dir_sha(task.get(k)) for k in DIRS},
            "model": model, "registry": file_sha(reg), "registration": env.get("CORTEX_EXPECTED_REGISTRATION_HASH", "")}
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
                if time.time() > until:
                    raise TimeoutError("another identity still computes this order")
                time.sleep(0.1)
        yield
    finally:
        os.close(fd)


@contextlib.contextmanager
def quiet(what):
    """A full disk or a log that cannot be written must not cost a vote."""
    try:
        yield
    except OSError as e:
        print(f"shared_checker: {what} not written: {e}", file=sys.stderr)


def last_row(out):
    for line in reversed(out.decode(errors="replace").strip().splitlines()):
        with contextlib.suppress(ValueError):
            row = json.loads(line)
            row = row[0] if isinstance(row, list) and len(row) == 1 else row
            return row if isinstance(row, dict) else None
    return None


def main():
    argv, cut = sys.argv[1:], sys.argv[1:].index("--")
    opts, cmd, d, log, fresh, run_s, may_fail, sets, env = argv[:cut], argv[cut + 1:], None, None, None, 600.0, False, [], dict(os.environ)
    for name, value in zip(opts[::2], opts[1::2], strict=True):
        if name == "--dir":
            d = value
        elif name == "--log":
            log = value
        elif name == "--env":
            env.update([value.split("=", 1)]); sets.append(value)
        elif name == "--fresh":
            fresh = value
        elif name == "--run-s":
            run_s = float(value)
        elif name == "--fail" and value in ("on", "off"):
            may_fail = value == "on"
        else:
            sys.exit(3)
    if not d or not fresh:
        print("--dir and --fresh are needed", file=sys.stderr); sys.exit(3)
    env.pop("IVCW_SHARED_RESULTS", None)             # a second run must be a fresh one
    args = {a: b for a, b in zip(cmd, cmd[1:]) if a in ("--tasks", "--out", "--model", "--reg")}
    if "verify" not in cmd:                          # no verdict: nothing to share
        os.execvpe(cmd[0], cmd, env)
    tasks = json.load(open(args["--tasks"])) if len(args) == 4 else []
    if len(tasks) != 1:
        print("one order at a time", file=sys.stderr); sys.exit(3)
    task, t0 = tasks[0], time.time()
    deadline = float(env.get("CORTEX_CHECKER_DEADLINE_UNIX") or 0)

    def note(event, row=None):
        if not log:
            return
        with quiet("log"), open(log, "a") as f:
            f.write(json.dumps({"t": round(time.time(), 1), "s": round(time.time() - t0, 1), "event": event,
                                "request": task["request"].get("request_id"), "vote": (row or {}).get("vote"),
                                "kind": (row or {}).get("kind")}) + "\n")

    def run():
        p = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, timeout=run_s)
        row = last_row(p.stdout)
        note("run", row)
        return row, p.returncode, p.stdout

    def made_fresh():
        try:
            return subprocess.run([fresh], stdin=subprocess.DEVNULL, stdout=sys.stderr, timeout=run_s).returncode == 0
        except (OSError, subprocess.TimeoutExpired) as e:
            print(f"shared_checker: {fresh}: {e}", file=sys.stderr)
            return False

    def answer(row, how):
        if row["vote"] == "FAIL" and not may_fail:
            note("FAIL_WITHHELD", row)
            no_vote("a FAIL is not given without --fail on")
        row = dict(row, label=task.get("label", ""))
        note(how, row)
        json.dump([row], open(args["--out"], "w"))
        print(json.dumps(row), flush=True)
        sys.exit(0 if row["vote"] == "PASS" else 1)

    def save(name, row):
        with quiet("state"):
            tmp = f"{path}.{os.getpid()}.tmp"
            with open(tmp, "w") as f:
                json.dump(row, f)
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
    path = os.path.join(d, key_of(task, args["--model"], args["--reg"], cmd[:cmd.index("verify")] + sets))
    try:
        limit = t0 + 2 * run_s + 60                  # video checks are given no deadline
        with locked(path + ".lock", min(limit, deadline - MARGIN_S) if deadline else limit):
            if row := load(".json"):
                answer(row, "shared")
            last = load(".last")                     # the last run of an order that failed once and has no answer yet
            if last is None and os.path.exists(path + ".last"):
                last = {}                            # it cannot be read: there was a failure, its details are lost
            while True:
                if last is not None and not made_fresh():
                    note("FRESH_FAILED")
                    no_vote("the checker could not be made fresh for a second run")
                row, code, out = run()
                if not row or (row.get("vote"), code) not in (("PASS", 0), ("FAIL", 1)):
                    if last is not None:
                        no_vote("a run after a failed one gave no verdict")
                    if code in (0, 1) and (row or {}).get("vote") not in ("ABSTAIN", "VERIFIER_FAIL"):
                        no_vote("the checker's output is not understood")
                    sys.stdout.buffer.write(out)     # as the checker said it, shared with nobody
                    sys.stdout.flush()
                    sys.exit(code)
                if last is not None or row["vote"] == "FAIL":
                    save(".last", row)
                if last is None and row["vote"] == "FAIL":
                    last = row
                    continue
                if last is not None and any(last.get(k) != row.get(k) for k in ("vote", "kind", "replay")):
                    note("DISAGREE", row)
                    no_vote("two runs of one order differ")
                break
            save(".json", row)
            answer(row, "own")
    except (TimeoutError, subprocess.TimeoutExpired) as e:
        no_vote(str(e)[:200])


if __name__ == "__main__":
    main()
