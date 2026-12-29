#!/usr/bin/env python3
"""Runs shared_checker.py against a fake checker. usage: python3 shared_checker_test.py"""
import json, os, signal, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__)); W = os.environ.get("WRAPPER", HERE + "/shared_checker.py")
FAKE = r'''
import json, os, sys, time
a = dict(zip(sys.argv[2::2], sys.argv[3::2])); t = json.load(open(a["--tasks"]))[0]; c = os.environ["COUNT"]
with open(c, "a") as f: f.write("x")
n = os.path.getsize(c); time.sleep(float(os.environ.get("SLOW", "0.3")))
v = os.environ["SCRIPT"].split(",")[min(n, len(os.environ["SCRIPT"].split(","))) - 1]
if v == "ENV": sys.exit(2)
if v == "HANG": time.sleep(60)
vote, _, kind = v.partition(":")
r = dict(label=t.get("label", ""), request_id=t["request"]["request_id"], vote=vote, kind=kind or None, reason="", sampled=[1], replay={"1": vote == "PASS"})
print(json.dumps(r)); sys.exit(0 if vote == "PASS" else 1)
'''


def case(name, script, ids=4, want=None, runs=None, change=None, slow="0.3", deadline=60, code=None, kill=None):
    with tempfile.TemporaryDirectory() as d:
        open(d + "/fake.py", "w").write(FAKE); os.mkdir(d + "/reg"); open(d + "/reg/registry.json", "w").write("{}")

        def one(i):
            w = f"{d}/id{i}"; os.mkdir(w); open(w + "/op", "wb").write(b"opening"); open(w + "/file", "wb").write(b"delivered")
            t = dict(request={"request_id": "r1"}, root="aa", opening=w + "/op", opening_sha="bb", delivered=w + "/file", steps=[1, 2], label=f"id{i}")
            if change:
                change(i, t)
            json.dump([t], open(w + "/tasks", "w")); time.sleep(0.02 * i)
            p = subprocess.Popen([sys.executable, W, "--dir", d + "/shared", "--log", d + "/log", "--env", f"COUNT={d}/count", "--env", f"SCRIPT={script}", "--env", f"SLOW={slow}", "--",
                                  sys.executable, d + "/fake.py", "verify", "--reg", d + "/reg", "--model", "m", "--tasks", w + "/tasks", "--out", w + "/out"],
                                 stdout=subprocess.PIPE, text=True, start_new_session=True, env=dict(os.environ, CORTEX_CHECKER_DEADLINE_UNIX=str(time.time() + deadline)))
            try:
                stdout, _ = p.communicate(timeout=kill if kill and not i else None)
            except subprocess.TimeoutExpired:         # as cortexd does it: the whole process group
                os.killpg(p.pid, signal.SIGKILL); stdout, _ = p.communicate()
            r = json.loads(stdout.splitlines()[-1]) if stdout.strip() else {}
            return r.get("vote"), p.returncode, r.get("label"), i
        with ThreadPoolExecutor(ids) as ex:
            got = list(ex.map(one, range(ids)))
        n = os.path.getsize(d + "/count"); log = open(d + "/log").read() if os.path.exists(d + "/log") else ""
        votes = sorted(str(g[0]) for g in got)
        ok = (want is None or votes == sorted(want)) and (runs is None or n == runs) and all(g[2] in (None, f"id{g[3]}") for g in got) and (code is None or all(g[1] == code for g in got))
        if name.startswith("disagree"):
            ok = ok and "DISAGREE" in log
        print("ok  " if ok else "BAD ", name, votes, "runs", n); return ok


def set_(k, v): return lambda i, t: t.update({k: v}) if i else None
def voice(same):
    def f(i, t):
        d = os.path.dirname(t["opening"]) + "/cas"; os.mkdir(d); t["cas_dir"] = d
        open(f"{d}/voice", "wb").write(b"v" if same or not i else b"w")
    return f
def write(name): return lambda i, t: open(t[name], "wb").write(b"other") if i else None


R = [case("one run for four identities", "PASS", want=["PASS"] * 4, runs=1, code=0),
     case("a failure is confirmed once, then shared", "FAIL:steps", want=["FAIL"] * 4, runs=2, code=1),
     case("disagree: a single wrong run convicts nobody", "FAIL:steps,PASS", ids=1, want=["VERIFIER_FAIL"], runs=2, code=1),
     case("disagree: the next run settles it", "FAIL:steps,PASS,PASS", want=["VERIFIER_FAIL"] + ["PASS"] * 3, runs=3),
     case("disagree: one lucky run does not clear a failure", "FAIL:steps,PASS,FAIL:steps,FAIL:steps", want=["VERIFIER_FAIL"] * 2 + ["FAIL"] * 2, runs=4),
     case("no verdict after a failure is no vote", "FAIL:steps,ABSTAIN:encoding_env,FAIL:steps", ids=2, want=["VERIFIER_FAIL", "FAIL"], runs=3),
     case("a second run killed at the deadline is made up for", "FAIL:steps,HANG,FAIL:steps", ids=2, want=["None", "FAIL"], runs=3, kill=5),
     case("disagree: another kind of failure", "FAIL:steps,FAIL:frames", ids=1, want=["VERIFIER_FAIL"], runs=2),
     case("an abstention is not shared", "ABSTAIN:encoding_env", ids=2, want=["ABSTAIN"] * 2, runs=2, code=1),
     case("a failure of the host is not shared", "VERIFIER_FAIL:verifier", ids=2, want=["VERIFIER_FAIL"] * 2, runs=2),
     case("a wrong environment passes through", "ENV", ids=2, want=["None"] * 2, runs=2, code=2),
     case("other steps are another order", "PASS", ids=2, runs=2, change=set_("steps", [1, 3])),
     case("another root is another order", "PASS", ids=2, runs=2, change=set_("root", "ab")),
     case("other delivered bytes are another order", "PASS", ids=2, runs=2, change=write("delivered")),
     case("other opening bytes are another order", "PASS", ids=2, runs=2, change=write("opening")),
     case("one cloned voice, one run", "PASS", want=["PASS"] * 4, runs=1, change=voice(True)),
     case("another cloned voice is another order", "PASS", ids=2, runs=2, change=voice(False)),
     case("waiting ends before the deadline", "PASS", ids=2, want=["PASS", "VERIFIER_FAIL"], runs=1, slow="4", deadline=6)]
print("PASSED" if all(R) else "FAILED", sum(R), "of", len(R)); sys.exit(not all(R))
