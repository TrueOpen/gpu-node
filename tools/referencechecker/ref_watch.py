#!/usr/bin/env python3
"""Watches the reference Checkers of a chain and prints one JSON line per alert. Read-only; run it on another host than theirs.

  ref_watch.py --rpc http://127.0.0.1:26657 [--health URL ...] [--checker-log FILE] [--exec PROGRAM]
               [--slow-blocks 400] [--lookback 5200] [--poll 5] [--down-s 120] [--beat-s 60] [--once]

STATE alerts open once and close once ("open": true / false):
  chain       the node cannot be read, or its height stands still
  offline     orders wait longer than --slow-blocks and no panel finished in that time: no reference answers, or
              the few orders there are cannot be checked. An order can be made so, hence nothing should act on this by itself
  slow        orders wait longer than --slow-blocks, others still finish: behind, or some references are down
  health      a --health URL (cortexd /readyz) does not answer 200
  down        for --down-s no --health URL answered 200 and no order got a verdict, while the chain moved on
  paused      the chain refuses new orders of a model for want of references
EVENT alerts are counted per poll; what happened while this program was down is not reported:
  unverified  an audited order closed without a verdict; the GPU node was paid unchecked
  reject      an order was judged wrong. With one machine behind every seat, look at the card before the GPU node
  verdict     grey, or the material was missing
  missed      a reference did not vote in time and a backup was called, or a fault was booked
  handover    an order left its panel for the reference group
  disagree    two runs of one order differed on the card (from the log of shared_checker.py, a local file: run
              a second copy with --checker-log on the host of the Checkers)
  fresh_failed  a failed order had no second run because --fresh failed: no FAIL can be given until that is repaired
  fail_withheld  an order failed twice and got no vote, because shared_checker.py runs without --fail on
`beat` comes every --beat-s, on standard output only: a reader that misses it knows that this program is gone.
--exec gets each line on stdin, e.g. a script that posts it to a chat. close_intake.py reads the output through a pipe."""
import argparse, base64, collections, json, subprocess, sys, time, urllib.request

P = argparse.ArgumentParser(); A = P.add_argument
A("--rpc", required=True); A("--health", nargs="*", default=[]); A("--checker-log"); A("--exec"); A("--once", action="store_true")
A("--slow-blocks", type=int, default=400); A("--lookback", type=int, default=5200); A("--poll", type=float, default=5); A("--stall-s", type=float, default=60); A("--down-s", type=float, default=120)
A("--beat-s", type=float, default=60)
O = P.parse_args()
if O.stall_s >= O.down_s:
    sys.exit("--stall-s must be below --down-s: a host that is cut off has to notice the chain first")


def get(path):
    r = json.load(urllib.request.urlopen(O.rpc + path, timeout=10))
    if "result" not in r:
        raise ValueError(str(r.get("error"))[:200])
    return r["result"]


def hexid(s):
    return s.removeprefix("0x").lower() if len(s) in (64, 66) else base64.b64decode(s).hex()


opened, waiting, paused = {}, {}, {}     # alert key -> since; task -> height its material was locked; model -> height
done, last_finish, last_move, log_at = None, 0, time.time(), None
told = set()                             # (alert, order) from the checker log, each told once
all_down, beat = None, 0                 # since when no --health URL answers; the last beat


def say(kind, **more):
    line = json.dumps(dict(t=time.strftime("%FT%TZ", time.gmtime()), alert=kind, height=done, **more))
    print(line, flush=True)
    if O.exec:
        try:
            subprocess.run([O.exec], input=line + "\n", text=True, timeout=30)
        except Exception as e:           # a dead chat hook must not stop the watch
            print("exec failed:", e, file=sys.stderr, flush=True)


def state(kind, on, key="", **more):
    k = (kind, key)
    if on and k not in opened:
        opened[k] = time.time(); say(kind, open=True, **more)
    elif not on and k in opened:
        say(kind, open=False, seconds=round(time.time() - opened.pop(k)), **more)


def block(h, live, count):
    global last_finish
    r = get(f"/block_results?height={h}")
    for e in (r.get("finalize_block_events") or []) + [e for t in r.get("txs_results") or [] for e in t.get("events") or []]:
        k = e["type"].split(".")[-1]
        a = {x["key"]: (x.get("value") or "").strip('"') for x in e["attributes"]}
        task = hexid(a["task_id"]) if a.get("task_id") else None
        if k == "EventV1MaterialLocked":
            waiting[task] = h
        elif k == "EventTaskAuditConcluded":
            waiting.pop(task, None)
            c = a.get("conclusion", "").replace("AUDIT_CONCLUSION_V1_", "")
            if c == "UNVERIFIED_TIMEOUT":
                count["unverified"].append(task)
            elif c == "HARD_REJECT":
                last_finish = h; count["reject"].append(task)
            elif c == "PASS":
                last_finish = h
            elif c != "UNSELECTED_PASS":         # an opened reveal is no sign of life: it also comes when nobody voted
                count["verdict"].append(c + " " + task)
        elif k in ("EventV1PanelBackupActivated", "EventV1VerifierFault"):
            count["missed"].append(k[7:] + " " + a.get("verifier", ""))
        elif k == "EventV1ReferenceArbRequested":
            count["handover"].append(a.get("reason", "").replace("REFERENCE_ARB_REASON_V1_", ""))
        elif k in ("EventModelEnvDispatchPaused", "EventModelEnvDispatchResumed"):
            m = hexid(a["model_id"])
            paused.pop(m, None) if k.endswith("Resumed") else paused.update({m: h})
            if live:
                state("paused", m in paused, m, model=m)


def pulse():
    global beat
    if time.time() - beat >= O.beat_s:
        beat = time.time()
        print(json.dumps(dict(t=time.strftime("%FT%TZ", time.gmtime()), alert="beat", height=done, health=len(O.health))), flush=True)


def poll():
    global done, last_move, log_at, all_down
    finish = last_finish
    count = collections.defaultdict(list)
    try:
        s = get("/status")["sync_info"]
        top = int(s["latest_block_height"])      # its results are stored only with the next block
        first = done is None
        if first:
            done = max(int(s.get("earliest_block_height") or 1), top - O.lookback) - 1
        before, last = done, top - 1
        for h in range(done + 1, last + 1):
            block(h, not first, count); done = h
            pulse()                              # the first poll reads thousands of blocks
        if done > before:
            last_move = time.time()
        state("chain", time.time() - last_move > O.stall_s, reason="height stands still")
        if first:                                # history only fills the tables
            count.clear()
            for m in paused:
                state("paused", True, m, model=m)
            say("start", waiting=len(waiting))
    except Exception as e:
        if done is None and O.once:
            raise
        state("chain", time.time() - last_move > O.stall_s, reason=f"{type(e).__name__} {e}"[:200])
    if done is not None:
        late = [t for t, h in waiting.items() if done - h > O.slow_blocks]
        dead = bool(late) and done - last_finish > O.slow_blocks
        age = done - min(waiting.values(), default=done)
        state("offline", dead, waiting=len(waiting), late=len(late), oldest_blocks=age)
        state("slow", bool(late) and not dead, waiting=len(waiting), late=len(late), oldest_blocks=age)
    up = 0
    for u in O.health:
        try:
            ok = urllib.request.urlopen(u, timeout=5).status == 200
        except Exception:
            ok = False
        up += ok
        state("health", not ok, u, url=u)
    # without the chain it may be this host that is cut off; with a verdict it is only the way from here to them
    if up or ("chain", "") in opened or last_finish > finish:
        all_down = None
    elif O.health:
        all_down = all_down or time.time()
    if up or all_down or last_finish > finish:
        state("down", bool(all_down) and time.time() - all_down >= O.down_s, urls=len(O.health))
    if O.checker_log:
        try:
            with open(O.checker_log) as f:
                end = f.seek(0, 2)
                f.seek(end if log_at is None else log_at if log_at <= end else 0)     # shorter than before: a new file
                for line in iter(f.readline, ""):
                    for word, kind in (('"DISAGREE"', "disagree"), ('"FRESH_FAILED"', "fresh_failed"), ('"FAIL_WITHHELD"', "fail_withheld")):
                        if word in line and (key := (kind, json.loads(line).get("request"))) not in told:
                            told.add(key); count[kind].append(key[1])     # the same order is tried again every few blocks
                log_at = f.tell()
        except FileNotFoundError:
            log_at = 0
    for kind, items in count.items():
        if items:
            say(kind, count=len(items), items=items[:5])


while True:
    poll()
    pulse()
    if O.once:
        break
    time.sleep(O.poll)
