#!/usr/bin/env python3
"""Runs ref_watch.py against a fake chain node. usage: python3 ref_watch_test.py"""
import http.server, json, os, subprocess, sys, tempfile, threading, time
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
TASK, LATE, MODEL = "0x" + "11" * 32, "0x" + "22" * 32, "0x" + "33" * 32
blocks, top, ready, still = {}, [10], [200], [False]     # height -> events; the chain's height; the status of /readyz


class Node(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/readyz":
            return self.reply({}, ready[0])
        if u.path == "/status":
            return self.reply({"result": {"sync_info": {"latest_block_height": str(top[0]), "earliest_block_height": "1"}}})
        events = blocks.get(int(parse_qs(u.query)["height"][0]), [])
        self.reply({"result": {"finalize_block_events": [{"type": "task.v1." + k, "attributes": [{"key": a, "value": json.dumps(v)} for a, v in e.items()]} for k, e in events]}})

    def reply(self, body, code=200):
        raw = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)

    def log_message(self, *_):
        pass


def move():
    while True:
        time.sleep(0.1); top[0] += not still[0]


threading.Thread(target=move, daemon=True).start()
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Node); threading.Thread(target=server.serve_forever, daemon=True).start()
url = f"http://127.0.0.1:{server.server_port}"
with tempfile.TemporaryDirectory() as d:
    hook, log, got = d + "/hook", d + "/checker.log", d + "/got"
    open(hook, "w").write(f"#!/bin/sh\ncat >> {got}\n"); os.chmod(hook, 0o700); open(log, "w").write('{"event": "DISAGREE", "request": "old"}\n'); open(got, "w").close()
    p = subprocess.Popen([sys.executable, HERE + "/ref_watch.py", "--rpc", url, "--health", url + "/readyz", "--checker-log", log, "--exec", hook,
                          "--slow-blocks", "20", "--poll", "0.1", "--stall-s", "1", "--down-s", "2", "--beat-s", "1"], stdout=open(d + "/out", "w"))
    bad, seen = [], [0]

    def expect(name, **want):            # the next lines the hook got hold one that has every wanted field
        until = time.time() + 20
        while time.time() < until:
            for n, row in enumerate(map(json.loads, open(got).read().splitlines())):
                if n >= seen[0] and all(row.get(k) == v for k, v in want.items()):
                    seen[0] = n + 1; print("ok  ", name); return
            time.sleep(0.05)
        print("BAD ", name, open(got).read()); bad.append(name)

    def event(*events):
        blocks[top[0] + 3] = list(events)      # a block the watcher has not read yet

    def none(name, kind, seconds):
        time.sleep(seconds)
        late = [r for r in map(json.loads, open(got).read().splitlines()[seen[0]:]) if r["alert"] == kind]
        print("BAD " if late else "ok  ", name); bad.extend(late)
    verdict = lambda task, c: ("EventTaskAuditConcluded", {"task_id": task, "conclusion": "AUDIT_CONCLUSION_V1_" + c})
    try:
        expect("start", alert="start", waiting=0)
        event(("EventV1MaterialLocked", {"task_id": TASK}))
        expect("nobody answers", alert="offline", open=True, waiting=1)
        event(("EventV1PanelRevealOpened", {"task_id": TASK}), verdict(TASK, "PASS"))
        expect("an answer closes it", alert="offline", open=False)
        event(verdict(LATE, "UNVERIFIED_TIMEOUT"))
        expect("closed without a verdict", alert="unverified", count=1, items=["22" * 32])
        event(verdict(LATE, "HARD_REJECT"))
        expect("judged wrong", alert="reject", count=1)
        event(("EventModelEnvDispatchPaused", {"model_id": MODEL}))
        expect("intake paused", alert="paused", open=True, model="33" * 32)
        event(("EventModelEnvDispatchResumed", {"model_id": MODEL}))
        expect("intake resumed", alert="paused", open=False)
        ready[0] = 503
        expect("no node is ready", alert="health", open=True)
        for _ in range(4):
            event(verdict(LATE, "PASS")); none("not down while orders get verdicts", "down", 0.8)
        expect("down without them", alert="down", open=True)
        ready[0] = 200
        expect("ready again", alert="health", open=False)
        expect("no longer down", alert="down", open=False)
        for event_, kind in (("DISAGREE", "disagree"), ("FRESH_FAILED", "fresh_failed"), ("FAIL_WITHHELD", "fail_withheld")):
            open(log, "a").write((json.dumps({"event": event_, "request": "new"}) + "\n") * 3)
            expect(event_ + " in the log, old lines are not repeated", alert=kind, count=1, items=["new"])
        open(log, "w").write('{"event": "DISAGREE", "request": "r"}\n')
        expect("the log was rotated", alert="disagree", count=1, items=["r"])
        open(log, "a").write('{"event": "DISAGREE", "request": "r"}\n')
        none("an order is told once", "disagree", 0.5)
        still[0] = True
        expect("the chain stands still", alert="chain", open=True)
        ready[0] = 503
        expect("no node is ready during that", alert="health", open=True)
        none("without the chain nothing is called down", "down", 3)
        beats = open(d + "/out").read().count('"beat"')
        print("ok  " if beats > 5 else "BAD ", "it beats"); bad.extend([] if beats > 5 else ["beat"])
    finally:
        p.kill(); p.wait()
print("FAILED" if bad else "PASSED"); sys.exit(bool(bad))
