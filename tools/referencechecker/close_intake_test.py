#!/usr/bin/env python3
"""Runs close_intake.py against fake gateways. usage: python3 close_intake_test.py"""
import hashlib, http.server, json, os, ssl, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
bad = []


def check(name, ok, more=""):
    print("ok  " if ok else "BAD ", name, "" if ok else more, flush=True)
    if not ok:
        bad.append(name)


def serve(answer, cert=None):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            code, body = answer(self.path); raw = json.dumps(body).encode()
            self.send_response(code); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)

        def log_message(self, *_):
            pass
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    if cert:
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(*cert); s.socket = c.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return f"{'https' if cert else 'http'}://127.0.0.1:{s.server_port}"


def chain(*rows):
    return serve(lambda p: (200, {"builders": [dict(builder_address=a, current_service_key_status="SERVICE_KEY_STATUS_" + s) for a, s in rows]}) if p == "/TrueOpen/hub/v1/builders" else (404, {}))


with tempfile.TemporaryDirectory() as d:
    def gateway(name, kind="works", cert=None, reports=None):
        """works: the command closes it. deaf: the command exits 0 and nothing happens until the file `heard` exists.
        failing: the command fails and the gateway is closed all the same. mute: the statistics lack the field."""
        flag, heard, tries = f"{d}/{name}.closed", f"{d}/{name}.heard", f"{d}/{name}.tries"
        script = {"deaf": f"[ -e {heard} ] && touch {flag}; exit 0", "failing": f"touch {flag}; echo no permission >&2; exit 1"}.get(kind, f"touch {flag}")
        stats = serve(lambda p: (200, {"builder_address": reports or name, "capacity": {} if kind == "mute" else {"accepting_orders": not os.path.exists(flag)}}) if p == "/v1/dispatch/stats" else (404, {}), cert)
        return dict(address=name, stats=stats + "/v1/dispatch/stats", close=["/bin/sh", "-c", f"echo x >> {tries}; {script}"])

    def closed(name): return os.path.exists(f"{d}/{name}.closed")

    class Run:
        n = 0

        def __init__(self, gateways, *args, rest=None, slow=0):
            Run.n += 1; self.got = f"{d}/got{Run.n}"; cfg = f"{d}/config{Run.n}"; hook = f"{d}/hook{Run.n}"
            json.dump(dict(gateways=gateways, rest=rest or chain(*[(g["address"], "ACTIVE") for g in gateways])), open(cfg, "w")); open(self.got, "w").close()
            open(hook, "w").write(f"#!/bin/sh\nsleep {slow}\ncat >> {self.got}\n"); os.chmod(hook, 0o700)
            self.p = subprocess.Popen([sys.executable, HERE + "/close_intake.py", "--config", cfg, "--exec", hook, "--confirm-s", "1", "--retry-s", "0.2", "--remind-s", "2", *args],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

        def alert(self, kind, open_=True): self.p.stdin.write(json.dumps(dict(alert=kind, open=open_)) + "\n"); self.p.stdin.flush()
        def rows(self, kind): return [r for r in map(json.loads, open(self.got).read().splitlines()) if r["alert"] == kind]

        def wait(self, kind, n=1):
            until = time.time() + 20
            while time.time() < until and len(self.rows(kind)) < n:
                time.sleep(0.05)
            return self.rows(kind)[n - 1] if len(self.rows(kind)) >= n else {}

        def end(self): self.p.stdin.close(); out = self.p.stdout.read(); return self.p.wait(), out

    r = Run([gateway("a"), gateway("b", "failing")])
    for kind, open_ in (("chain", True), ("health", True), ("slow", True), ("paused", True), ("offline", True), ("down", False)):
        r.alert(kind, open_)
    r.p.stdin.write('{"alert": "beat", "health": 4}\n'); r.p.stdin.write("not json\n[]\n"); r.p.stdin.flush(); time.sleep(1)
    check("no other alert closes anything", not closed("a") and not closed("b") and not r.rows("closing"))
    r.alert("down")
    row = r.wait("closed")
    check("down closes every gateway", row.get("gateways") == ["a", "b"] and closed("a") and closed("b"), row)
    check("every line is passed on", [len(r.rows(k)) for k in ("beat", "offline", "chain")] == [1, 1, 1])
    check("the statistics decide, not the exit status", not r.rows("close_failed"), r.rows("close_failed"))
    check("a failed command is told all the same", [x["gateway"] for x in r.rows("command")] == ["b"], r.rows("command"))
    os.unlink(d + "/a.closed")
    check("a gateway that opens during the outage is named", r.wait("reopened").get("gateway") == "a" and r.wait("reopened", 2).get("gateway") == "a")
    check("and left alone", not closed("a"))
    r.alert("down", False); time.sleep(1.5); n = len(r.rows("reopened")); time.sleep(2.5)
    check("after the outage nobody is told", len(r.rows("reopened")) == n and not closed("a"))
    r.alert("down"); r.wait("closed", 2)
    check("the next outage closes it again", closed("a"))
    code, out = r.end()
    check("the end of the watch is an alert and an error", code == 1 and bool(r.rows("watch_ended")) and '"slow"' in out, (code, out))

    r = Run([gateway("c"), gateway("e", "deaf"), gateway("f", "mute"), gateway("x", reports="c")]); r.alert("down")
    row = r.wait("close_failed", 3); names = {x["gateway"] for x in r.rows("close_failed")[:3]}
    check("deaf, mute and mistaken gateways are named", names == {"e", "f", "x"}, r.rows("close_failed"))
    check("the others are closed meanwhile, and nothing says all are", closed("c") and not r.rows("closed"))
    check("it reminds", bool(r.wait("close_failed", 5)))
    r.alert("down"); time.sleep(0.5)
    check("a second alert starts nothing twice", len(r.rows("closing")) == 1)
    open(d + "/e.heard", "w").close(); until = time.time() + 10
    while not closed("e") and time.time() < until:
        time.sleep(0.05)
    check("the command is repeated until it works", closed("e") and len(open(d + "/e.tries").read().split()) > 1)
    r.alert("down", False); row = r.wait("given_up"); n = len(open(d + "/f.tries").read().split()); time.sleep(3)
    check("no more tries once the references are back", row.get("gateways") == ["f", "x"] and n == len(open(d + "/f.tries").read().split()) and not r.rows("closed"), row)
    r.end()
    r = Run([gateway("j", "deaf")]); r.alert("down"); r.wait("close_failed"); threading.Timer(1, lambda: open(d + "/j.heard", "w").close()).start(); r.end()
    check("at the end of the watch the closing is finished", closed("j") and bool(r.rows("closed")))
    r = Run([gateway("l")], slow=4)
    for kind in ("health", "offline", "down"):
        r.alert(kind)
    time.sleep(2)
    check("a notifier that hangs does not hold up the closing", closed("l") and not r.rows("health"))
    r.end(); check("and still gets every line", [len(r.rows(k)) for k in ("health", "offline", "down", "closed", "watch_ended")] == [1] * 5, open(r.got).read())
    r = Run([gateway("k")]); r.p.stdin.write('{"alert": "beat", "health": 0}\n'); r.p.stdin.flush()
    check("a watch without --health is refused", bool(r.wait("no_health")) and r.p.wait(10) == 1)

    r = Run([gateway("g")], rest=chain(("g", "ACTIVE"), ("new", "ACTIVE"), ("gone", "REVOKED")))
    check("an active gateway missing in the config is named", r.wait("unlisted").get("gateways") == ["new"], r.rows("unlisted"))
    r.alert("down")
    check("and the last line does not say that all are closed", r.wait("closed").get("not_closed") == ["new"], r.rows("closed"))
    r.end()
    r = Run([gateway("i")], "--silent-s", "1"); r.wait("watch_ended")
    check("silence is an alert", bool(r.rows("watch_ended")) and r.p.wait(10) == 1)

    pem, key = d + "/cert.pem", d + "/key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=gw", "-days", "2", "-keyout", key, "-out", pem], check=True, capture_output=True)
    der = subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
    right = dict(gateway("h", cert=(pem, key)), tls_pubkey_hash="0x" + hashlib.sha256(der).hexdigest())
    r = Run([right], "--check"); code, _ = r.end()
    check("the registered key is accepted, --check closes nothing", code == 0 and r.rows("check")[0].get("accepting_orders") is True and not closed("h"), r.rows("check"))
    r = Run([dict(right, tls_pubkey_hash="0x" + "00" * 32)], "--check"); code, _ = r.end()
    check("another key is refused", code == 1 and "another TLS key" in r.rows("check")[0].get("error", ""), r.rows("check"))
    r = Run([{k: v for k, v in right.items() if k != "tls_pubkey_hash"}], "--check"); code, _ = r.end()
    check("an unknown certificate without a hash is refused", code == 1, r.rows("check"))
print("FAILED" if bad else "PASSED"); sys.exit(bool(bad))
