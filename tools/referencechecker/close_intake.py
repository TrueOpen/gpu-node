#!/usr/bin/env python3
"""Makes every gateway stop taking new orders when no reference Checker is left. Opening them again is done by hand.

  ref_watch.py --rpc URL --health URL... | close_intake.py --config FILE [--exec PROGRAM]
  close_intake.py --config FILE --check        reads every gateway and closes nothing

It acts on the alert `down` when it opens, on no other.
The config:
  {"rest": "http://127.0.0.1:1317",
   "gateways": [{"address": "...", "stats": "https://HOST:PORT/v1/dispatch/stats", "tls_pubkey_hash": "0x...", "close": ["PROGRAM", "ARG"]}]}
- "close" is the command that closes this gateway. A gateway counts as closed once its own statistics, under its own
  address, say "accepting_orders": false, which is also what the API reads. Until then the command is repeated.
- "tls_pubkey_hash" is the hash the gateway registered on the chain. Without it the certificate must be a trusted one.
- "rest" is a chain REST endpoint. Gateways that are active on the chain and not in the config are alerted.
Every line read is printed, then own lines:
  closing       it starts
  close_failed  a gateway still takes orders or cannot be read; repeated
  command       a close command failed although its gateway is closed: it may not work the next time
  closed        every gateway of the config is closed
  given_up      the references answered again before every gateway was closed: no more tries
  reopened      a gateway takes orders again while the references are still down; repeated, and left to people
  unlisted      see "rest"; looked up at the start, when closing and every hour
  watch_ended   ref_watch.py ended or was silent for --silent-s
--exec gets every line on stdin, those of ref_watch.py too, so give ref_watch.py no --exec of its own. Send the beats to another host that raises the alarm
when they stop: nothing on this one can tell that it died."""
import argparse, base64, hashlib, http.client, json, os, queue, re, ssl, subprocess, sys, threading, time, urllib.request
from urllib.parse import urlparse

P = argparse.ArgumentParser(); A = P.add_argument
A("--config", required=True); A("--exec"); A("--check", action="store_true")
A("--confirm-s", type=float, default=30); A("--retry-s", type=float, default=20); A("--remind-s", type=float, default=300)
A("--silent-s", type=float, default=300)
O = P.parse_args()
C = json.load(open(O.config)); G = C["gateways"]
if not G or not C["rest"] or any(not (g["address"] and g["stats"] and isinstance(g["close"], list) and g["close"]) for g in G):
    sys.exit("rest is needed, and at least one gateway, each with address, stats and close")
for g in G:
    if urlparse(g["stats"]).scheme != "https" and urlparse(g["stats"]).hostname not in ("127.0.0.1", "localhost", "::1"):
        sys.exit("http only on this host: " + g["stats"])
    if not re.fullmatch("0x[0-9a-fA-F]{64}", g.get("tls_pubkey_hash", "0x" + "0" * 64)):
        sys.exit("tls_pubkey_hash must be 0x and 64 hex digits")
if len({g["address"] for g in G}) < len(G) or len({g["stats"] for g in G}) < len(G):
    sys.exit("two gateways have the same address or the same stats")
out = threading.Lock()
down, outage, ended = False, 0, False
notes = queue.Queue()


def say(kind, **more):
    line = json.dumps(dict(t=time.strftime("%FT%TZ", time.gmtime()), alert=kind, **more))
    with out:
        print(line, flush=True)
    hook(line)


def hook(line):
    if O.exec:
        notes.put(line)


def notify():
    """In a thread of its own: a notifier that hangs must not hold up the closing."""
    while (line := notes.get()) is not None:
        try:
            subprocess.run([O.exec], input=line + "\n", text=True, timeout=30, stdout=subprocess.DEVNULL)
        except Exception as e:
            print("exec failed:", e, file=sys.stderr, flush=True)


def leave(code):
    notes.put(None); notifier.join(60)               # the last notes, but not for ever
    sys.stdout.flush()
    os._exit(code)


def accepting(g):
    """What the gateway itself reports. Raises when it cannot be read or does not say."""
    u, pin = urlparse(g["stats"]), g.get("tls_pubkey_hash")
    if u.scheme == "https":
        ctx = ssl.create_default_context()
        if pin:
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE     # the pin below takes their place
        c = http.client.HTTPSConnection(u.hostname, u.port, timeout=10, context=ctx)
    else:
        c = http.client.HTTPConnection(u.hostname, u.port, timeout=10)
    try:
        c.connect()
        if pin:
            pem = ssl.DER_cert_to_PEM_cert(c.sock.getpeercert(True)).encode()
            key = subprocess.run(["openssl", "x509", "-noout", "-pubkey"], input=pem, capture_output=True, check=True).stdout
            der = base64.b64decode(b"".join(key.splitlines()[1:-1]))
            if "0x" + hashlib.sha256(der).hexdigest() != pin.lower():
                raise ValueError("another TLS key than the configured one")
        c.request("GET", u.path)
        r = c.getresponse(); body = r.read()
        if r.status != 200:
            raise ValueError(f"HTTP {r.status}")
        body = json.loads(body)
        if body.get("builder_address") != g["address"]:
            raise ValueError(f"these are the statistics of {body.get('builder_address')}")
        v = (body.get("capacity") or {}).get("accepting_orders")
        if not isinstance(v, bool):
            raise ValueError("the statistics do not say whether orders are taken")
        return v
    finally:
        c.close()


def unlisted():
    """The gateways of the chain this program cannot close, or None when the chain cannot be read."""
    try:
        rows = json.load(urllib.request.urlopen(C["rest"].rstrip("/") + "/TrueOpen/hub/v1/builders", timeout=10))["builders"]
        more = {b["builder_address"] for b in rows if b.get("current_service_key_status") == "SERVICE_KEY_STATUS_ACTIVE"} - {g["address"] for g in G}
        if more:
            say("unlisted", gateways=sorted(more), note="active on the chain and not in the config: this program cannot close them")
        return sorted(more)
    except Exception as e:
        say("unlisted", error=f"{type(e).__name__} {e}"[:200], note="the gateways of the chain could not be read")


def close(g, mine, done):
    began, told = time.time(), 0
    while down and mine == outage:               # a newer outage has threads of its own
        why = ""
        try:
            p = subprocess.run(g["close"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
            if p.returncode:
                why = f"exit {p.returncode}: {(p.stderr or p.stdout).strip()[-200:]}; "
        except Exception as e:
            why = f"{type(e).__name__}; "
        until = time.time() + O.confirm_s
        while True:
            try:
                if not accepting(g):
                    if why:
                        say("command", gateway=g["address"], reason=why, note="the gateway is closed, but not surely by this command")
                    done.append(g["address"])
                    return
                state = "it still takes orders"
            except Exception as e:
                state = f"not readable: {type(e).__name__} {e}"[:200]
            if time.time() > until:
                break
            time.sleep(1)
        if not told or time.time() - told >= O.remind_s:
            told = time.time()
            say("close_failed", gateway=g["address"], seconds=round(told - began), reason=why + state, note="CLOSE IT BY HAND: while one gateway takes orders the API offers the models")
        time.sleep(O.retry_s)


def close_all(mine):
    done = []
    say("closing", gateways=[g["address"] for g in G])
    each = [threading.Thread(target=close, args=(g, mine, done), daemon=True) for g in G]
    for t in each:
        t.start()
    more = unlisted()
    for t in each:
        t.join()
    if mine != outage:
        return
    if len(done) < len(G):
        say("given_up", gateways=sorted({g["address"] for g in G} - set(done)), note="the references answer again; these gateways were not seen closed, look at them")
        return
    say("closed", gateways=[g["address"] for g in G], not_closed=more if more else [] if more == [] else "unknown",
        note="open every gateway by hand when the references answer again")
    told = {}
    while down and not ended and mine == outage:                # a drain can end by itself, a machine can restart, somebody can be too early
        for g in G:
            try:
                if accepting(g) and time.time() - told.get(g["address"], 0) >= O.remind_s:
                    told[g["address"]] = time.time()
                    say("reopened", gateway=g["address"], note="it takes orders and no reference answers; close it by hand, or let it be")
            except Exception:
                pass                             # nobody can order from a gateway that cannot be read
        time.sleep(min(O.confirm_s, 30))


notifier = threading.Thread(target=notify, daemon=True); notifier.start()
if O.check:
    bad = False
    for g in G:
        try:
            say("check", gateway=g["address"], accepting_orders=accepting(g))
        except Exception as e:
            bad = True; say("check", gateway=g["address"], error=f"{type(e).__name__} {e}"[:200])
    leave(int(unlisted() != [] or bad))
lines = queue.Queue()
threading.Thread(target=lambda: ([lines.put(x) for x in sys.stdin], lines.put(None)), daemon=True).start()
running, looked = None, 0
while True:
    if time.time() - looked >= 3600:
        looked = time.time(); threading.Thread(target=unlisted, daemon=True).start()
    try:
        line = lines.get(timeout=O.silent_s)
    except queue.Empty:
        line = None
    if line is None:
        break
    with out:
        print(line, end="", flush=True)
    try:
        row = json.loads(line); kind = row.get("alert")
    except (ValueError, AttributeError):
        continue
    if kind:
        hook(line.strip())
    if kind == "beat" and not row.get("health"):
        say("no_health", note="ref_watch.py runs without --health, so nothing would ever be closed"); leave(1)
    if kind == "down":
        was, down = down, row.get("open") is True
        if down and not was:
            outage += 1
            running = threading.Thread(target=close_all, args=(outage,), daemon=True); running.start()
say("watch_ended", note="nothing watches the references")
ended = True                                     # what is being closed is finished first
if running:
    running.join(120)
leave(1)
