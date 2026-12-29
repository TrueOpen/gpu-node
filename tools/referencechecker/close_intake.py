#!/usr/bin/env python3
"""Makes every gateway stop taking new orders when no reference Checker is left. Opening them again is done by hand.

  ref_watch.py --rpc URL --health URL... | close_intake.py --config FILE [--exec PROGRAM]
  close_intake.py --config FILE --check        reads every gateway and closes nothing

It acts on the alerts `down` and `offline` when they open, on no other: a chain node that cannot be read closes nothing.
The config:
  {"rest": "http://127.0.0.1:1317",
   "gateways": [{"address": "...", "stats": "https://HOST:PORT/v1/dispatch/stats", "tls_pubkey_hash": "0x...", "close": ["PROGRAM", "ARG"]}]}
- "close" is the command that closes this gateway. Its exit status decides nothing. A gateway counts as closed once its own
  statistics say "accepting_orders": false, which is also what the API reads. Until then the command is repeated.
- "tls_pubkey_hash" is the hash the gateway registered on the chain. Without it the certificate must be a trusted one.
- "rest" is a chain REST endpoint. Gateways that are active on the chain and not in the config are alerted.
Every line read is printed, then own lines: closing, close_failed (repeated), closed, unlisted, check.
Accepted orders go on. A gateway that is closed by hand while this runs stays closed; nothing here ever opens one."""
import argparse, hashlib, http.client, json, ssl, subprocess, sys, threading, time, urllib.request
from urllib.parse import urlparse

P = argparse.ArgumentParser(); A = P.add_argument
A("--config", required=True); A("--exec"); A("--check", action="store_true")
A("--confirm-s", type=float, default=30); A("--retry-s", type=float, default=20); A("--remind-s", type=float, default=300)
O = P.parse_args()
C = json.load(open(O.config)); G = C["gateways"]
if not G or any(not (g["address"] and g["stats"] and isinstance(g["close"], list) and g["close"]) for g in G):
    sys.exit("every gateway needs address, stats and close, and there must be one")
out = threading.Lock()


def say(kind, **more):
    line = json.dumps(dict(t=time.strftime("%FT%TZ", time.gmtime()), alert=kind, **more))
    with out:
        print(line, flush=True)
    if O.exec:
        try:
            subprocess.run([O.exec], input=line + "\n", text=True, timeout=30, stdout=subprocess.DEVNULL)
        except Exception as e:
            print("exec failed:", e, file=sys.stderr, flush=True)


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
            der = ssl.base64.b64decode(b"".join(key.splitlines()[1:-1]))
            if "0x" + hashlib.sha256(der).hexdigest() != pin.lower():
                raise ValueError("another TLS key than the configured one")
        c.request("GET", u.path)
        r = c.getresponse(); body = r.read()
        if r.status != 200:
            raise ValueError(f"HTTP {r.status}")
        v = (json.loads(body).get("capacity") or {}).get("accepting_orders")
        if not isinstance(v, bool):
            raise ValueError("the statistics do not say whether orders are taken")
        return v
    finally:
        c.close()


def unlisted():
    if not C.get("rest"):
        return
    try:
        rows = json.load(urllib.request.urlopen(C["rest"].rstrip("/") + "/TrueOpen/hub/v1/builders", timeout=10))["builders"]
        more = {b["builder_address"] for b in rows if b.get("current_service_key_status") == "SERVICE_KEY_STATUS_ACTIVE"} - {g["address"] for g in G}
        if more:
            say("unlisted", gateways=sorted(more), note="active on the chain and not in the config: this program cannot close them")
    except Exception as e:
        say("unlisted", error=f"{type(e).__name__} {e}"[:200], note="the gateways of the chain could not be read")


def close(g):
    began, told = time.time(), 0
    while True:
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


def close_all(cause):
    say("closing", cause=cause, gateways=[g["address"] for g in G])
    each = [threading.Thread(target=close, args=(g,), daemon=True) for g in G]
    for t in each:
        t.start()
    unlisted()
    for t in each:
        t.join()
    say("closed", cause=cause, gateways=[g["address"] for g in G], note="new orders are refused; open every gateway by hand when the references answer again")


if O.check:
    bad = False
    for g in G:
        try:
            say("check", gateway=g["address"], accepting_orders=accepting(g))
        except Exception as e:
            bad = True; say("check", gateway=g["address"], error=f"{type(e).__name__} {e}"[:200])
    unlisted()
    sys.exit(bad)
unlisted()
running = None
for line in sys.stdin:
    with out:
        print(line, end="", flush=True)
    try:
        row = json.loads(line)
        act = row.get("alert") in ("down", "offline") and row.get("open") is True
    except (ValueError, AttributeError):
        continue
    if act and not (running and running.is_alive()):
        running = threading.Thread(target=close_all, args=(row["alert"],), daemon=True); running.start()
say("watch_ended", note="ref_watch.py ended: nothing watches the references")
sys.exit(1)
