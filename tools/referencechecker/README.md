# Tools for a host with several reference Checkers

Python 3.10 or later, standard library only. Tests: `go test ./tools/referencechecker/`.

## shared_checker.py

Several Checker identities on one host each run cortexd and get the same order. This wrapper stands in for the step checker
and runs the recompute once for all of them. The identities still vote one by one, but **their votes are one recompute, not
several independent ones**. Use it only for identities of one operator, never to stand in for independent Checkers.

    # cortexd configuration, the same for every identity
    program: python3
    args: [".../shared_checker.py", "--dir", "/var/lib/refcheck", "--fresh", "/opt/refcheck/fresh.sh",
           "--log", "/var/log/refcheck.jsonl", "--", PROGRAM, ARGS...]

What an identity votes:

| runs of one order | vote |
|---|---|
| first run passes | PASS |
| first run fails, the second fails with the same kind and the same steps | FAIL, or none without `--fail on` |
| the two differ | none; `DISAGREE` in the log; the next try goes on until two runs in a row agree |
| the checker abstains, reports a failure of its host or a wrong environment | passed through, for this identity only |
| the output is not understood | none |

**`--fresh` decides what the second run is worth.** A checker that uses a resident server (ComfyUI, a speech service) may get
the first run's text encoding or weights back from its memory, and an error kept there would confirm itself. The program must
end what the first run left and exit 0 only when the server answers again. For the video checker, which takes a host lock:

    #!/bin/sh
    exec flock /dev/shm/ivcw-verify.lock sh -c 'systemctl restart comfyui &&
      curl -fsS -o /dev/null --retry 60 --retry-delay 2 --retry-all-errors http://127.0.0.1:8188/system_stats'

A service that keeps results itself must be restarted or cleared here too. Before use, make one text encoding wrong on the
real server and see that the log says `DISAGREE`.

- The command after `--` and every `--env` must be the same for all identities, down to the last path. One that names a file or
  directory of its own shares nothing, and the card does the work once per identity. Check it in the log: each order has one
  `own` and a `shared` for every other identity.
- All identities must run as one system user: the directory and its lock files are readable by their owner only.
- A failed order takes two runs and one `--fresh`. If the second run is cut off, the next try needs only that one.
- cortexd tries again a few blocks after an attempt without a vote. If no two runs agree before the chain's deadlines, the
  order ends as the chain ends any order nobody could check.
- Two runs on one card do not find a card that is wrong every time. Look at the card before trusting a series of FAILs.
- After a repair of the card or its software, stop the identities and empty `--dir`: results are kept for two days.

## ref_watch.py

Follows a chain node and prints one JSON line per alert (list: `--help`). Read-only. Run it on another host than the
Checkers, and a second copy with `--checker-log` on theirs: that log is a local file. `--exec PROGRAM` hands every line to a program on its standard input.

## close_intake.py

Makes every gateway of the operator stop taking new orders when no reference Checker is left, so that no order is taken that
nobody can check. It only closes. **Opening again is done by hand**, after the references answer again.

    set -o pipefail
    ref_watch.py --rpc URL --health URL URL URL URL | close_intake.py --config gateways.json --exec /opt/refcheck/notify.sh

`--exec` gets the lines of both programs, so give `ref_watch.py` none here. It acts on the alert `down` alone: for two minutes no `--health` address (one `/readyz` per identity) answered and no order
got a verdict, while the chain moved on. A watcher that is cut off itself closes nothing. `offline` is for people: references
that are up and give no verdict cause it, but so can a single order that cannot be checked.

    {"rest": "http://127.0.0.1:1317",
     "gateways": [
       {"address": "ADDRESS1", "stats": "https://HOST1:PORT/v1/dispatch/stats", "tls_pubkey_hash": "0x...",
        "close": ["gcloud", "compute", "instances", "add-metadata", "VM", "--project=P", "--zone=Z", "--metadata=trueopen-intake=closed"]},
       {"address": "ADDRESS2", "stats": "https://HOST2:PORT/v1/dispatch/stats", "tls_pubkey_hash": "0x...",
        "close": ["ssh", "-o", "BatchMode=yes", "HOST2", "nexus", "--config", "FILE", "drain", "begin"]}]}

- The first form is for a gateway on a confidential VM, the second for one on an ordinary machine. To open:
  `trueopen-intake=open`, `drain end`.
- One open gateway is enough for the API to go on offering the models, so `close_failed` names it and is repeated until its
  own statistics say that it is closed.
- All models of a gateway close together. Accepted orders are finished.
- Maintenance of the references that takes more than two minutes closes the gateways too. Stop the pair first.
- The first form needs `compute.instances.get` and `compute.instances.setMetadata`. Grant them on the gateway instances, not
  on the project. They also allow changing the other attributes of those instances, so protect the watching host accordingly.

Required before use:

1. Run the pair under a service manager that restarts it, and that ends `ref_watch.py` when `close_intake.py` has ended.
2. Let `--exec` send the alerts to people. `offline`, `chain` and `health` close nothing and are the only sign that references
   which are up judge no orders.
3. Let it send the `beat` lines (one a minute) to another host that raises the alarm when they stop. If the watching host dies,
   nothing on it can say so.
4. Run `close_intake.py --config gateways.json --check`, and again after each change of the gateways.

## Before the first use

Until all four are done no FAIL may be given and the intake must not be closed by itself: leave out `--fail on` for **every**
identity (an order that fails then gets no vote) and do not start `close_intake.py`. Keep that time short: such an order ends
as one nobody could check, and its GPU node is paid. The switch covers what goes through this wrapper; it does not cover
verdicts that cortexd gives without a checker.

- [ ] On the real video server, make one text encoding wrong once: the log says `DISAGREE` and there is no FAIL.
- [ ] Take all references down with the real gateways behind it: every gateway closes, the API stops offering the models, and
      opening by hand works.
- [ ] The notification and the alarm for missing beats have each reached a person once.
- [ ] Load test: many failing orders in a row together with good ones. Each failing order takes two runs and a restart of the
      server; the good ones must still be judged in time. Set `--run-s` from it.

The first and the last need `--fail on` and the real `--fresh`: do them away from the chain in use, and empty `--dir` after.
When all four are done, add `"--fail", "on"` before `"--log"` for every identity.
