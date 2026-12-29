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
| first run fails, the second fails with the same kind and the same steps | FAIL |
| the two differ | none; `DISAGREE` in the log; the next try goes on until two runs in a row agree |
| the checker abstains, reports a failure of its host or a wrong environment | passed through, for this identity only |

**`--fresh` decides what the second run is worth.** A checker that uses a resident server (ComfyUI, a speech service) may get
the first run's text encoding or weights back from its memory, and an error kept there would confirm itself. The program must
end what the first run left and exit 0 only when the server answers again. For the video checker, which takes a host lock:

    #!/bin/sh
    exec flock /dev/shm/ivcw-verify.lock sh -c 'systemctl restart comfyui &&
      curl -fsS -o /dev/null --retry 60 --retry-delay 2 --retry-all-errors http://127.0.0.1:8188/system_stats'

A service that keeps results itself must be restarted or cleared here too. Before use, make one text encoding wrong on the
real server and see that the log says `DISAGREE`.

- All identities must run as one system user: the directory and its lock files are readable by their owner only.
- A failed order takes two runs and one `--fresh`. If the second run is cut off, the next try needs only that one.
- cortexd tries again a few blocks after an attempt without a vote. If no two runs agree before the chain's deadlines, the
  order ends as the chain ends any order nobody could check.
- Two runs on one card do not find a card that is wrong every time. Look at the card before trusting a series of FAILs.
- After a repair of the card or its software, stop the identities and empty `--dir`: results are kept for two days.

## ref_watch.py

Follows a chain node and prints one JSON line per alert (list: `--help`). Read-only. Run it on another host than the
Checkers, and a second copy with `--checker-log` on theirs: that log is a local file. `--exec PROGRAM` hands every line to a program on its standard input.
