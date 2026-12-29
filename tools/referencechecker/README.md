# Tools for a host with several reference Checkers

Python 3.10 or later, standard library only. Tests: `go test ./tools/referencechecker/`.

## shared_checker.py

Several Checker identities on one host each run cortexd and get the same order. This wrapper stands in for the step checker
and runs the recompute once for all of them. The identities still vote one by one, but **their votes are one recompute, not
several independent ones**. Use it only for identities of one operator, never to stand in for independent Checkers.

    # cortexd configuration of every identity
    program: python3
    args: [".../shared_checker.py", "--dir", "/var/lib/refcheck", "--log", "/var/log/refcheck.jsonl", "--", PROGRAM, ARGS...]

`--dir` must be one directory all identities can write and nobody else can. What an identity votes:

| runs of one order | vote |
|---|---|
| first run passes | PASS |
| first run fails, the second fails with the same kind and the same steps | FAIL |
| the two differ | none; `DISAGREE` in the log; the next try goes on until two runs in a row agree |
| the checker abstains, reports a failure of its host or a wrong environment | passed through, for this identity only |

- A failed order takes two runs. If the deadline ends the second one, the next try needs only that one.
- cortexd tries again a few blocks after an attempt without a vote. If no two runs agree before the chain's deadlines, the
  order ends as the chain ends any order nobody could check.
- Two runs on one card do not find a card that is wrong every time. Look at the card before trusting a series of FAILs.

## ref_watch.py

Follows a chain node and prints one JSON line per alert (list: `--help`). Read-only. Run it on another host than the
Checkers. `--exec PROGRAM` hands every line to a program on its standard input.
