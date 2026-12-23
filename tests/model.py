"""Bounded model of the takeover protocol, plus real SQLite WAL snapshots.

Explores every reachable interleaving of one old primary (A), two standbys
(B, C) and the coordinator's timers. The same exploration runs against
deliberately broken variants, and each of those must be caught.

This says nothing about real networks, Bitwarden, Workers or storage.
"""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import NamedTuple

BASE = ("base",)
OLD_OP = "a1"
MUTANTS = ("early_ack", "accept_revoked", "empty_ready")


class State(NamedTuple):
    phase: str = "ACTIVE"
    epoch: int = 1
    owner: str = "A"
    lease_expired: bool = False
    ticket_expired: bool = False
    head: tuple = BASE          # full published history, oldest first
    pending: str | None = None
    frozen: tuple = BASE        # head captured by the latest takeover
    uploaded: bool = False      # A's bundle exists in object storage
    receipt: bool = False       # A's publish committed
    acked: frozenset = frozenset()
    published_by: tuple = ()    # (op, publisher epoch, coordinator epoch)
    baseline: tuple | None = None  # history the newest ACTIVE owner started from
    claims: tuple = ((), ())    # per standby: (epoch, restored history)


def old_primary(s: State, step: str, mutant: str | None) -> State:
    live = s.phase == "ACTIVE" and s.epoch == 1 and s.owner == "A" and not s.lease_expired
    if step == "reserve" and live and s.pending is None:
        return s._replace(pending=OLD_OP)
    if step == "upload" and s.pending == OLD_OP:
        return s._replace(uploaded=True)
    if step == "publish" and s.uploaded:
        authorised = live and s.pending == OLD_OP and s.head == BASE
        if authorised or mutant == "accept_revoked":
            return s._replace(
                head=s.head + (OLD_OP,), pending=None, receipt=True,
                published_by=s.published_by + ((OLD_OP, 1, s.epoch),))
    if step == "respond" and (s.receipt or (mutant == "early_ack" and s.uploaded)):
        return s._replace(acked=s.acked | {OLD_OP})
    return s


def standby(s: State, who: int, step: str, mutant: str | None) -> State:
    name, claim = "BC"[who], s.claims[who]

    def with_claim(value, **kw):
        claims = list(s.claims)
        claims[who] = value
        return s._replace(claims=tuple(claims), **kw)

    if step == "claim":
        if (s.phase == "ACTIVE" and s.lease_expired) or (s.phase == "RECOVERING" and s.ticket_expired):
            return with_claim(
                (s.epoch + 1, None), phase="RECOVERING", epoch=s.epoch + 1, owner=name,
                pending=None, frozen=s.head, lease_expired=False, ticket_expired=False)
    elif step == "restore" and claim:
        # A stale candidate still restores something; ready must reject it.
        return with_claim((claim[0], () if mutant == "empty_ready" else s.frozen))
    elif step == "ready" and claim and claim[1] is not None:
        current = s.phase == "RECOVERING" and s.owner == name and s.epoch == claim[0]
        if current and not s.ticket_expired and (claim[1] == s.frozen or mutant == "empty_ready"):
            return s._replace(phase="ACTIVE", baseline=claim[1])
    elif step == "write" and claim:
        if s.phase == "ACTIVE" and s.owner == name and s.epoch == claim[0]:
            op = name.lower() + "1"
            return s._replace(
                head=s.head + (op,), acked=s.acked | {op},
                published_by=s.published_by + ((op, claim[0], s.epoch),))
    return s


def timer(s: State, step: str) -> State:
    if step == "lease" and s.phase == "ACTIVE" and s.owner == "A":
        return s._replace(lease_expired=True)
    if step == "ticket" and s.phase == "RECOVERING":
        return s._replace(ticket_expired=True)
    return s


def violations(s: State) -> list[str]:
    found = []
    if not s.acked <= set(s.head):
        found.append("acknowledged write missing from published history")
    if any(pub != coord for _, pub, coord in s.published_by):
        found.append("revoked epoch advanced the published history")
    if s.head[:len(s.frozen)] != s.frozen:
        found.append("published history was rewritten")
    if s.baseline is not None and s.phase == "ACTIVE" and s.baseline != s.frozen:
        found.append("owner became active from the wrong baseline")
    if len(set(s.head)) != len(s.head):
        found.append("operation published twice")
    return found


STANDBY_STEPS = ("claim", "restore", "ready", "write")


def explore(mutant: str | None = None) -> dict:
    a_steps = ("reserve", "upload", "publish", "respond")
    if mutant == "early_ack":
        a_steps = ("reserve", "upload", "respond", "publish")
    actors = (
        (a_steps, lambda s, x: old_primary(s, x, mutant)),
        (STANDBY_STEPS, lambda s, x: standby(s, 0, x, mutant)),
        (STANDBY_STEPS, lambda s, x: standby(s, 1, x, mutant)),
        (("lease", "ticket"), timer),
    )
    start = (State(), (0,) * len(actors))
    # Orders reaching each node. All steps advance one program counter, so
    # processing by depth counts every interleaving without replaying it.
    layer, visited, problems, takeovers = {start: 1}, 0, Counter(), 0
    while layer:
        following: dict = {}
        orders = sum(layer.values())
        for (state, pcs), count in layer.items():
            visited += 1
            takeovers += state.phase == "ACTIVE" and state.epoch > 1
            for problem in violations(state):
                problems[problem] += 1
            for i, (steps, apply) in enumerate(actors):
                if pcs[i] < len(steps):
                    node = (apply(state, steps[pcs[i]]),
                            pcs[:i] + (pcs[i] + 1,) + pcs[i + 1:])
                    following[node] = following.get(node, 0) + count
        layer = following
    return {"orders": orders, "states": visited, "states_after_takeover": takeovers,
            "violations": dict(problems)}


def snapshots(count: int = 48) -> dict:
    """Online-backup a WAL database repeatedly and read every row back."""
    naive_misses = 0
    with tempfile.TemporaryDirectory() as tmp:
        live_path = Path(tmp, "live.db")
        live = sqlite3.connect(live_path)
        assert live.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
        live.execute("PRAGMA wal_autocheckpoint=0")
        live.execute("CREATE TABLE item(id INTEGER PRIMARY KEY, body TEXT NOT NULL)")
        live.commit()
        expected = []
        for i in range(count):
            row = (i, f"synthetic-{i}")
            live.execute("INSERT INTO item VALUES (?, ?)", row)
            live.commit()
            expected.append(row)

            copy = sqlite3.connect(Path(tmp, f"snap-{i}.db"))
            live.backup(copy)
            assert copy.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert copy.execute("SELECT * FROM item ORDER BY id").fetchall() == expected
            copy.close()

            # Control: copying only the main file loses what is still in the WAL.
            bare = Path(tmp, "bare.db")
            bare.write_bytes(live_path.read_bytes())
            wrong = sqlite3.connect(bare)
            try:
                rows = wrong.execute("SELECT * FROM item ORDER BY id").fetchall()
            except sqlite3.DatabaseError:
                rows = None
            wrong.close()
            naive_misses += rows != expected
        live.close()
    return {"online_backups_verified": count, "naive_copies_wrong": naive_misses}


def main() -> int:
    correct = explore()
    mutants = {name: explore(name) for name in MUTANTS}
    wal = snapshots()
    ok = (not correct["violations"] and correct["states_after_takeover"] > 0
          and all(m["violations"] for m in mutants.values())
          and wal["naive_copies_wrong"] == wal["online_backups_verified"])
    print(json.dumps({"result": "PASS" if ok else "FAIL", "correct": correct,
                      "mutants": mutants, "sqlite_wal": wal}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
