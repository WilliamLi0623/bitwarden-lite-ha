"""Check a create-only run: was any acknowledged item lost?

Independent of the commit logic on purpose. Exit codes: 0 PASS, 1 FAIL,
2 INVALID (evidence incomplete or malformed, so no conclusion is possible).

It does not authenticate the evidence, and it does not cover updates or deletes.
"""
from __future__ import annotations

import copy
import json
import sys

ACK, UNKNOWN, REJECTED = "ACK", "UNKNOWN", "REJECTED"


class Invalid(Exception):
    pass


def check(run: dict) -> list[str]:
    try:
        return _check(run)
    except (KeyError, TypeError, AttributeError) as exc:
        raise Invalid(f"malformed evidence: {exc!r}") from exc


def _check(run: dict) -> list[str]:
    if run["evidence_complete"] is not True:
        raise Invalid("evidence is marked incomplete")
    errors: list[str] = []
    commits, client = run["commits"], run["client"]
    baseline, restored = run["baseline"], run["restored"]

    requests = {}
    for entry in client:
        if entry["op_id"] in requests:
            raise Invalid(f"duplicate client record for {entry['op_id']}")
        if entry["outcome"] not in (ACK, UNKNOWN, REJECTED):
            raise Invalid(f"unknown outcome {entry['outcome']}")
        requests[entry["op_id"]] = entry

    # Published history must be one unbroken chain.
    parent, seq, epoch = baseline["manifest_hash"], baseline["seq"], baseline["epoch"]
    published, seen_parents = {}, set()
    item_ids = set(baseline["items"])
    for commit in commits:
        if commit["item_id"] in item_ids:
            errors.append(f"item {commit['item_id']} was created more than once")
        item_ids.add(commit["item_id"])
        if commit["parent"] in seen_parents:
            errors.append(f"fork: {commit['parent']} has two successors")
        seen_parents.add(commit["parent"])
        if commit["parent"] != parent or commit["seq"] != seq + 1:
            errors.append(f"broken chain at seq {commit['seq']}")
        if commit["epoch"] < epoch:
            errors.append(f"revoked epoch {commit['epoch']} published seq {commit['seq']}")
        if commit["op_id"] in published:
            errors.append(f"{commit['op_id']} published twice")
        published[commit["op_id"]] = commit
        parent, seq, epoch = commit["manifest_hash"], commit["seq"], max(epoch, commit["epoch"])

    # Evidence must account for every observed epoch transition.
    observed_epochs = {commit["epoch"] for commit in commits if commit["epoch"] > baseline["epoch"]}
    takeover_epochs = [takeover["epoch"] for takeover in run["takeovers"]]
    if len(takeover_epochs) != len(set(takeover_epochs)):
        raise Invalid("duplicate takeover epoch")
    missing_epochs = observed_epochs - set(takeover_epochs)
    if missing_epochs:
        raise Invalid(f"missing takeover evidence for epoch(s) {sorted(missing_epochs)}")

    # Every takeover is judged against its own frozen head.
    for takeover in run["takeovers"]:
        for commit in commits:
            before = commit["epoch"] < takeover["epoch"]
            if before != (commit["seq"] <= takeover["frozen_seq"]):
                errors.append(f"seq {commit['seq']} is on the wrong side of epoch {takeover['epoch']}")
        for op_id in takeover["acked_before"]:
            commit = published.get(op_id)
            if commit is None or commit["seq"] > takeover["frozen_seq"]:
                errors.append(f"{op_id} was acknowledged but not inherited by epoch {takeover['epoch']}")

    for op_id, request in requests.items():
        commit = published.get(op_id)
        if request["outcome"] == ACK and commit is None:
            errors.append(f"acknowledged {op_id} was never published")
        if request["outcome"] == REJECTED and commit is not None:
            errors.append(f"rejected {op_id} was published")
        if commit and (commit["item_id"], commit["digest"]) != (request["item_id"], request["digest"]):
            errors.append(f"{op_id} published different content")
    for op_id in published.keys() - requests.keys():
        errors.append(f"{op_id} was published but no client sent it")

    expected = dict(baseline["items"])
    expected.update((c["item_id"], c["digest"]) for c in commits)
    for item in expected.keys() - restored.keys():
        errors.append(f"item {item} missing after restore")
    for item in restored.keys() - expected.keys():
        errors.append(f"unexpected item {item} after restore")
    for item in expected.keys() & restored.keys():
        if expected[item] != restored[item]:
            errors.append(f"item {item} has the wrong content")
    return errors


def sample() -> dict:
    def commit(seq, parent, op, epoch):
        return {"seq": seq, "parent": parent, "manifest_hash": f"m{seq}", "epoch": epoch,
                "op_id": f"op-{op}", "item_id": f"item-{op}", "digest": f"d-{op}"}

    def client(op, outcome):
        return {"op_id": f"op-{op}", "item_id": f"item-{op}", "digest": f"d-{op}", "outcome": outcome}

    return {
        "synthetic": True, "evidence_complete": True,
        "baseline": {"seq": 0, "epoch": 1, "manifest_hash": "m0", "items": {"item-0": "d-0"}},
        "commits": [commit(1, "m0", 1, 1), commit(2, "m1", 2, 1), commit(3, "m2", 4, 2)],
        "takeovers": [{"epoch": 2, "frozen_seq": 2, "acked_before": ["op-1"]}],
        # op-2 was published but its response was lost; op-3 never executed.
        "client": [client(1, ACK), client(2, UNKNOWN), client(3, UNKNOWN), client(4, ACK)],
        "restored": {"item-0": "d-0", "item-1": "d-1", "item-2": "d-2", "item-4": "d-4"},
    }


def self_test() -> int:
    def lost(r): del r["restored"]["item-1"]
    def unknown_lost(r): del r["restored"]["item-2"]
    def corrupt(r): r["restored"]["item-1"] = "other"
    def early_ack(r): r["client"][2]["outcome"] = ACK
    def ghost(r): r["restored"]["item-3"] = "d-3"
    def fork(r): r["commits"][2]["parent"] = "m1"
    def revoked(r): r["commits"][2]["epoch"] = 1
    def stale_takeover(r): r["takeovers"][0]["frozen_seq"] = 0
    def rejected_published(r): r["client"][1]["outcome"] = REJECTED
    def duplicate_item_id(r):
        r["commits"][1]["item_id"] = r["commits"][0]["item_id"]
        r["client"][1]["item_id"] = r["client"][0]["item_id"]
        del r["restored"]["item-2"]
        r["restored"]["item-1"] = "d-2"
    def baseline_item_id_collision(r):
        r["commits"][0]["item_id"] = "item-0"
        r["client"][0]["item_id"] = "item-0"

    failures = [f"valid history rejected: {e}" for e in check(sample())]
    bad = (lost, unknown_lost, corrupt, early_ack, ghost, fork, revoked, stale_takeover,
           rejected_published, duplicate_item_id, baseline_item_id_collision)
    for mutate in bad:
        run = copy.deepcopy(sample())
        mutate(run)
        if not check(run):
            failures.append(f"{mutate.__name__} was not detected")

    def incomplete(r): r["evidence_complete"] = False
    def truncated(r): del r["restored"]
    def missing_takeover(r): r["takeovers"] = []
    invalid = (incomplete, truncated, missing_takeover)
    for mutate in invalid:
        run = copy.deepcopy(sample())
        mutate(run)
        try:
            check(run)
            failures.append(f"{mutate.__name__} was not reported as INVALID")
        except Invalid:
            pass
    for failure in failures:
        print("FAIL", failure)
    if not failures:
        print(f"PASS self-test: 1 valid, {len(bad)} faulty, {len(invalid)} invalid histories")
    return 1 if failures else 0


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: check_create.py (--self-test | RUN.json)", file=sys.stderr)
        return 2
    if argv[1] == "--self-test":
        return self_test()
    try:
        with open(argv[1], encoding="utf-8") as handle:
            errors = check(json.load(handle))
    except (Invalid, OSError, ValueError) as exc:
        print("INVALID", exc)
        return 2
    for error in errors:
        print("FAIL", error)
    if not errors:
        print("PASS every acknowledged item was restored")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
