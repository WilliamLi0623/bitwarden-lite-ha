"""Check that the repository is internally consistent, then run the local tests."""
from __future__ import annotations

import csv
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GROUPS = {"AUTO", "MULTI", "STOP", "RESUME", "DR", "DEPLOY", "INVALID"}
STATUSES = {"NOT_RUN", "BLOCKED", "INVALID", "PASS", "FAIL"}


def matrix_errors() -> list[str]:
    with open(ROOT / "tests/fault-matrix.csv", encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    errors = []
    if [r["id"] for r in rows] != [f"F{i:02d}" for i in range(1, 55)]:
        errors.append("fault matrix must list F01 to F54 in order")
    counts = [sum(r["priority"] == p for r in rows) for p in ("P0", "P1")]
    if counts != [48, 6]:
        errors.append(f"expected 48 P0 and 6 P1, found {counts}")
    for row in rows:
        if row["group"] not in GROUPS or row["status"] not in STATUSES or row["basis"] not in ("plan", "derived"):
            errors.append(f"{row['id']} has an unknown group, status or basis")
        if row["status"] == "PASS" and not list((ROOT / "evidence").glob(f"{row['id']}*")):
            errors.append(f"{row['id']} is PASS without evidence/{row['id']}*")
    return errors


def link_errors() -> list[str]:
    errors = []
    for page in ROOT.rglob("*.md"):
        if "node_modules" in page.parts:
            continue
        for target in re.findall(r"\]\(([^)\s]+)\)", page.read_text(encoding="utf-8")):
            if re.match(r"[a-z]+:|#", target):
                continue
            if not (page.parent / target.split("#")[0]).exists():
                errors.append(f"{page.relative_to(ROOT)} links to missing {target}")
    return errors


def main() -> int:
    errors = matrix_errors() + link_errors()
    for args in (["tests/model.py"], ["tests/check_create.py", "--self-test"],
                 ["tests/check_create.py", "examples/create-only.synthetic.json"]):
        result = subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True)
        print(f"{'ok  ' if result.returncode == 0 else 'FAIL'} {' '.join(args)}")
        if result.returncode:
            errors.append(result.stdout + result.stderr)
    for error in errors:
        print("FAIL", error)
    print("FAIL" if errors else "PASS")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
