"""Check Loyalock's static-analysis findings are all accounted for.

Loyalock contains deliberately vulnerable code (the vulnerable build), so a
plain "Bandit found nothing" would be suspicious. This script runs Bandit with
every suppression ignored and checks two things:

1. Every finding is labelled on its line: `# nosec <ID>` plus one of
   "# deliberate flaw", "# reviewed" or "# test data". Reasons for each are
   in docs/security-checks.md. An unlabelled finding fails the check.
2. The deliberate flaws are exactly the SQL injections planted in the
   vulnerable build's functions, so the scanner still sees them and no
   suppression hides a real flaw elsewhere.

Run from the project root:  python tools/check_scan.py
"""
import ast
import json
import subprocess
import sys
from pathlib import Path

TARGETS = ["loyalock", "freshcart", "soc", "lab.py", "run.py", "risk.py", "simulate.py",
           "seed.py"]
LABELS = {"# deliberate flaw": "deliberate", "# reviewed": "reviewed", "# test data": "test data"}
EXPECTED_FLAWS = {("loyalock/queries.py", name) for name in (
    "staff_login_vulnerable", "member_search_vulnerable", "rewards_login_vulnerable",
    "redeem_vulnerable")}


def bandit_findings():
    out = subprocess.run([sys.executable, "-m", "bandit", "-r", *TARGETS, "-q", "-f", "json",
                          "--ignore-nosec"], capture_output=True, text=True)
    if not out.stdout.strip():
        sys.exit(f"Bandit produced no report:\n{out.stderr}")
    return json.loads(out.stdout)["results"]


def function_at(path, line):
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.lineno <= line <= node.end_lineno:
                if best is None or node.lineno > best.lineno:
                    best = node
    return best.name if best else "<module>"


def main():
    findings = bandit_findings()
    problems, flaws, counts = [], set(), {}
    for f in findings:
        path = Path(f["filename"]).as_posix().removeprefix("./")
        lines = Path(path).read_text(encoding="utf-8").splitlines()
        text = " ".join(lines[n - 1] for n in f["line_range"])
        label = next((v for k, v in LABELS.items() if k in text), None)
        where = f"{path}:{f['line_number']} {f['test_id']}"
        if f"nosec {f['test_id']}" not in text or label is None:
            problems.append(f"unlabelled finding at {where}: {f['issue_text']}")
            continue
        counts[label] = counts.get(label, 0) + 1
        if label == "deliberate":
            flaws.add((path, function_at(path, f["line_number"])))
    print(f"Bandit findings with suppressions ignored: {len(findings)}")
    for label, n in sorted(counts.items()):
        print(f"  {label:10} {n}")
    if flaws != EXPECTED_FLAWS:
        missing = sorted(EXPECTED_FLAWS - flaws)
        extra = sorted(flaws - EXPECTED_FLAWS)
        if missing:
            problems.append(f"the scanner no longer sees these planted flaws: {missing}")
        if extra:
            problems.append(f"'deliberate flaw' used outside the vulnerable build: {extra}")
    if problems:
        print("\nFAILED")
        for p in problems:
            print(f"  - {p}")
        return 1
    print("\nOK: every finding is labelled, and the 4 planted flaws are still detected.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
