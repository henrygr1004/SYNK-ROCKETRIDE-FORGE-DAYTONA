"""Audit ledger: append-only JSONL log of every verification run, plus aggregate stats over it."""

import json
from collections import Counter
from pathlib import Path

EVIDENCE_DIR = Path("evidence")
LEDGER_PATH = EVIDENCE_DIR / "ledger.jsonl"


def append_entry(entry: dict) -> None:
    EVIDENCE_DIR.mkdir(exist_ok=True)
    with LEDGER_PATH.open("a") as f:
        f.write(json.dumps(entry) + "\n")


def read_entries() -> list[dict]:
    if not LEDGER_PATH.exists():
        return []
    entries = []
    with LEDGER_PATH.open() as f:
        for line in f:
            line = line.strip()
            if line:
                entries.append(json.loads(line))
    return entries


def compute_stats() -> dict:
    entries = read_entries()
    total = len(entries)

    if total == 0:
        return {
            "total": 0,
            "approval_rate": None,
            "avg_iterations_to_approve": None,
            "top_rules": [],
            "security_passed_functional_failed": 0,
            "attack_still_passing": 0,
            "avg_scan_duration": None,
            "avg_verify_duration": None,
        }

    approved_entries = [e for e in entries if e.get("approved")]
    approval_rate = len(approved_entries) / total
    avg_iterations_to_approve = (
        sum(e.get("iteration", 0) for e in approved_entries) / len(approved_entries)
        if approved_entries
        else None
    )

    rule_counter = Counter()
    for e in entries:
        for f in e.get("findings_before", []):
            rule_id = f.get("rule_id")
            if rule_id:
                rule_counter[rule_id] += 1
    top_rules = rule_counter.most_common()

    security_passed_functional_failed = 0
    attack_still_passing = 0
    for e in entries:
        high_after = any(f.get("severity") == "high" for f in e.get("findings_after", []))
        security_passed = bool(e.get("patch_applied")) and not high_after
        if security_passed and e.get("functional_ok") is False:
            security_passed_functional_failed += 1
        if e.get("attack_blocked") is False:
            attack_still_passing += 1

    scan_durations = [e["scan_duration"] for e in entries if e.get("scan_duration") is not None]
    verify_durations = [e["verify_duration"] for e in entries if e.get("verify_duration") is not None]
    avg_scan_duration = sum(scan_durations) / len(scan_durations) if scan_durations else None
    avg_verify_duration = sum(verify_durations) / len(verify_durations) if verify_durations else None

    return {
        "total": total,
        "approval_rate": approval_rate,
        "avg_iterations_to_approve": avg_iterations_to_approve,
        "top_rules": top_rules,
        "security_passed_functional_failed": security_passed_functional_failed,
        "attack_still_passing": attack_still_passing,
        "avg_scan_duration": avg_scan_duration,
        "avg_verify_duration": avg_verify_duration,
    }
