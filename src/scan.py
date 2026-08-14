"""Stage 2: run Snyk Code against target/ and normalize SARIF findings."""

import json
import subprocess
import sys
import time
from pathlib import Path

SEVERITY_MAP = {
    "error": "high",
    "warning": "medium",
    "note": "low",
}

EVIDENCE_DIR = Path("evidence")


def scan(target_dir: str = "target/") -> list[dict]:
    try:
        proc = subprocess.run(
            ["snyk", "code", "test", target_dir, "--json"],
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        print("snyk CLI not found on PATH", file=sys.stderr)
        raise

    try:
        sarif = json.loads(proc.stdout)
    except json.JSONDecodeError:
        # snyk exits non-zero both when it finds vulnerabilities and when it
        # actually fails (auth, network, bad args). A non-empty, parseable
        # stdout means the former; anything else is a real failure.
        print(f"snyk code test failed (exit {proc.returncode}): {proc.stderr}", file=sys.stderr)
        raise RuntimeError("snyk code test did not return valid SARIF")

    run = sarif["runs"][0]
    rules = run["tool"]["driver"]["rules"]

    findings = []
    for result in run["results"]:
        rule = rules[result["ruleIndex"]]
        location = result["locations"][0]["physicalLocation"]
        level = result["level"]
        severity = SEVERITY_MAP.get(level)
        if severity is None:
            print(f"unrecognized SARIF level {level!r}, marking severity unknown", file=sys.stderr)
            severity = "unknown"

        findings.append({
            "rule_id": result["ruleId"],
            "title": rule["shortDescription"]["text"],
            "severity": severity,
            "file": location["artifactLocation"]["uri"],
            "line": location["region"]["startLine"],
            "fingerprint": result["fingerprints"]["0"],
            "message": result["message"]["text"],
            "source": "snyk-code",
        })

    return findings


if __name__ == "__main__":
    findings = scan()

    EVIDENCE_DIR.mkdir(exist_ok=True)

    out_path = EVIDENCE_DIR / "scan.json"
    out_path.write_text(json.dumps(findings, indent=2))

    history_path = EVIDENCE_DIR / f"scan_{int(time.time())}.json"
    history_path.write_text(json.dumps(findings, indent=2))

    print(f"wrote {len(findings)} finding(s) to {out_path} and {history_path}")
