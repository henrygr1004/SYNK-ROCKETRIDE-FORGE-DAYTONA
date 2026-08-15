"""Stage 3: build a fix request for an external human-in-the-loop platform (Forge), then apply the returned patch."""

import ast
import difflib
import json
from pathlib import Path

MODEL = "forge"
EVIDENCE_DIR = Path("evidence")

PROMPT_TEMPLATE = """You are fixing exactly one security finding in a Python file. Do not do anything else.

Finding:
- Rule: {title}
- Line: {line}
- Detail: {message}

File ({file}):
```
{code}
```

Fix only this vulnerability. Preserve all existing behavior, function names, variable names, and code structure that isn't required to change to fix the flagged issue. Do not refactor, do not rename anything, do not add improvements, comments, or error handling beyond what's needed for the fix. Do not add or remove imports unless strictly necessary for the fix.

Return the complete corrected file content only. No explanation, no markdown code fences, no diff — just the raw Python source that will replace the file verbatim."""


def build_fix_request(finding: dict, target_dir: str = "target/", evidence_dir: str = "evidence/") -> str:
    path = Path(target_dir) / finding["file"]
    original = path.read_text()

    prompt = PROMPT_TEMPLATE.format(
        title=finding["title"],
        line=finding["line"],
        message=finding["message"],
        file=finding["file"],
        code=original,
    )

    evidence_path = Path(evidence_dir)
    evidence_path.mkdir(parents=True, exist_ok=True)
    short_fp = finding["fingerprint"][:8]
    (evidence_path / f"fix_request_{short_fp}.md").write_text(prompt)

    return prompt


def apply_fix(
    finding: dict, patched_code: str, target_dir: str = "target/", evidence_dir: str = "evidence/"
) -> dict:
    path = Path(target_dir) / finding["file"]
    evidence_path = Path(evidence_dir)

    try:
        ast.parse(patched_code)
    except SyntaxError as e:
        return {
            "fingerprint": finding["fingerprint"],
            "applied": False,
            "diff": None,
            "model": MODEL,
            "reason": f"patched code did not compile: {e}",
        }

    evidence_path.mkdir(parents=True, exist_ok=True)

    original_copy = evidence_path / f"original_{path.name}"
    if original_copy.exists():
        baseline = original_copy.read_text()
    else:
        baseline = path.read_text()
        original_copy.write_text(baseline)

    diff_text = "".join(difflib.unified_diff(
        baseline.splitlines(keepends=True),
        patched_code.splitlines(keepends=True),
        fromfile=str(path),
        tofile=str(path),
    ))

    short_fp = finding["fingerprint"][:8]
    (evidence_path / f"patch_{short_fp}.diff").write_text(diff_text)

    path.write_text(patched_code)

    return {
        "fingerprint": finding["fingerprint"],
        "applied": True,
        "diff": diff_text,
        "model": MODEL,
        "reason": None,
    }


def apply_fix_from_file(
    finding: dict, patched_path: str, target_dir: str = "target/", evidence_dir: str = "evidence/"
) -> dict:
    patched_code = Path(patched_path).read_text()
    return apply_fix(finding, patched_code, target_dir=target_dir, evidence_dir=evidence_dir)


if __name__ == "__main__":
    findings = json.loads(Path("evidence/scan.json").read_text())

    if not findings:
        print("evidence/scan.json is empty — nothing to remediate.")
    else:
        finding = findings[0]
        prompt = build_fix_request(finding)
        short_fp = finding["fingerprint"][:8]
        request_path = EVIDENCE_DIR / f"fix_request_{short_fp}.md"
        print(f"wrote {request_path}")
        print(prompt)
