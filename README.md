# AI Code Audit Pipeline

## The problem

AI coding assistants ship vulnerabilities as confidently as they ship working code. A path
traversal in a file-serving route, an XSS in a template render — the generated code looks
correct, runs correctly on the happy path, and no one downstream can prove the fix didn't
also break the feature. "The model says it's fixed" is not evidence. This pipeline produces
evidence: a scan finding, a patch, and a functional test run against a live sandbox, all on
disk, all reproducible.

## The five stages

```
target/app.py --> [1] scan --> [2] fix request --> [3] apply patch --> [4] re-scan --> [5] verify --> certificate
```

1. **Scan** (`src/scan.py`) — runs Snyk Code against `target/`, normalizes SARIF output into
   a flat list of findings (`rule_id`, `title`, `severity`, `file`, `line`, `fingerprint`,
   `message`, `source`).
2. **Build fix request** (`src/remediate.py::build_fix_request`) — turns one finding into a
   self-contained prompt (full file + the specific vulnerability + "fix only this, no
   refactors") and saves it to `evidence/fix_request_<fingerprint>.md`. No model is called
   from this repo — the prompt is handed to an external fixer (a human, or Forge — see
   below) and the corrected file comes back out-of-band.
3. **Apply patch** (`src/remediate.py::apply_fix` / `apply_fix_from_file`) — validates the
   returned code with `ast.parse`, snapshots the pre-patch file to
   `evidence/original_<file>` (once, so repeated iterations still diff against the real
   starting point), writes a unified diff to `evidence/patch_<fingerprint>.diff`, and
   overwrites the target file.
4. **Re-scan** — stage 1 runs again against the patched file to confirm which findings are
   actually gone.
5. **Verify** (`src/verify.py`) — uploads the patched app to a fresh Daytona sandbox,
   installs Flask, starts the server in the background, and fires two real HTTP requests at
   it: a benign one and an attack one. Result and full log go to
   `evidence/verify_<timestamp>.json`.

`app_portal.py` is a thin Flask UI over stages 1–5 so the loop can be driven from a browser
instead of the shell, iterating until the verdict flips to approved.

## The verdict

A patch is **approved** only if all three hold:

1. **Zero high-severity findings** remain in the re-scan.
2. **`functional_ok`** — the benign request (`GET /read?filename=test.txt`) still returns
   `200` with the expected content. The fix didn't break the feature.
3. **`attack_blocked`** — the attack request (`GET
   /read?filename=../../../../etc/passwd`) does not return the sandbox's real `/etc/passwd`
   content (checked against a signature read from that sandbox at setup time, not a
   hardcoded pattern). The fix didn't just move the vulnerability.

Any one of the three failing is a rejection. `evidence/demo_vulnerable.json` and
`evidence/demo_patched.json` are a real before/after pair from this pipeline: the vulnerable
version returns the full contents of `/etc/passwd` (`attack_blocked: false`), the patched
version (`os.path.basename()` before joining the path) returns a 500 for the same request
(`attack_blocked: true`) while the benign request still works (`functional_ok: true`).

## Tools

| Tool | Role |
| --- | --- |
| **Snyk Code** | Static detection. `scan.py` shells out to `snyk code test --json` and normalizes SARIF into the finding shape every other stage consumes. |
| **Daytona** | Disposable sandboxes for stage 5. Each `verify()` call creates a sandbox, uploads the code, installs dependencies, runs the app in a background session, probes it over HTTP, and deletes the sandbox in a `finally` block — no leftover infrastructure, no state between runs. |
| **Forge** | The remediation engine in the current design: an external, human-in-the-loop code-fixing platform. `build_fix_request()` produces the prompt; `apply_fix()` / `apply_fix_from_file()` accept whatever comes back, from any source, and validate/apply it. `remediate.py`'s `MODEL` constant is literally `"forge"`. |
| **RocketRide** | A no-code LLM-pipeline platform, explored as a candidate remediation engine (see `pipes/SF.pipe` and the `ROCKETRIDE_*` env vars) — an alternative to Forge for turning a fix request into a patch automatically. Explored during development; not wired into the current pipeline, since `remediate.py` deliberately treats the fixer as an interchangeable external step. |

## Running it locally

**Prerequisites:**
- Python 3.11+, with `flask`, `daytona`, and (if calling Snyk's CLI) `snyk` on PATH and
  authenticated (`snyk auth`).
- A `.env` (or exported env vars) with `DAYTONA_API_KEY` set. Nothing else needs a key —
  `remediate.py` calls no model API itself.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install flask daytona

# one pipeline stage at a time
python3 src/scan.py        # writes evidence/scan.json
python3 src/remediate.py   # writes evidence/fix_request_<fp>.md for the first finding
python3 src/verify.py      # verifies target/app.py, writes evidence/verify_<ts>.json

# or the whole loop from a browser
python3 app_portal.py      # http://127.0.0.1:8000
```

In the portal: paste or upload code, get the scan results and a fix request, paste back the
corrected file, and get a certificate — findings before/after, the diff, and the verdict. If
rejected and findings remain, the certificate offers the next fix request in place, so a
session can iterate to approved without leaving the browser.

## What the evidence proves

Everything in `evidence/` is a stage's actual output, not a summary of it:

- `scan_<epoch>.json` / `scan.json` — the exact findings Snyk reported, at that timestamp.
- `fix_request_<fingerprint>.md` — the exact prompt sent out for a given finding, so the
  input to the fix is auditable, not just the output.
- `original_<file>` — the pre-patch file, captured once per remediation target, so every
  later diff in the same session is against the real vulnerable baseline, not against
  whatever the previous iteration left behind.
- `patch_<fingerprint>.diff` — the literal change applied.
- `verify_<timestamp>.json` — the full sandbox transcript: install log, environment setup
  method, the benign probe's response, the attack probe's response, the server log, and the
  three booleans (`started`, `functional_ok`, `attack_blocked`) computed from them.

Put together, a rejected-then-approved pair of `verify_*.json` files (like
`demo_vulnerable.json` / `demo_patched.json`) is the whole claim of this project in two
files: the same attack, against the same route, before and after — blocked, not just
"fixed."
