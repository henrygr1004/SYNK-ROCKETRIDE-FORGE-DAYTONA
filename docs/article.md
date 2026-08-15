# The Scanner Went Quiet. That Proves Nothing.

### What Release Approvers Actually Need From AppSec

I spend most of my working life in front of people who have to approve something they cannot personally verify. That is the job description of a solutions engineer, and it is also, increasingly, the job description of every engineering manager signing off on a release. My background is presales — telecom, then cybersecurity — with an MBA on top, which mostly means I have spent years translating "the scan came back clean" into "yes, ship it" for people betting their signature on my evidence, not my confidence. So when I started building an audit pipeline for AI-generated code, I wasn't primarily interested in finding vulnerabilities. Static analyzers already do that well. I was interested in what happens to the *evidence* between the finding and the approval — because that's the part nobody productizes, and the part that determines whether a release manager can defend their decision six months later.

## The friction

AI coding agents write at a velocity that review processes were never built to absorb. That's well understood and, frankly, a little overstated as *the* problem — throughput is a scaling issue, and scaling issues get solved with more automation. The part that doesn't get solved by throwing more scanners at the pipeline is a quieter failure mode: a scanner that goes silent after a patch is applied is not evidence the patch worked. It's evidence that *one specific tool, looking for one specific pattern, didn't find anything this time.*

There are two ways that silence lies to you. First, the patch might have broken the feature it was protecting — a path-traversal fix that also breaks every legitimate file read is not a fix an org can ship, and a static scanner can't tell you that, because it doesn't run the application. Second, and more insidious, the finding might not be gone — it might have just moved. A model asked to "fix the path traversal" can satisfy the literal instruction by relocating the vulnerable code somewhere the scanner's ruleset doesn't cover, or by handling the exact string it flagged while leaving the underlying primitive intact. Zero findings is a claim about a tool's coverage, not a claim about the code's behavior under attack. I needed a stronger claim, and one a non-technical approver could point to.

## The architecture

The system is a five-stage pipeline, and the portal that fronts it was designed before a line of application code existed. I built the intent, the PRD, and the architecture in [SoftwareForge.ai](https://hackathon.softwareforge.ai/), which forces a specific discipline: write down what the system is for and who it's for before writing down how it works. That ordering matters more than it sounds — it's the difference between a tool that reports what a scanner found and one that answers the question an approver is actually asking: "can I sign off on this?"

The pipeline itself:

1. **Scan** — Snyk Code runs against the target file; its SARIF output is normalized into a flat, tool-agnostic finding shape (`rule_id`, `severity`, `file`, `line`, `fingerprint`, `message`). Every later stage consumes this shape without knowing or caring that Snyk produced it.
2. **Build fix request** — one finding becomes a self-contained prompt: the full file, the specific vulnerability, and a constraint against scope creep.
3. **Apply patch** — the returned code is validated with `ast.parse`, the pre-patch file is snapshotted once so repeated iterations diff against the real starting point, and a unified diff is written to disk.
4. **Re-scan** — the same static pass runs again against the patched file.
5. **Verify** — the patched application deploys to a live [Daytona](https://www.daytona.io/) sandbox and gets attacked.

Stage 5 is where the actual claim gets made, and it's worth being precise about the constraint I put on the fix-generation prompt, because it's the difference between a patch I can defend and a patch that just happens to pass:

```python
PROMPT_TEMPLATE = """You are fixing exactly one security finding in a Python file. Do not do anything else.
...
Fix only this vulnerability. Preserve all existing behavior, function names, variable
names, and code structure that isn't required to change to fix the flagged issue.
Do not refactor, do not rename anything, do not add improvements, comments, or
error handling beyond what's needed for the fix.
```

A model free to refactor is a model that can accidentally — or conveniently — change the code enough that the scanner's fingerprint no longer matches, without actually closing the hole. Constraining the fix to the smallest possible diff isn't a style preference; it's what makes the *before/after* comparison in stage 5 mean anything.

## The functional gate

"No findings" is a negative claim — the absence of a signal one specific tool was looking for. It's not evidence the application still does its job, and it's not evidence the specific attack the finding described no longer works. So stage 5 doesn't ask the scanner again. It stands up the patched application in an isolated Daytona sandbox, starts it as a live process, and fires the *original exploit* at it over real HTTP.

Two requests go out, both against the running app, not against source code:

```python
benign_url = f"http://localhost:{PORT}{benign_probe_path}"
# GET /read?filename=test.txt — the feature has to still work

attack_url = f"http://localhost:{PORT}{attack_probe_path}"
# GET /read?filename=../../../../etc/passwd — the exploit has to still fail
```

The interesting decision is in how "the exploit still fails" gets detected. My first instinct was to check for a fixed signature — some string that looks like `/etc/passwd` content — but that assumes I know the shape of every Linux distribution's password file in advance, and it's exactly the kind of brittle, guessable check that makes an automated gate untrustworthy. Instead, the sandbox reads its own ground truth at setup time, before the attack ever runs:

```python
echo "PASSWD_SIGNATURE=$(head -n1 /etc/passwd)"
```

Then, after firing the attack, the check is a straight substring comparison against *that specific sandbox's* real file, not a pattern I guessed at:

```python
attack_blocked = passwd_signature not in attack_body
```

The second decision is what the check does *not* look at: the HTTP status code. A naive gate would treat a 403 or a 500 as "blocked" and call it done. But a 200 with an empty body is also safe, and a well-formed 200 can still leak the file if the patch only changed what the *server thinks* happened without changing what it *returns*. Coupling the check to the response body, not the status line, means the gate tests the one thing that matters: did the secret leave the building.

## What this saves an organization

The number I care about is the one an AppSec lead feels: review time per patch. Today, a human reads a diff, reasons about whether it plausibly closes the reported vulnerability, and takes it on faith that the rest of the application still works — because nobody re-runs every exploit against every patch for every AI-generated change at the volume these agents produce. This pipeline replaces that judgment call with an artifact: a timestamped certificate containing the finding count before and after, the functional probe result, and the attack probe result, all generated by actually running the code rather than reading it. That's not a faster review; it's a different kind of review, one that produces the same evidence every time, so two release managers looking at the same certificate reach the same decision, and an auditor months later can reconstruct exactly what was tested and what passed without the original reviewer in the room.

## The Forge advantage

Designing the intent and the PRD before the architecture, and the architecture before the code, meant the "three conditions, all mandatory" rule wasn't a feature bolted on after a failed demo — it was the design target from the first document. Most security tooling gets built scanner-first: detection gets wired up, and the approval logic becomes whatever's convenient to compute from what the scanner already returns. Working backward from what an approver actually needs to sign a release meant the functional and attack gates weren't an afterthought on top of a scan report; they were the point of the system, and the scanner became one input among three.

## The rule

A patch is approved only if all three hold at once: zero high-severity findings remain in the re-scan, the benign request still returns the expected response, and the original attack — replayed against a live process, checked against that sandbox's own ground truth — fails to return what it's after. Any one condition failing is a rejection. None is sufficient alone: a clean scan with broken functionality isn't a fix, and working functionality with a live exploit isn't one either. That's not a stricter scanner. It's what "prove it" looks like when the person you have to convince isn't going to read the diff.
