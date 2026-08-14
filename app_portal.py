"""Minimal Flask portal wrapping the audit pipeline: scan -> build fix request -> apply fix -> verify."""

import json
import sys
from pathlib import Path

from flask import Flask, render_template_string, request

sys.path.insert(0, str(Path(__file__).parent / "src"))

from scan import scan
from remediate import apply_fix, build_fix_request
from verify import verify

app = Flask(__name__)

STYLE = """
<style>
  body { font-family: sans-serif; max-width: 900px; margin: 2rem auto; padding: 0 1rem; }
  textarea { width: 100%; font-family: monospace; box-sizing: border-box; }
  pre { background: #f4f4f4; padding: 1rem; overflow-x: auto; white-space: pre-wrap; }
  .high { color: #b00020; font-weight: bold; }
  .medium { color: #b06000; }
  .low, .unknown { color: #666; }
  .pass { color: #0a7a2f; font-weight: bold; }
  .fail { color: #b00020; font-weight: bold; }
  fieldset { margin-bottom: 1.5rem; }
</style>
"""

INDEX_TEMPLATE = STYLE + """
<h1>AI Code Audit Portal</h1>
<form method="post" action="/analyze" enctype="multipart/form-data">
  <fieldset>
    <legend>Paste code</legend>
    <textarea name="code" rows="20" placeholder="Paste Python code here"></textarea>
  </fieldset>
  <fieldset>
    <legend>...or upload a file</legend>
    <input type="file" name="file">
  </fieldset>
  <button type="submit">Analyze</button>
</form>
"""

ANALYZE_TEMPLATE = STYLE + """
<h1>Scan results</h1>
<p><a href="/">&larr; start over</a></p>

<h2>Findings ({{ findings|length }})</h2>
{% if findings %}
<ul>
{% for f in findings %}
  <li><span class="{{ f.severity }}">{{ f.severity|upper }}</span>
      — {{ f.title }} ({{ f.file }}:{{ f.line }})<br>
      {{ f.message }}</li>
{% endfor %}
</ul>
{% else %}
<p>No findings.</p>
{% endif %}

{% if fix_request %}
<h2>Fix request (for: {{ finding.title }} — {{ finding.file }}:{{ finding.line }})</h2>
<p>Copy this prompt to Forge (or your model of choice), then paste back the corrected file below.</p>
<pre>{{ fix_request }}</pre>

<form method="post" action="/verify">
  <input type="hidden" name="finding" value='{{ finding_json }}'>
  <input type="hidden" name="findings_before" value='{{ findings_before_json }}'>
  <input type="hidden" name="iteration" value="1">
  <textarea name="patched_code" rows="20" placeholder="Paste the corrected code here"></textarea>
  <br><br>
  <button type="submit">Apply &amp; verify</button>
</form>
{% endif %}
"""

VERIFY_TEMPLATE = STYLE + """
<h1>Certificate</h1>
<p><a href="/">&larr; start over</a></p>

<p>Iteration: {{ iteration }}</p>

<h2>Verdict: <span class="{{ 'pass' if approved else 'fail' }}">{{ 'APROBADO' if approved else 'RECHAZADO' }}</span></h2>

<h2>Patch</h2>
<p>applied: {{ fix_result.applied }} | model: {{ fix_result.model }}
{% if not fix_result.applied %} | reason: {{ fix_result.reason }}{% endif %}</p>
{% if fix_result.diff %}
<pre>{{ fix_result.diff }}</pre>
{% endif %}

<h2>Findings before ({{ findings_before|length }})</h2>
<ul>
{% for f in findings_before %}
  <li><span class="{{ f.severity }}">{{ f.severity|upper }}</span> — {{ f.title }} ({{ f.file }}:{{ f.line }})</li>
{% else %}
  <li>none</li>
{% endfor %}
</ul>

<h2>Findings after ({{ findings_after|length }})</h2>
<ul>
{% for f in findings_after %}
  <li><span class="{{ f.severity }}">{{ f.severity|upper }}</span> — {{ f.title }} ({{ f.file }}:{{ f.line }})</li>
{% else %}
  <li>none</li>
{% endfor %}
</ul>

<h2>Functional verification</h2>
{% if verify_result %}
<ul>
  <li>started: {{ verify_result.started }}</li>
  <li>responded: {{ verify_result.responded }} (http {{ verify_result.http_status }})</li>
  <li>functional_ok: {{ verify_result.functional_ok }}</li>
  <li>attack_blocked: {{ verify_result.attack_blocked }}</li>
  <li>tests_passed: {{ verify_result.tests_passed }}</li>
  {% if verify_result.error %}<li>error: {{ verify_result.error }}</li>{% endif %}
</ul>
<pre>{{ verify_result.output }}</pre>
{% else %}
<p>Skipped — the patch did not compile, so no functional verification was run.</p>
{% endif %}

{% if not approved and next_finding %}
<h2>Fix request (for: {{ next_finding.title }} — {{ next_finding.file }}:{{ next_finding.line }})</h2>
<p>Copy this prompt to Forge (or your model of choice), then paste back the corrected file below.</p>
<pre>{{ next_fix_request }}</pre>

<form method="post" action="/verify">
  <input type="hidden" name="finding" value='{{ next_finding_json }}'>
  <input type="hidden" name="findings_before" value='{{ findings_after_json }}'>
  <input type="hidden" name="iteration" value="{{ next_iteration }}">
  <textarea name="patched_code" rows="20" placeholder="Paste the corrected code here"></textarea>
  <br><br>
  <button type="submit">Apply &amp; verify</button>
</form>
{% endif %}
"""


@app.route("/", methods=["GET"])
def index():
    return render_template_string(INDEX_TEMPLATE)


@app.route("/analyze", methods=["POST"])
def analyze():
    uploaded = request.files.get("file")
    if uploaded and uploaded.filename:
        code = uploaded.read().decode("utf-8")
    else:
        code = request.form.get("code", "")

    target_path = Path("target/app.py")
    target_path.parent.mkdir(exist_ok=True)
    target_path.write_text(code)

    findings = scan()

    finding = None
    fix_request = None
    if findings:
        finding = findings[0]
        fix_request = build_fix_request(finding)

    return render_template_string(
        ANALYZE_TEMPLATE,
        findings=findings,
        finding=finding,
        fix_request=fix_request,
        finding_json=json.dumps(finding) if finding else "",
        findings_before_json=json.dumps(findings),
    )


@app.route("/verify", methods=["POST"])
def do_verify():
    patched_code = request.form.get("patched_code", "")
    finding_raw = request.form.get("finding", "")
    findings_before_raw = request.form.get("findings_before", "[]")
    iteration = int(request.form.get("iteration", "1"))

    finding = json.loads(finding_raw) if finding_raw else None
    findings_before = json.loads(findings_before_raw) if findings_before_raw else []

    if finding is None:
        return "No finding to apply — analyze code first.", 400

    fix_result = apply_fix(finding, patched_code)

    findings_after = scan()

    verify_result = None
    if fix_result["applied"]:
        verify_result = verify(patched_code)

    high_after = [f for f in findings_after if f.get("severity") == "high"]

    approved = (
        fix_result["applied"]
        and not high_after
        and verify_result is not None
        and verify_result.get("functional_ok") is True
        and verify_result.get("attack_blocked") is True
    )

    next_finding = None
    next_fix_request = None
    if not approved and findings_after:
        next_finding = findings_after[0]
        next_fix_request = build_fix_request(next_finding)

    return render_template_string(
        VERIFY_TEMPLATE,
        fix_result=fix_result,
        findings_before=findings_before,
        findings_after=findings_after,
        verify_result=verify_result,
        approved=approved,
        iteration=iteration,
        next_finding=next_finding,
        next_fix_request=next_fix_request,
        next_finding_json=json.dumps(next_finding) if next_finding else "",
        findings_after_json=json.dumps(findings_after),
        next_iteration=iteration + 1,
    )


if __name__ == "__main__":
    app.run(port=8000, debug=False)
