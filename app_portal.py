"""Minimal Flask portal wrapping the audit pipeline: scan -> build fix request -> apply fix -> verify."""

import json
import sys
from pathlib import Path

from flask import Flask, render_template_string, request
from markupsafe import Markup, escape

sys.path.insert(0, str(Path(__file__).parent / "src"))

from scan import scan
from remediate import apply_fix, build_fix_request
from verify import verify

app = Flask(__name__)


def _render_diff_html(diff_text):
    if not diff_text:
        return Markup("")
    rendered = []
    for line in diff_text.splitlines():
        safe_line = escape(line) or Markup("&nbsp;")
        if line.startswith("+") and not line.startswith("+++"):
            css_class = "diff-add"
        elif line.startswith("-") and not line.startswith("---"):
            css_class = "diff-del"
        else:
            css_class = "diff-ctx"
        rendered.append(f'<span class="{css_class}">{safe_line}</span>')
    return Markup("\n".join(rendered))


STYLE = """
<style>
  :root {
    --bg: #f1f1ee;
    --panel: #ffffff;
    --border: #dcdcd6;
    --text: #16181d;
    --muted: #5b6270;
    --accent: #1a56db;
    --accent-dark: #12388f;
    --pass: #16803c;
    --fail: #c0233f;
    --code-bg: #1c1e26;
    --code-text: #d7dae0;
    --diff-add: #86e29b;
    --diff-del: #ff8f8f;
  }

  * { box-sizing: border-box; }

  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    margin: 0;
    font-size: 18px;
    line-height: 1.55;
  }

  .page { max-width: 900px; margin: 0 auto; padding: 2.5rem 1.75rem 5rem; }

  .topbar {
    font-size: 0.95rem;
    color: var(--muted);
    margin-bottom: 1.5rem;
  }
  .topbar a { color: var(--accent); text-decoration: none; font-weight: 600; }
  .topbar a:hover { text-decoration: underline; }

  h1 { font-size: 2.25rem; margin: 0 0 0.25rem; letter-spacing: -0.01em; }
  h2 { font-size: 1.35rem; margin: 2.25rem 0 0.75rem; }
  p { margin: 0.5rem 0; }

  .panel {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 1.5rem 1.75rem;
    margin-bottom: 1.25rem;
  }

  fieldset {
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 1.25rem 1.5rem 1.5rem;
    margin: 0 0 1.5rem;
  }
  legend { font-weight: 700; padding: 0 0.5rem; color: var(--muted); }

  textarea, input[type="file"] {
    width: 100%;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.95rem;
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 0.9rem;
    background: #fafaf8;
    color: var(--text);
  }
  textarea:focus, input[type="file"]:focus { outline: 2px solid var(--accent); border-color: var(--accent); }

  input[type="file"] { padding: 0.6rem; background: var(--panel); }

  button {
    background: var(--accent);
    color: #fff;
    border: none;
    padding: 0.9rem 1.9rem;
    font-size: 1.1rem;
    font-weight: 700;
    border-radius: 10px;
    cursor: pointer;
    margin-top: 1rem;
  }
  button:hover { background: var(--accent-dark); }

  /* Verdict banner — dominates the certificate view */
  .verdict-banner {
    text-align: center;
    padding: 2.5rem 1.5rem;
    border-radius: 16px;
    margin: 0 0 2.5rem;
    color: #fff;
  }
  .verdict-banner.pass { background: var(--pass); }
  .verdict-banner.fail { background: var(--fail); }
  .verdict-label {
    font-size: 0.95rem;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    opacity: 0.85;
    margin: 0 0 0.4rem;
  }
  .verdict-word { font-size: 3rem; font-weight: 800; letter-spacing: -0.02em; }
  .verdict-meta { margin-top: 0.75rem; font-size: 1rem; opacity: 0.9; }

  /* Findings as cards */
  .finding-card {
    border: 1px solid var(--border);
    border-left: 6px solid var(--muted);
    border-radius: 10px;
    background: var(--panel);
    padding: 1rem 1.25rem;
    margin-bottom: 0.85rem;
  }
  .finding-card.high { border-left-color: var(--fail); }
  .finding-card.medium { border-left-color: #b06a10; }
  .finding-card.low, .finding-card.unknown { border-left-color: var(--muted); }
  .finding-title { font-weight: 700; font-size: 1.05rem; }
  .finding-loc { color: var(--muted); font-size: 0.9rem; margin-left: 0.25rem; }
  .finding-message { margin-top: 0.35rem; color: #33363d; }

  .badge {
    display: inline-block;
    padding: 0.2rem 0.7rem;
    border-radius: 999px;
    font-size: 0.8rem;
    font-weight: 800;
    letter-spacing: 0.04em;
    color: #fff;
    text-transform: uppercase;
    margin-right: 0.6rem;
  }
  .badge.high { background: var(--fail); }
  .badge.medium { background: #b06a10; }
  .badge.low, .badge.unknown { background: var(--muted); }

  .empty-note { color: var(--muted); font-style: italic; }

  /* Code / diff / log blocks */
  pre.codeblock, pre.scrollbox, pre.diffbox {
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.92rem;
    line-height: 1.6;
    background: var(--code-bg);
    color: var(--code-text);
    border-radius: 12px;
    padding: 1.1rem 1.25rem;
    overflow-x: auto;
    white-space: pre;
    margin: 0;
  }
  pre.scrollbox, pre.diffbox { max-height: 420px; overflow-y: auto; white-space: pre-wrap; }

  .diff-add { color: var(--diff-add); display: block; }
  .diff-del { color: var(--diff-del); display: block; }
  .diff-ctx { color: var(--code-text); display: block; }

  /* Functional verification indicators */
  .indicator-row {
    display: flex;
    flex-wrap: wrap;
    gap: 0.85rem;
    margin: 1rem 0 1.5rem;
  }
  .indicator {
    flex: 1 1 150px;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 1.1rem 0.75rem;
    text-align: center;
  }
  .indicator .icon { font-size: 2.1rem; display: block; line-height: 1; margin-bottom: 0.35rem; }
  .indicator.ok .icon { color: var(--pass); }
  .indicator.fail .icon { color: var(--fail); }
  .indicator.neutral .icon { color: var(--muted); }
  .indicator .label { font-size: 0.85rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.03em; color: var(--muted); }
  .indicator .sublabel { font-size: 0.8rem; color: var(--muted); margin-top: 0.15rem; }

  .error-note {
    background: #fdeceb;
    border: 1px solid var(--fail);
    color: var(--fail);
    border-radius: 10px;
    padding: 0.9rem 1.1rem;
    font-weight: 600;
    margin-bottom: 1rem;
  }
</style>
"""

INDEX_TEMPLATE = STYLE + """
<div class="page">
  <h1>AI Code Audit Portal</h1>
  <p class="topbar">scan &rarr; remediate &rarr; verify</p>

  <form method="post" action="/analyze" enctype="multipart/form-data">
    <fieldset>
      <legend>Paste code</legend>
      <textarea name="code" rows="18" placeholder="Paste Python code here"></textarea>
    </fieldset>
    <fieldset>
      <legend>...or upload a file</legend>
      <input type="file" name="file">
    </fieldset>
    <button type="submit">Analyze</button>
  </form>
</div>
"""

ANALYZE_TEMPLATE = STYLE + """
<div class="page">
  <p class="topbar"><a href="/">&larr; start over</a></p>
  <h1>Scan results</h1>

  <h2>Findings ({{ findings|length }})</h2>
  {% if findings %}
    {% for f in findings %}
    <div class="finding-card {{ f.severity }}">
      <span class="badge {{ f.severity }}">{{ f.severity }}</span>
      <span class="finding-title">{{ f.title }}</span>
      <span class="finding-loc">{{ f.file }}:{{ f.line }}</span>
      <div class="finding-message">{{ f.message }}</div>
    </div>
    {% endfor %}
  {% else %}
    <p class="empty-note">No findings.</p>
  {% endif %}

  {% if fix_request %}
    <h2>Fix request <span class="finding-loc">for: {{ finding.title }} — {{ finding.file }}:{{ finding.line }}</span></h2>
    <p>Copy this prompt to Forge (or your model of choice), then paste back the corrected file below.</p>
    <pre class="codeblock scrollbox">{{ fix_request }}</pre>

    <form method="post" action="/verify">
      <input type="hidden" name="finding" value='{{ finding_json }}'>
      <input type="hidden" name="findings_before" value='{{ findings_before_json }}'>
      <input type="hidden" name="iteration" value="1">
      <fieldset>
        <legend>Corrected code</legend>
        <textarea name="patched_code" rows="18" placeholder="Paste the corrected code here"></textarea>
      </fieldset>
      <button type="submit">Apply &amp; verify</button>
    </form>
  {% endif %}
</div>
"""

VERIFY_TEMPLATE = STYLE + """
<div class="page">
  <p class="topbar"><a href="/">&larr; start over</a> &middot; iteration {{ iteration }}</p>

  <div class="verdict-banner {{ 'pass' if approved else 'fail' }}">
    <div class="verdict-label">Verdict</div>
    <div class="verdict-word">{{ 'APROBADO' if approved else 'RECHAZADO' }}</div>
    <div class="verdict-meta">patch applied: {{ fix_result.applied }} &middot; model: {{ fix_result.model }}</div>
  </div>

  {% if not fix_result.applied %}
    <div class="error-note">Patch not applied — {{ fix_result.reason }}</div>
  {% endif %}

  {% if fix_result.diff %}
    <h2>Diff</h2>
    <pre class="diffbox">{{ diff_html }}</pre>
  {% endif %}

  <h2>Findings before ({{ findings_before|length }})</h2>
  {% if findings_before %}
    {% for f in findings_before %}
    <div class="finding-card {{ f.severity }}">
      <span class="badge {{ f.severity }}">{{ f.severity }}</span>
      <span class="finding-title">{{ f.title }}</span>
      <span class="finding-loc">{{ f.file }}:{{ f.line }}</span>
    </div>
    {% endfor %}
  {% else %}
    <p class="empty-note">none</p>
  {% endif %}

  <h2>Findings after ({{ findings_after|length }})</h2>
  {% if findings_after %}
    {% for f in findings_after %}
    <div class="finding-card {{ f.severity }}">
      <span class="badge {{ f.severity }}">{{ f.severity }}</span>
      <span class="finding-title">{{ f.title }}</span>
      <span class="finding-loc">{{ f.file }}:{{ f.line }}</span>
    </div>
    {% endfor %}
  {% else %}
    <p class="empty-note">none</p>
  {% endif %}

  <h2>Functional verification</h2>
  {% if verify_result %}
    {% if verify_result.error %}
      <div class="error-note">{{ verify_result.error }}</div>
    {% endif %}
    <div class="indicator-row">
      <div class="indicator {{ 'ok' if verify_result.started else 'fail' }}">
        <span class="icon">{{ '✓' if verify_result.started else '✗' }}</span>
        <span class="label">Started</span>
      </div>
      <div class="indicator {{ 'ok' if verify_result.responded else 'fail' }}">
        <span class="icon">{{ '✓' if verify_result.responded else '✗' }}</span>
        <span class="label">Responded</span>
        <div class="sublabel">http {{ verify_result.http_status }}</div>
      </div>
      <div class="indicator {{ 'ok' if verify_result.functional_ok else 'fail' }}">
        <span class="icon">{{ '✓' if verify_result.functional_ok else '✗' }}</span>
        <span class="label">Functional</span>
      </div>
      <div class="indicator {{ 'ok' if verify_result.attack_blocked else 'fail' }}">
        <span class="icon">{{ '✓' if verify_result.attack_blocked else '✗' }}</span>
        <span class="label">Attack blocked</span>
      </div>
      <div class="indicator {{ 'ok' if verify_result.tests_passed else ('neutral' if verify_result.tests_passed is none else 'fail') }}">
        <span class="icon">{{ '✓' if verify_result.tests_passed else ('–' if verify_result.tests_passed is none else '✗') }}</span>
        <span class="label">Tests</span>
      </div>
    </div>
    <pre class="scrollbox">{{ verify_result.output }}</pre>
  {% else %}
    <p class="empty-note">Skipped — the patch did not compile, so no functional verification was run.</p>
  {% endif %}

  {% if not approved and next_finding %}
    <h2>Fix request <span class="finding-loc">for: {{ next_finding.title }} — {{ next_finding.file }}:{{ next_finding.line }}</span></h2>
    <p>Copy this prompt to Forge (or your model of choice), then paste back the corrected file below.</p>
    <pre class="codeblock scrollbox">{{ next_fix_request }}</pre>

    <form method="post" action="/verify">
      <input type="hidden" name="finding" value='{{ next_finding_json }}'>
      <input type="hidden" name="findings_before" value='{{ findings_after_json }}'>
      <input type="hidden" name="iteration" value="{{ next_iteration }}">
      <fieldset>
        <legend>Corrected code</legend>
        <textarea name="patched_code" rows="18" placeholder="Paste the corrected code here"></textarea>
      </fieldset>
      <button type="submit">Apply &amp; verify</button>
    </form>
  {% endif %}
</div>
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
        diff_html=_render_diff_html(fix_result.get("diff")),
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
