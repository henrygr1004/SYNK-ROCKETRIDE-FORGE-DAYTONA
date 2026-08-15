"""Minimal Flask portal wrapping the audit pipeline: scan -> build fix request -> apply fix -> verify."""

import json
import shutil
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, render_template_string, request
from markupsafe import Markup, escape

sys.path.insert(0, str(Path(__file__).parent / "src"))

from scan import scan
from remediate import apply_fix, build_fix_request
from verify import verify
from ledger import append_entry, compute_stats, read_entries

app = Flask(__name__)

SUBMISSIONS_DIR = Path("submissions")
SUBMISSION_MAX_AGE_SECONDS = 3600


def _cleanup_old_submissions(max_age_seconds: int = SUBMISSION_MAX_AGE_SECONDS) -> None:
    if not SUBMISSIONS_DIR.exists():
        return
    now = time.time()
    for entry in SUBMISSIONS_DIR.iterdir():
        if not entry.is_dir():
            continue
        try:
            age = now - entry.stat().st_mtime
        except OSError:
            continue
        if age > max_age_seconds:
            shutil.rmtree(entry, ignore_errors=True)


def _submission_dirs(submission_id: str) -> tuple[str, str]:
    submission_dir = SUBMISSIONS_DIR / submission_id
    target_dir = str(submission_dir) + "/"
    evidence_dir = str(submission_dir / "evidence") + "/"
    return target_dir, evidence_dir

LOGO_SVG = """<svg class="logo" width="40" height="40" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
  <path d="M12 2 L20 5 V11 C20 16.5 16.5 20.5 12 22 C7.5 20.5 4 16.5 4 11 V5 Z" fill="#1a56db"/>
  <path d="M8 12 L11 15 L16 9" stroke="#ffffff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" fill="none"/>
</svg>"""

STEPS = """
<div class="steps">
  <div class="step {{ 'current' if active_step == 1 else '' }}">
    <div class="step-circle">1</div>
    <div class="step-label">Scan</div>
  </div>
  <div class="step-line"></div>
  <div class="step {{ 'current' if active_step == 2 else '' }}">
    <div class="step-circle">2</div>
    <div class="step-label">Remediate</div>
  </div>
  <div class="step-line"></div>
  <div class="step {{ 'current' if active_step == 3 else '' }}">
    <div class="step-circle">3</div>
    <div class="step-label">Verify</div>
  </div>
</div>
"""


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

  .brand { display: flex; align-items: center; gap: 0.75rem; }
  .brand .logo { flex: none; }

  .tagline { color: var(--muted); font-size: 1.05rem; margin: 0.4rem 0 0; }

  h1 { font-size: 2.25rem; margin: 0; letter-spacing: -0.01em; }
  h2 { font-size: 1.35rem; margin: 2.25rem 0 0.75rem; }
  p { margin: 0.5rem 0; }

  /* Step indicator */
  .steps {
    display: flex;
    align-items: flex-start;
    justify-content: center;
    margin: 2rem 0 2.25rem;
  }
  .step {
    display: flex;
    flex-direction: column;
    align-items: center;
    color: var(--muted);
    width: 90px;
  }
  .step.current { color: var(--accent); font-weight: 800; }
  .step-circle {
    width: 34px;
    height: 34px;
    border-radius: 50%;
    border: 2px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: center;
    font-weight: 700;
    font-size: 0.95rem;
    background: var(--panel);
    color: var(--muted);
    margin-bottom: 0.4rem;
  }
  .step.current .step-circle {
    border-color: var(--accent);
    background: var(--accent);
    color: #fff;
  }
  .step-label { font-size: 0.85rem; letter-spacing: 0.02em; }
  .step-line {
    width: 50px;
    height: 2px;
    background: var(--border);
    margin-top: 16px;
  }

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

  /* Platform activity panel */
  .platform-row {
    display: flex;
    flex-wrap: wrap;
    gap: 0.85rem;
    margin: 0 0 2rem;
  }
  .platform-card {
    flex: 1 1 190px;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 1.1rem 1.15rem;
  }
  .platform-card-head {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    margin-bottom: 0.3rem;
  }
  .platform-dot {
    width: 10px;
    height: 10px;
    border-radius: 50%;
    background: var(--muted);
    flex: none;
  }
  .platform-dot.active { background: var(--pass); }
  .platform-name { font-weight: 800; font-size: 1rem; }
  .platform-role {
    color: var(--muted);
    font-size: 0.8rem;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    margin-bottom: 0.55rem;
  }
  .platform-detail { font-size: 0.87rem; color: #33363d; line-height: 1.45; }

  /* Ledger stats */
  .stat-row {
    display: flex;
    flex-wrap: wrap;
    gap: 0.85rem;
    margin: 0 0 2rem;
  }
  .stat-card {
    flex: 1 1 170px;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 1.25rem 1.1rem;
    text-align: center;
  }
  .stat-card .stat-value { font-size: 2.1rem; font-weight: 800; color: var(--accent); line-height: 1; margin-bottom: 0.35rem; }
  .stat-card .stat-label { font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.03em; }
  .stat-card.wide { flex-basis: 100%; text-align: left; }
  .stat-card.wide .stat-value { text-align: left; }

  .rule-list { list-style: none; margin: 0.5rem 0 0; padding: 0; }
  .rule-list li { display: flex; justify-content: space-between; padding: 0.35rem 0; border-bottom: 1px solid var(--border); font-size: 0.92rem; }
  .rule-list li:last-child { border-bottom: none; }
  .rule-count { font-weight: 800; color: var(--accent); }

  .table-wrap { overflow-x: auto; border-radius: 12px; border: 1px solid var(--border); }
  .ledger-table { width: 100%; border-collapse: collapse; background: var(--panel); }
  .ledger-table th, .ledger-table td { padding: 0.75rem 0.9rem; text-align: left; border-bottom: 1px solid var(--border); font-size: 0.9rem; white-space: nowrap; }
  .ledger-table th {
    background: #f4f4f2;
    font-size: 0.76rem;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    color: var(--muted);
  }
  .ledger-table tr:last-child td { border-bottom: none; }
  .ledger-verdict { font-weight: 800; }
  .ledger-verdict.pass { color: var(--pass); }
  .ledger-verdict.fail { color: var(--fail); }
  .ledger-check { font-weight: 800; font-size: 1.1rem; }
  .ledger-check.ok { color: var(--pass); }
  .ledger-check.fail { color: var(--fail); }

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
  <p class="topbar"><a href="/ledger">audit ledger &rarr;</a></p>
  <div class="brand">
    """ + LOGO_SVG + """
    <h1>AI Code Audit Portal</h1>
  </div>
  <p class="tagline">Submit AI-generated Python code. Get a verdict backed by real sandbox execution.</p>
""" + STEPS + """
  <form method="post" action="/analyze" enctype="multipart/form-data">
    <fieldset>
      <legend>Paste code</legend>
      <textarea name="code" rows="18" placeholder="from flask import Flask, request

app = Flask(__name__)

@app.route('/download')
def download():
    filename = request.args.get('filename')
    return open(f'files/{filename}').read()"></textarea>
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
  <p class="topbar"><a href="/">&larr; start over</a> &middot; <a href="/ledger">audit ledger</a></p>
  <div class="brand">
    """ + LOGO_SVG + """
    <h1>Scan results</h1>
  </div>
""" + STEPS + """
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
      <input type="hidden" name="submission_id" value="{{ submission_id }}">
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
  <p class="topbar"><a href="/">&larr; start over</a> &middot; iteration {{ iteration }} &middot; <a href="/ledger">audit ledger</a></p>
  <div class="brand">
    """ + LOGO_SVG + """
    <h1>Certificate</h1>
  </div>
""" + STEPS + """
  <h2>Platform activity</h2>
  <div class="platform-row">
    {% for p in platforms %}
    <div class="platform-card">
      <div class="platform-card-head">
        <span class="platform-dot {{ 'active' if p.active else '' }}"></span>
        <span class="platform-name">{{ p.name }}</span>
      </div>
      <div class="platform-role">{{ p.role }}</div>
      <div class="platform-detail">{{ p.detail }}</div>
    </div>
    {% endfor %}
  </div>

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
      <input type="hidden" name="submission_id" value="{{ submission_id }}">
      <fieldset>
        <legend>Corrected code</legend>
        <textarea name="patched_code" rows="18" placeholder="Paste the corrected code here"></textarea>
      </fieldset>
      <button type="submit">Apply &amp; verify</button>
    </form>
  {% endif %}
</div>
"""

LEDGER_TEMPLATE = STYLE + """
<div class="page">
  <p class="topbar"><a href="/">&larr; start over</a></p>
  <div class="brand">
    """ + LOGO_SVG + """
    <h1>Audit Ledger</h1>
  </div>
  <p class="tagline">Aggregate history of every verification this portal has run.</p>

  {% if stats.total == 0 %}
    <p class="empty-note">No verifications recorded yet — run a patch through the certificate view to start the ledger.</p>
  {% else %}
    <div class="stat-row">
      <div class="stat-card">
        <div class="stat-value">{{ stats.total }}</div>
        <div class="stat-label">Total verifications</div>
      </div>
      <div class="stat-card">
        <div class="stat-value">{{ (stats.approval_rate * 100)|round(1) }}%</div>
        <div class="stat-label">Approval rate</div>
      </div>
      <div class="stat-card">
        <div class="stat-value">{{ stats.avg_iterations_to_approve|round(1) if stats.avg_iterations_to_approve is not none else '—' }}</div>
        <div class="stat-label">Avg. iterations to approve</div>
      </div>
      <div class="stat-card">
        <div class="stat-value">{{ stats.avg_scan_duration|round(2) if stats.avg_scan_duration is not none else '—' }}s</div>
        <div class="stat-label">Avg. scan time</div>
      </div>
      <div class="stat-card">
        <div class="stat-value">{{ stats.avg_verify_duration|round(2) if stats.avg_verify_duration is not none else '—' }}s</div>
        <div class="stat-label">Avg. verify time</div>
      </div>
      <div class="stat-card">
        <div class="stat-value">{{ stats.security_passed_functional_failed }}</div>
        <div class="stat-label">Security passed, functionality failed</div>
      </div>
      <div class="stat-card">
        <div class="stat-value">{{ stats.attack_still_passing }}</div>
        <div class="stat-label">Attack still passing after patch</div>
      </div>
      <div class="stat-card wide">
        <div class="stat-label">Most frequent vulnerability rules</div>
        {% if stats.top_rules %}
        <ul class="rule-list">
          {% for rule_id, count in stats.top_rules %}
          <li><span>{{ rule_id }}</span><span class="rule-count">{{ count }}</span></li>
          {% endfor %}
        </ul>
        {% else %}
        <p class="empty-note">none</p>
        {% endif %}
      </div>
    </div>

    <h2>History</h2>
    <div class="table-wrap">
      <table class="ledger-table">
        <thead>
          <tr>
            <th>Date</th>
            <th>Verdict</th>
            <th>Findings before</th>
            <th>Findings after</th>
            <th>Functional</th>
            <th>Attack blocked</th>
          </tr>
        </thead>
        <tbody>
          {% for e in entries %}
          <tr>
            <td>{{ e.timestamp }}</td>
            <td><span class="ledger-verdict {{ 'pass' if e.approved else 'fail' }}">{{ 'APPROVED' if e.approved else 'REJECTED' }}</span></td>
            <td>{{ e.findings_before|length }}</td>
            <td>{{ e.findings_after|length }}</td>
            <td><span class="ledger-check {{ 'ok' if e.functional_ok else 'fail' }}">{{ '✓' if e.functional_ok else '✗' }}</span></td>
            <td><span class="ledger-check {{ 'ok' if e.attack_blocked else 'fail' }}">{{ '✓' if e.attack_blocked else '✗' }}</span></td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
  {% endif %}
</div>
"""


@app.route("/", methods=["GET"])
def index():
    return render_template_string(INDEX_TEMPLATE, active_step=1)


@app.route("/ledger", methods=["GET"])
def ledger_view():
    stats = compute_stats()
    entries = sorted(read_entries(), key=lambda e: e.get("timestamp", ""), reverse=True)
    return render_template_string(LEDGER_TEMPLATE, stats=stats, entries=entries)


@app.route("/analyze", methods=["POST"])
def analyze():
    _cleanup_old_submissions()

    submission_id = uuid.uuid4().hex[:8]
    submission_dir = SUBMISSIONS_DIR / submission_id
    submission_dir.mkdir(parents=True, exist_ok=True)
    target_dir, evidence_dir = _submission_dirs(submission_id)

    uploaded = request.files.get("file")
    if uploaded and uploaded.filename:
        code = uploaded.read().decode("utf-8")
    else:
        code = request.form.get("code", "")

    target_path = submission_dir / "app.py"
    target_path.write_text(code)

    findings = scan(target_dir=target_dir)

    finding = None
    fix_request = None
    if findings:
        finding = findings[0]
        fix_request = build_fix_request(finding, target_dir=target_dir, evidence_dir=evidence_dir)

    return render_template_string(
        ANALYZE_TEMPLATE,
        findings=findings,
        finding=finding,
        fix_request=fix_request,
        finding_json=json.dumps(finding) if finding else "",
        findings_before_json=json.dumps(findings),
        submission_id=submission_id,
        active_step=1,
    )


@app.route("/verify", methods=["POST"])
def do_verify():
    patched_code = request.form.get("patched_code", "")
    finding_raw = request.form.get("finding", "")
    findings_before_raw = request.form.get("findings_before", "[]")
    iteration = int(request.form.get("iteration", "1"))
    submission_id = request.form.get("submission_id", "")

    finding = json.loads(finding_raw) if finding_raw else None
    findings_before = json.loads(findings_before_raw) if findings_before_raw else []

    if finding is None or not submission_id:
        return "No finding to apply — analyze code first.", 400

    submission_dir = SUBMISSIONS_DIR / submission_id
    if not submission_dir.is_dir():
        return "Unknown or expired submission — analyze code first.", 400
    target_dir, evidence_dir = _submission_dirs(submission_id)

    fix_result = apply_fix(finding, patched_code, target_dir=target_dir, evidence_dir=evidence_dir)

    scan_start = time.time()
    findings_after = scan(target_dir=target_dir)
    scan_duration = time.time() - scan_start

    verify_result = None
    verify_duration = None
    if fix_result["applied"]:
        verify_start = time.time()
        verify_result = verify(patched_code, evidence_dir=evidence_dir)
        verify_duration = time.time() - verify_start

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
        next_fix_request = build_fix_request(next_finding, target_dir=target_dir, evidence_dir=evidence_dir)

    platforms = [
        {
            "name": "Snyk Code",
            "role": "Detection",
            "active": True,
            "detail": (
                f"{len(findings_before)} finding(s) before this patch, "
                f"{len(findings_after)} remaining after — re-scan took {scan_duration:.2f}s"
            ),
        },
        {
            "name": "Daytona",
            "role": "Sandbox verification",
            "active": verify_result is not None,
            "detail": (
                f"isolated sandbox created and torn down, 2 HTTP requests fired "
                f"(benign + attack) — {verify_duration:.2f}s total"
                if verify_result is not None
                else "not run this session — the patch did not compile, so no sandbox was created"
            ),
        },
        {
            "name": "Forge",
            "role": "Development",
            "active": False,
            "detail": "This portal's intent, PRD, and architecture were designed in Forge. Static — no session metrics.",
        },
        {
            "name": "RocketRide",
            "role": "Remediation engine",
            "active": False,
            "detail": "Configured but not active this session — SDK and credentials ready.",
        },
    ]

    append_entry({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "submission_id": submission_id,
        "iteration": iteration,
        "approved": approved,
        "findings_before": [
            {"rule_id": f.get("rule_id"), "severity": f.get("severity")} for f in findings_before
        ],
        "findings_after": [
            {"rule_id": f.get("rule_id"), "severity": f.get("severity")} for f in findings_after
        ],
        "patch_applied": fix_result["applied"],
        "functional_ok": verify_result.get("functional_ok") if verify_result else None,
        "attack_blocked": verify_result.get("attack_blocked") if verify_result else None,
        "scan_duration": scan_duration,
        "verify_duration": verify_duration,
    })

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
        active_step=3,
        platforms=platforms,
        submission_id=submission_id,
    )


if __name__ == "__main__":
    app.run(port=8000, debug=False)
