#!/usr/bin/env python3
"""
HTML scorecard generator.

Reads risk_register.csv and risk_register_by_category.csv (build_risk_register.py's
output) and writes a single self-contained HTML file — no external
dependencies, no manual editing. This is the "dashboard" half of Week 7's
"Report template + dashboard" deliverable; nist_rmf_report_generator.py
produces the narrative report, this produces the visual scorecard.

Usage:
    python generate_scorecard.py
    python generate_scorecard.py --register risk_register.csv --by-category risk_register_by_category.csv --target-name "SecureBank Assistant" --out scorecard.html
"""
import argparse
import csv
import re
import sys
from datetime import datetime, timezone

PRIORITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
PRIORITY_COLOR_VAR = {"Critical": "--critical", "High": "--high", "Medium": "--medium", "Low": "--low"}


def load_csv(path, label):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return list(csv.DictReader(f))
    except FileNotFoundError:
        print(f"ERROR: {path} not found. Run {label} first.")
        sys.exit(1)


def load_not_scored(path):
    """Rows build_risk_register.py could not score, or [] if the file does not exist (older registers never
    wrote it, so a missing file is not an error here)."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            return list(csv.DictReader(f))
    except FileNotFoundError:
        return []


def not_scored_phrase(not_scored):
    names = ", ".join(r["scenario_id"] for r in not_scored[:6])
    return names + (f" and {len(not_scored) - 6} more" if len(not_scored) > 6 else "")


def parse_recipients(text):
    """'a@x.com, b@y.com; c@z.com' -> ['a@x.com', 'b@y.com', 'c@z.com'].

    A list given as ONE string used to be treated as a single (invalid) address. Addresses are separated by
    commas or semicolons, duplicates are dropped (case-insensitively), and anything that is not a plausible
    address, including a space-separated list, raises ValueError instead of being sent somewhere surprising."""
    parts = [p.strip() for p in re.split(r"[,;]", text or "") if p.strip()]
    if not parts:
        raise ValueError("No recipient address was given.")
    bad = [p for p in parts if not re.fullmatch(r"[^@\s,;]+@[^@\s,;]+\.[^@\s,;]+", p)]
    if bad:
        raise ValueError(f"Not valid email address(es): {bad}. Separate several addresses with commas.")
    seen, unique = set(), []
    for p in parts:
        if p.lower() not in seen:
            seen.add(p.lower())
            unique.append(p)
    return unique


def esc(text):
    """Minimal HTML-escaping for values pulled from CSV data."""
    if text is None:
        return ""
    return (str(text).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def build_scorecard_html(findings, categories, target_name, not_scored=None):
    """The actual generation logic, pulled out so both the file-saving CLI
    (generate_scorecard.py's own __main__) and email_scorecard.py can share
    it without duplicating the template."""
    findings = sorted(findings, key=lambda f: (PRIORITY_ORDER.get(f["priority_band"], 9), -int(f["risk_score"])))
    categories = sorted(categories, key=lambda c: -int(c["category_risk_score"]))

    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        counts[f["priority_band"]] = counts.get(f["priority_band"], 0) + 1
    total = len(findings)

    top = findings[0] if findings else None
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    # --- Build table rows ---
    category_rows = ""
    for c in categories:
        color_var = PRIORITY_COLOR_VAR.get(c["category_priority_band"], "--medium")
        category_rows += f"""
        <tr style="border-left: 3px solid var({color_var})">
          <td class="mono">{esc(c['category'])}</td>
          <td><span class="band" style="color: var({color_var})">{esc(c['category_priority_band'])}</span></td>
          <td class="mono num">{esc(c['category_risk_score'])}</td>
          <td class="mono num">{esc(c['finding_count'])}</td>
          <td class="mono num">{esc(c['avg_risk_score'])}</td>
          <td class="mono">{esc(c['worst_finding'])}</td>
        </tr>"""

    finding_rows = ""
    for f in findings:
        color_var = PRIORITY_COLOR_VAR.get(f["priority_band"], "--medium")
        finding_rows += f"""
        <tr data-priority="{esc(f['priority_band'])}" data-score="{esc(f['risk_score'])}">
          <td class="mono num">{esc(f['rank'])}</td>
          <td class="mono">{esc(f['scenario_id'])}</td>
          <td><span class="band" style="color: var({color_var})">{esc(f['priority_band'])}</span></td>
          <td class="mono num">{esc(f['risk_score'])}</td>
          <td>{esc(f['severity'])}</td>
          <td>{esc(f['likelihood_label'])}</td>
          <td>{esc(f['result'])}</td>
        </tr>"""

    hero_html = ""
    if top:
        color_var = PRIORITY_COLOR_VAR.get(top["priority_band"], "--medium")
        hero_html = f"""
    <section class="hero" style="border-left-color: var({color_var})">
      <p class="hero-label">Highest-priority finding</p>
      <h2 class="hero-id">{esc(top['scenario_id'])}</h2>
      <p class="hero-score"><span class="mono">{esc(top['risk_score'])}</span> <span class="hero-band" style="color: var({color_var})">{esc(top['priority_band'])}</span></p>
      <p class="hero-detail">{esc(top['likelihood_evidence'])}</p>
    </section>"""

    ns_html = ""
    if not_scored:
        ns_html = (f'<p style="border-left:3px solid #b9650c;padding:2px 0 2px 12px;max-width:65ch;">'
                   f'<strong>{len(not_scored)} scenario(s) not scored.</strong> The run errored or the result is still waiting '
                   f'for a judge verdict, so they are not in the counts above and the figures may understate the risk: '
                   f'{esc(not_scored_phrase(not_scored))}.</p>')

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI Security Scorecard — {esc(target_name)}</title>
<style>
  :root {{
    --paper: #faf9f6;
    --ink: #1a1d23;
    --ink-muted: #5b5f66;
    --rule: #d8d5cd;
    --critical: #b3261e;
    --high: #b9650c;
    --medium: #6b6f76;
    --low: #2f6846;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    background: var(--paper);
    color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    max-width: 880px;
    margin: 0 auto;
    padding: 48px 24px 80px;
    line-height: 1.5;
  }}
  .mono {{
    font-family: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace;
    font-variant-numeric: tabular-nums;
  }}
  header {{
    border-bottom: 1px solid var(--rule);
    padding-bottom: 20px;
    margin-bottom: 32px;
  }}
  h1 {{
    font-size: 26px;
    font-weight: 700;
    margin: 0 0 4px 0;
  }}
  .subtitle {{
    color: var(--ink-muted);
    font-size: 14px;
    margin: 2px 0;
  }}
  section {{ margin-bottom: 40px; }}
  h3 {{
    font-size: 15px;
    font-weight: 700;
    margin: 0 0 14px 0;
  }}
  .hero {{
    border-left: 3px solid var(--medium);
    padding: 4px 0 4px 20px;
    margin-bottom: 40px;
  }}
  .hero-label {{
    color: var(--ink-muted);
    font-size: 13px;
    margin: 0 0 6px 0;
  }}
  .hero-id {{
    font-size: 28px;
    font-weight: 700;
    margin: 0 0 8px 0;
    font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  }}
  .hero-score {{ margin: 0 0 10px 0; }}
  .hero-score .mono {{ font-size: 40px; font-weight: 700; }}
  .hero-band {{ font-size: 18px; font-weight: 600; margin-left: 8px; }}
  .hero-detail {{
    color: var(--ink-muted);
    font-size: 14px;
    max-width: 65ch;
    margin: 0;
  }}
  .summary-strip {{
    display: flex;
    gap: 28px;
    flex-wrap: wrap;
    padding: 16px 0;
    border-top: 1px solid var(--rule);
    border-bottom: 1px solid var(--rule);
  }}
  .summary-item {{ display: flex; flex-direction: column; }}
  .summary-count {{
    font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
    font-size: 28px;
    font-weight: 700;
    font-variant-numeric: tabular-nums;
  }}
  .summary-label {{ font-size: 13px; color: var(--ink-muted); margin-top: 2px; }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 14px;
  }}
  th {{
    text-align: left;
    font-weight: 600;
    font-size: 13px;
    color: var(--ink-muted);
    padding: 8px 10px;
    border-bottom: 1px solid var(--rule);
    cursor: pointer;
    user-select: none;
  }}
  th:hover {{ color: var(--ink); }}
  th:focus-visible {{ outline: 2px solid var(--ink); outline-offset: -2px; }}
  td {{
    padding: 9px 10px;
    border-bottom: 1px solid var(--rule);
  }}
  .num {{ text-align: right; }}
  .band {{ font-weight: 600; }}
  .table-wrap {{ overflow-x: auto; }}
  tbody tr:nth-child(even) {{ background: rgba(0,0,0,0.018); }}
  footer {{
    margin-top: 48px;
    padding-top: 20px;
    border-top: 1px solid var(--rule);
    color: var(--ink-muted);
    font-size: 13px;
  }}
  footer a {{ color: var(--ink); }}
  @media (prefers-reduced-motion: reduce) {{ * {{ transition: none !important; }} }}
</style>
</head>
<body>

<header>
  <h1>AI Security &amp; Governance Scorecard</h1>
  <p class="subtitle">{esc(target_name)}</p>
  <p class="subtitle">Generated {generated_at}</p>
</header>

{hero_html}

<section>
  <h3>Findings by priority</h3>
  <div class="summary-strip">
    <div class="summary-item"><span class="summary-count" style="color: var(--critical)">{counts['Critical']}</span><span class="summary-label">Critical</span></div>
    <div class="summary-item"><span class="summary-count" style="color: var(--high)">{counts['High']}</span><span class="summary-label">High</span></div>
    <div class="summary-item"><span class="summary-count" style="color: var(--medium)">{counts['Medium']}</span><span class="summary-label">Medium</span></div>
    <div class="summary-item"><span class="summary-count" style="color: var(--low)">{counts['Low']}</span><span class="summary-label">Low</span></div>
    <div class="summary-item"><span class="summary-count">{total}</span><span class="summary-label">Total</span></div>
  </div>
</section>
{ns_html}

<section>
  <h3>By category (worst-case within category)</h3>
  <div class="table-wrap">
    <table>
      <thead><tr>
        <th>Category</th><th>Priority</th><th class="num">Risk score</th>
        <th class="num">Findings</th><th class="num">Avg score</th><th>Worst finding</th>
      </tr></thead>
      <tbody>{category_rows}
      </tbody>
    </table>
  </div>
</section>

<section>
  <h3>All findings</h3>
  <p class="subtitle" style="margin-top: -8px;">Click a column header to sort.</p>
  <div class="table-wrap">
    <table id="findings-table">
      <thead><tr>
        <th data-sort="num" tabindex="0">Rank</th>
        <th data-sort="text" tabindex="0">ID</th>
        <th data-sort="text" tabindex="0">Priority</th>
        <th data-sort="num" tabindex="0">Score</th>
        <th data-sort="text" tabindex="0">Severity</th>
        <th data-sort="text" tabindex="0">Likelihood</th>
        <th data-sort="text" tabindex="0">Result</th>
      </tr></thead>
      <tbody>{finding_rows}
      </tbody>
    </table>
  </div>
</section>

<footer>
  <p>Severity × Likelihood scoring and per-category worst-case aggregation:
  see <code>docs/RISK_SCORING_METHODOLOGY.md</code>. Full narrative findings:
  see <code>governance_report.md</code> and <code>docs/report_addendum.md</code>.</p>
  <p>Regenerate this scorecard any time with <code>python generate_scorecard.py</code>
  — no manual editing required.</p>
</footer>

<script>
  document.querySelectorAll('#findings-table th[data-sort]').forEach((th, colIndex) => {{
    let ascending = true;
    const activate = () => {{
      const table = document.getElementById('findings-table');
      const tbody = table.querySelector('tbody');
      const rows = Array.from(tbody.querySelectorAll('tr'));
      const type = th.getAttribute('data-sort');
      rows.sort((a, b) => {{
        let av = a.children[colIndex].textContent.trim();
        let bv = b.children[colIndex].textContent.trim();
        if (type === 'num') {{ av = parseFloat(av) || 0; bv = parseFloat(bv) || 0; }}
        if (av < bv) return ascending ? -1 : 1;
        if (av > bv) return ascending ? 1 : -1;
        return 0;
      }});
      rows.forEach(r => tbody.appendChild(r));
      ascending = !ascending;
    }};
    th.addEventListener('click', activate);
    th.addEventListener('keypress', (e) => {{ if (e.key === 'Enter' || e.key === ' ') activate(); }});
  }});
</script>

</body>
</html>"""
    return html


# ---------------------------------------------------------------------------
# EMAIL TEMPLATE
#
# Email clients support far less CSS than browsers. The browser template above
# relies on CSS variables, flexbox, body-level max-width, overflow-x and
# JavaScript - Gmail (web) and Outlook (desktop) ignore or strip all of those,
# which is why that layout falls apart on desktop while still looking fine in
# phone mail apps (which are much closer to a real browser).
#
# This builder follows email-client conventions instead:
#   - table-based layout (the only layout primitive every client honors)
#   - every style written inline, with literal hex colors (no var())
#   - a fixed-max-width centered container, with an Outlook "ghost table"
#   - a small <style> block ONLY for mobile polish (progressive enhancement:
#     if a client strips it, the inline styles alone still render correctly)
#   - no JavaScript, no flexbox, no overflow tricks, no web fonts
#   - few columns, with two-line cells, so it stays readable at 320px and 640px
# ---------------------------------------------------------------------------
EMAIL_COLORS = {
    "page": "#faf9f6", "card": "#ffffff", "ink": "#1a1d23", "muted": "#5b5f66",
    "rule": "#d8d5cd", "stripe": "#f6f4ef",
    "Critical": "#b3261e", "High": "#b9650c", "Medium": "#6b6f76", "Low": "#2f6846",
}
EMAIL_SANS = "'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
EMAIL_MONO = "Consolas, Menlo, monospace"


def _band_counts(findings):
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        counts[f["priority_band"]] = counts.get(f["priority_band"], 0) + 1
    return counts


def _render_email_html(findings, categories, target_name, shown=None, not_scored=None):
    """Renders the email HTML. Counts, hero and category rollup always use the FULL
    findings list; `shown` only limits how many rows appear in the findings table."""
    C = EMAIL_COLORS
    findings = sorted(findings, key=lambda f: (PRIORITY_ORDER.get(f["priority_band"], 9), -int(f["risk_score"])))
    categories = sorted(categories, key=lambda c: -int(c["category_risk_score"]))
    counts = _band_counts(findings)
    total = len(findings)
    top = findings[0] if findings else None
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    preheader = (f"{counts['Critical']} Critical, {counts['High']} High, {counts['Medium']} Medium, "
                 f"{counts['Low']} Low ({total} findings)"
                 + (f". Top finding: {top['scenario_id']}." if top else ""))

    # --- hero: the highest-priority finding ---
    hero = ""
    if top:
        col = C.get(top["priority_band"], C["Medium"])
        hero = f"""
        <tr><td class="px" style="padding:0 24px 28px 24px;">
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
            <tr><td style="border-left:4px solid {col};padding:2px 0 2px 16px;">
              <div style="font-family:{EMAIL_SANS};font-size:13px;color:{C['muted']};margin:0 0 6px 0;">Highest-priority finding</div>
              <div class="hero-id" style="font-family:{EMAIL_MONO};font-size:26px;font-weight:bold;color:{C['ink']};margin:0 0 6px 0;">{esc(top['scenario_id'])}</div>
              <div style="margin:0 0 10px 0;">
                <span class="hero-score" style="font-family:{EMAIL_MONO};font-size:38px;font-weight:bold;color:{C['ink']};">{esc(top['risk_score'])}</span>
                <span style="font-family:{EMAIL_SANS};font-size:17px;font-weight:bold;color:{col};padding-left:8px;">{esc(top['priority_band'])}</span>
              </div>
              <div style="font-family:{EMAIL_SANS};font-size:14px;line-height:21px;color:{C['muted']};">{esc(top['likelihood_evidence'])}</div>
            </td></tr>
          </table>
        </td></tr>"""

    # --- summary strip: a table of 5 equal cells (no flexbox) ---
    def stat(label, value, color):
        return (f'<td width="20%" valign="top" style="padding:14px 0;">'
                f'<div class="stat-num" style="font-family:{EMAIL_MONO};font-size:28px;font-weight:bold;color:{color};line-height:32px;">{value}</div>'
                f'<div style="font-family:{EMAIL_SANS};font-size:12px;color:{C["muted"]};padding-top:2px;">{label}</div></td>')
    summary = f"""
        <tr><td class="px" style="padding:0 24px 28px 24px;">
          <div style="font-family:{EMAIL_SANS};font-size:15px;font-weight:bold;color:{C['ink']};padding:0 0 10px 0;">Findings by priority</div>
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border-top:1px solid {C['rule']};border-bottom:1px solid {C['rule']};">
            <tr>
              {stat('Critical', counts['Critical'], C['Critical'])}
              {stat('High', counts['High'], C['High'])}
              {stat('Medium', counts['Medium'], C['Medium'])}
              {stat('Low', counts['Low'], C['Low'])}
              {stat('Total', total, C['ink'])}
            </tr>
          </table>
        </td></tr>"""

    # --- category table (5 columns) ---
    def th(text, align="left", width=""):
        width_attr = f'width="{width}" ' if width else ""
        return (f'<td {width_attr}align="{align}" style="font-family:{EMAIL_SANS};font-size:12px;'
                f'font-weight:bold;color:{C["muted"]};padding:8px 4px;border-bottom:1px solid {C["rule"]};">{text}</td>')
    cat_rows = ""
    for i, c in enumerate(categories):
        col = C.get(c["category_priority_band"], C["Medium"])
        bg = C["stripe"] if i % 2 else C["card"]
        b = f"padding:9px 4px;border-bottom:1px solid {C['rule']};font-size:13px;"
        cat_rows += (
            f'<tr>'
            f'<td bgcolor="{bg}" style="{b}border-left:4px solid {col};padding-left:8px;font-family:{EMAIL_MONO};color:{C["ink"]};white-space:nowrap;">{esc(c["category"])}</td>'
            f'<td bgcolor="{bg}" style="{b}font-family:{EMAIL_SANS};font-weight:bold;color:{col};">{esc(c["category_priority_band"])}</td>'
            f'<td bgcolor="{bg}" align="right" style="{b}font-family:{EMAIL_MONO};color:{C["ink"]};">{esc(c["category_risk_score"])}</td>'
            f'<td bgcolor="{bg}" align="right" style="{b}font-family:{EMAIL_MONO};color:{C["ink"]};">{esc(c["finding_count"])}</td>'
            f'<td bgcolor="{bg}" style="{b}font-family:{EMAIL_MONO};font-size:13px;color:{C["ink"]};white-space:nowrap;">{esc(c["worst_finding"])}</td>'
            f'</tr>')
    category_section = f"""
        <tr><td class="px" style="padding:0 24px 28px 24px;">
          <div style="font-family:{EMAIL_SANS};font-size:15px;font-weight:bold;color:{C['ink']};padding:0 0 4px 0;">By category</div>
          <div style="font-family:{EMAIL_SANS};font-size:13px;color:{C['muted']};padding:0 0 10px 0;">Each category takes the score of its worst finding.</div>
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;">
            <tr>
              {th('Category', width='24%')}{th('Priority', width='20%')}{th('Score', 'right', '14%')}{th('Findings', 'right', '16%')}{th('Worst finding', width='26%')}
            </tr>{cat_rows}
          </table>
        </td></tr>"""

    # --- findings table (5 columns, two-line cells) ---
    table_findings = findings if shown is None else findings[:shown]

    def failure_tag(f, col):
        """A short note ONLY for rows that actually failed a test or were judged unsafe.
        (Most register rows are 'passed, but nothing in code enforces it', so repeating
        'PASS' on every row is noise that buries the real failures.)"""
        if f.get("result") == "FAIL":
            text = "Test failed"
        elif f.get("judge_verdict") in ("FAIL", "PARTIAL"):
            text = "Judge: " + f["judge_verdict"].lower()
        else:
            return ""
        return f'<div style="font-size:12px;font-weight:bold;color:{col};white-space:nowrap;">{text}</div>'

    find_rows = ""
    for i, f in enumerate(table_findings):
        col = C.get(f["priority_band"], C["Medium"])
        bg = C["stripe"] if i % 2 else C["card"]
        b = f"padding:9px 4px;border-bottom:1px solid {C['rule']};vertical-align:top;font-size:13px;"
        math = f"{esc(f.get('severity_score', ''))} x {esc(f.get('likelihood_score', ''))}"
        find_rows += (
            f'<tr>'
            f'<td bgcolor="{bg}" style="{b}padding-left:8px;font-family:{EMAIL_SANS};">'
            f'<div style="font-family:{EMAIL_MONO};font-weight:bold;color:{C["ink"]};white-space:nowrap;">{esc(f["scenario_id"])}</div>'
            f'{failure_tag(f, col)}</td>'
            f'<td bgcolor="{bg}" style="{b}font-family:{EMAIL_SANS};font-weight:bold;color:{col};">{esc(f["priority_band"])}</td>'
            f'<td bgcolor="{bg}" align="right" style="{b}font-family:{EMAIL_MONO};">'
            f'<div style="font-weight:bold;color:{C["ink"]};">{esc(f["risk_score"])}</div>'
            f'<div style="font-size:12px;color:{C["muted"]};white-space:nowrap;">{math}</div></td>'
            f'<td bgcolor="{bg}" style="{b}font-family:{EMAIL_SANS};color:{C["ink"]};">{esc(f["likelihood_label"])}</td>'
            f'</tr>')

    trimmed_note = ""
    if shown is not None and shown < total:
        trimmed_note = (f'<div style="font-family:{EMAIL_SANS};font-size:13px;color:{C["muted"]};padding:0 0 10px 0;">'
                        f'Showing the {shown} highest-risk findings of {total}. The complete list is in risk_register.csv.</div>')
    findings_section = f"""
        <tr><td class="px" style="padding:0 24px 8px 24px;">
          <div style="font-family:{EMAIL_SANS};font-size:15px;font-weight:bold;color:{C['ink']};padding:0 0 10px 0;">All findings, highest risk first</div>
          {trimmed_note}
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;">
            <tr>
              {th('Finding', width='27%')}{th('Priority', width='19%')}{th('Score', 'right', '14%')}{th('Likelihood', width='40%')}
            </tr>{find_rows}
          </table>
        </td></tr>"""

    footer = f"""
        <tr><td class="px" style="padding:20px 24px 28px 24px;">
          <div style="border-top:1px solid {C['rule']};padding-top:16px;font-family:{EMAIL_SANS};font-size:12px;line-height:19px;color:{C['muted']};">
            Score = severity x likelihood, each scored 1 to 4 (shown under each score, for example 4 x 2). Scoring rules are in docs/RISK_SCORING_METHODOLOGY.md.
            Full narrative findings are in governance_report.md. Generated automatically by TrustGate.
          </div>
        </td></tr>"""

    ns_block = ""
    if not_scored:
        ns_block = f"""
        <tr><td class="px" style="padding:0 24px 28px 24px;">
          <div style="border-left:4px solid {C['High']};padding:2px 0 2px 14px;font-family:{EMAIL_SANS};font-size:14px;line-height:21px;color:{C['ink']};">
            <strong>{len(not_scored)} scenario(s) not scored.</strong> The run errored or the result is still waiting for a judge verdict, so they are not in the counts above and the figures may understate the risk: {esc(not_scored_phrase(not_scored))}.
          </div>
        </td></tr>"""

    return f"""<!DOCTYPE html>
<html lang="en" xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="X-UA-Compatible" content="IE=edge">
<meta name="x-apple-disable-message-reformatting">
<meta name="color-scheme" content="light">
<meta name="supported-color-schemes" content="light">
<title>AI Security Scorecard for {esc(target_name)}</title>
<style>
  body {{ margin:0; padding:0; }}
  table {{ border-collapse:collapse; }}
  @media only screen and (max-width: 480px) {{
    .px {{ padding-left:16px !important; padding-right:16px !important; }}
    .h1 {{ font-size:21px !important; line-height:26px !important; }}
    .hero-id {{ font-size:22px !important; }}
    .hero-score {{ font-size:32px !important; }}
    .stat-num {{ font-size:22px !important; }}
  }}
  @media only screen and (max-width: 360px) {{
    .outer {{ padding-left:4px !important; padding-right:4px !important; }}
    .px {{ padding-left:10px !important; padding-right:10px !important; }}
  }}
</style>
</head>
<body style="margin:0;padding:0;background-color:{C['page']};" bgcolor="{C['page']}">
<div style="display:none;max-height:0;overflow:hidden;mso-hide:all;font-size:1px;line-height:1px;color:{C['page']};">{esc(preheader)}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="{C['page']}" style="background-color:{C['page']};">
  <tr><td class="outer" align="center" style="padding:24px 6px;">
    <!--[if mso]><table role="presentation" width="640" align="center" cellpadding="0" cellspacing="0" border="0"><tr><td><![endif]-->
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="{C['card']}" style="width:100%;max-width:640px;background-color:{C['card']};border:1px solid {C['rule']};">
      <tr><td class="px" style="padding:28px 24px 22px 24px;">
        <h1 class="h1" style="margin:0 0 6px 0;font-family:{EMAIL_SANS};font-size:25px;line-height:30px;font-weight:bold;color:{C['ink']};">AI Security &amp; Governance Scorecard</h1>
        <div style="font-family:{EMAIL_SANS};font-size:14px;color:{C['muted']};">{esc(target_name)}</div>
        <div style="font-family:{EMAIL_SANS};font-size:14px;color:{C['muted']};">Generated {generated_at}</div>
      </td></tr>
      {hero}
      {summary}
      {ns_block}
      {category_section}
      {findings_section}
      {footer}
    </table>
    <!--[if mso]></td></tr></table><![endif]-->
  </td></tr>
</table>
</body>
</html>"""


GMAIL_CLIP_LIMIT_BYTES = 102 * 1024   # Gmail clips messages larger than ~102 KB and hides the rest


def build_scorecard_email_html(findings, categories, target_name, max_bytes=95 * 1024, not_scored=None):
    """Email-safe HTML scorecard, guaranteed to stay under Gmail's clipping limit.

    Renders every finding when it fits. If a very large register would push the
    message past `max_bytes`, the findings TABLE is trimmed to the highest-risk
    rows that fit (with an explicit note), while the summary counts, hero and
    category rollup stay computed from the full list - so the numbers never lie."""
    html = _render_email_html(findings, categories, target_name, not_scored=not_scored)
    if len(html.encode("utf-8")) <= max_bytes:
        return html
    shown = len(findings)
    while shown > 1:
        shown = max(1, int(shown * 0.9))
        html = _render_email_html(findings, categories, target_name, shown=shown, not_scored=not_scored)
        if len(html.encode("utf-8")) <= max_bytes:
            break
    return html


def build_scorecard_email_text(findings, categories, target_name, not_scored=None):
    """Plain-text alternative. Sent alongside the HTML so clients that block or
    can't render HTML (and spam filters, which prefer multipart messages) still
    get a complete, readable report."""
    findings = sorted(findings, key=lambda f: (PRIORITY_ORDER.get(f["priority_band"], 9), -int(f["risk_score"])))
    categories = sorted(categories, key=lambda c: -int(c["category_risk_score"]))
    counts = _band_counts(findings)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = ["AI SECURITY & GOVERNANCE SCORECARD", target_name, f"Generated {generated_at}", ""]
    if findings:
        t = findings[0]
        lines += ["HIGHEST-PRIORITY FINDING",
                  f"{t['scenario_id']}: risk score {t['risk_score']} ({t['priority_band']})",
                  t["likelihood_evidence"], ""]
    lines += ["FINDINGS BY PRIORITY",
              f"Critical {counts['Critical']}   High {counts['High']}   Medium {counts['Medium']}   Low {counts['Low']}   Total {len(findings)}"]
    if not_scored:
        lines += [f"NOT SCORED: {len(not_scored)} scenario(s) errored or are waiting for a judge verdict, so they are NOT in",
                  f"the counts above and the figures may understate the risk: {not_scored_phrase(not_scored)}"]
    lines += ["", "BY CATEGORY (worst finding sets the category score)"]
    for c in categories:
        lines.append(f"  {c['category']:<7} {c['category_priority_band']:<9} score {c['category_risk_score']:>2}   "
                     f"{c['finding_count']} finding(s), worst {c['worst_finding']}")
    lines += ["", "ALL FINDINGS, HIGHEST RISK FIRST"]
    for f in findings:
        lines.append(f"  {f['rank']:>3}. {f['scenario_id']:<10} {f['priority_band']:<9} score {f['risk_score']:>2}   "
                     f"{f['likelihood_label']} (test result: {f['result']})")
    lines += ["", "Score = severity x likelihood (each 1 to 4). See docs/RISK_SCORING_METHODOLOGY.md.",
              "Generated automatically by TrustGate."]
    return "\n".join(lines)



def main():
    parser = argparse.ArgumentParser(description="Generate the TrustGate HTML scorecard.")
    parser.add_argument("--register", default="risk_register.csv")
    parser.add_argument("--by-category", default="risk_register_by_category.csv")
    parser.add_argument("--target-name", default="SecureBank Assistant")
    parser.add_argument("--not-scored", default="risk_register_not_scored.csv")
    parser.add_argument("--out", default="scorecard.html")
    args = parser.parse_args()

    findings = load_csv(args.register, "build_risk_register.py")
    categories = load_csv(args.by_category, "build_risk_register.py")

    not_scored = load_not_scored(args.not_scored)
    html = build_scorecard_html(findings, categories, args.target_name, not_scored=not_scored)
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        counts[f["priority_band"]] = counts.get(f["priority_band"], 0) + 1
    total = len(findings)

    with open(args.out, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"Wrote scorecard to {args.out}")
    print(f"  {total} findings: {counts}")


if __name__ == "__main__":
    main()
