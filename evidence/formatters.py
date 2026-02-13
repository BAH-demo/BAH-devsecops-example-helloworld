import json
import html
from datetime import datetime, timezone
from typing import Any


def format_markdown(evidence: dict[str, Any]) -> str:
    lines = []
    lines.append("# Body of Evidence - Change Request Report")
    lines.append("")
    lines.append(f"**Generated:** {evidence['metadata']['generated_at']}")
    lines.append(f"**Repository:** {evidence['metadata']['repository']}")
    lines.append(f"**Branch:** {evidence['metadata']['branch']}")
    lines.append(f"**Base Reference:** {evidence['metadata']['base_ref']}")
    lines.append("")
    lines.append("---")
    lines.append("")

    lines.append("## 1. Executive Summary")
    lines.append("")
    lines.append(evidence["executive_summary"])
    lines.append("")

    risk = evidence["risk_assessment"]
    risk_emoji = {"LOW": "🟢", "MODERATE": "🟡", "HIGH": "🟠", "CRITICAL": "🔴"}.get(risk["risk_level"], "⚪")
    lines.append(f"**Overall Risk: {risk_emoji} {risk['risk_level']}** (Score: {risk['total_score']}/{risk['max_score']})")
    lines.append(f"> {risk['risk_description']}")
    lines.append("")

    lines.append("## 2. Files Changed")
    lines.append("")
    categories = {}
    for f in evidence["files_changed"]:
        cat = f["category"]
        if cat not in categories:
            categories[cat] = []
        categories[cat].append(f)

    for cat, files in sorted(categories.items()):
        lines.append(f"### {cat.replace('_', ' ').title()} ({len(files)} file(s))")
        lines.append("")
        lines.append("| File | Additions | Deletions |")
        lines.append("|------|-----------|-----------|")
        for f in files:
            lines.append(f"| `{f['path']}` | +{f['additions']} | -{f['deletions']} |")
        lines.append("")

    lines.append("## 3. Dependency Analysis")
    lines.append("")
    if evidence["dependency_changes"]:
        for dep_change in evidence["dependency_changes"]:
            lines.append(f"### {dep_change['file']} ({dep_change['type']})")
            lines.append("")
            if dep_change["added"]:
                lines.append("**Added Dependencies:**")
                lines.append("")
                for name, info in dep_change["added"].items():
                    lines.append(f"- `{name}` @ {info['version']} (scope: {info['scope']})")
                lines.append("")
            if dep_change["changed"]:
                lines.append("**Version Changes:**")
                lines.append("")
                for name, info in dep_change["changed"].items():
                    lines.append(f"- `{name}`: {info['old_version']} -> {info['new_version']}")
                lines.append("")
            if dep_change["removed"]:
                lines.append("**Removed Dependencies:**")
                lines.append("")
                for name, info in dep_change["removed"].items():
                    lines.append(f"- ~~`{name}` @ {info['version']}~~")
                lines.append("")
    else:
        lines.append("No dependency changes detected.")
        lines.append("")

    lines.append("## 4. Security-Relevant Changes")
    lines.append("")
    if evidence["security_findings"]:
        for finding in evidence["security_findings"]:
            lines.append(f"### {finding['category'].replace('_', ' ').title()}")
            lines.append(f"*{finding['description']}*")
            lines.append("")
            lines.append(f"- **Matches:** {finding['match_count']}")
            lines.append(f"- **Files:** {', '.join(f'`{f}`' for f in finding['files_affected'])}")
            lines.append("")
    else:
        lines.append("No security-relevant patterns detected in changes.")
        lines.append("")

    lines.append("## 5. STIG/NIST Compliance Checklist")
    lines.append("")
    lines.append("| Control | Title | Severity | Status |")
    lines.append("|---------|-------|----------|--------|")
    for stig in evidence["stig_compliance"]:
        status_icon = {"NOT_APPLICABLE": "N/A", "REVIEW_REQUIRED": "REVIEW", "PASS": "PASS", "FAIL": "FAIL"}.get(stig["status"], stig["status"])
        lines.append(f"| {stig['control_id']} | {stig['title']} | {stig['severity']} | **{status_icon}** |")
    lines.append("")

    review_required = [s for s in evidence["stig_compliance"] if s["status"] == "REVIEW_REQUIRED"]
    if review_required:
        lines.append("### Controls Requiring Review")
        lines.append("")
        for stig in review_required:
            lines.append(f"**{stig['control_id']} - {stig['title']}**")
            lines.append(f"- {stig['detail']}")
            lines.append(f"- Recommendation: {stig['recommendation']}")
            lines.append("")

    lines.append("## 6. Risk Assessment Breakdown")
    lines.append("")
    lines.append("| Factor | Score | Detail |")
    lines.append("|--------|-------|--------|")
    for item in risk["breakdown"]:
        lines.append(f"| {item['factor']} | {item['score']} | {item['detail']} |")
    lines.append("")

    if evidence.get("cve_allowlist"):
        lines.append("## 7. CVE Allowlist Status")
        lines.append("")
        al = evidence["cve_allowlist"]
        if al.get("entries"):
            lines.append("| CVE ID | Status | Justification | Reviewer | Expires |")
            lines.append("|--------|--------|---------------|----------|---------|")
            for entry in al["entries"]:
                lines.append(
                    f"| {entry['cve_id']} | **{entry['status']}** | "
                    f"{entry['justification'][:60]} | {entry['reviewer']} | {entry['expiration_date']} |"
                )
            lines.append("")
        if al.get("expired"):
            lines.append(f"**{len(al['expired'])} CVE(s) have expired allowlist entries and require re-review.**")
            lines.append("")
        if al.get("summary"):
            lines.append(f"Allowlist Summary: {al['summary']}")
            lines.append("")

    lines.append("## Automated Check Result")
    lines.append("")
    all_pass = all(
        s["status"] in ("NOT_APPLICABLE", "PASS") for s in evidence["stig_compliance"]
    )
    if all_pass and risk["risk_level"] in ("LOW", "MODERATE"):
        lines.append("**RESULT: PASS** - All automated checks passed. Ready for cyber review.")
    else:
        lines.append("**RESULT: REVIEW REQUIRED** - Manual review needed before approval.")
    lines.append("")
    lines.append("---")
    lines.append("*This report was auto-generated by the Body of Evidence Generator.*")
    return "\n".join(lines)


def format_json(evidence: dict[str, Any]) -> str:
    return json.dumps(evidence, indent=2, default=str)


def format_html(evidence: dict[str, Any]) -> str:
    md_content = format_markdown(evidence)
    escaped = html.escape(md_content)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Body of Evidence - Change Request Report</title>
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 960px; margin: 0 auto; padding: 2rem; background: #f8f9fa; color: #212529; }}
.report {{ background: white; padding: 2rem; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.12); }}
h1 {{ color: #1a237e; border-bottom: 3px solid #1a237e; padding-bottom: 0.5rem; }}
h2 {{ color: #283593; margin-top: 2rem; border-bottom: 1px solid #e0e0e0; padding-bottom: 0.3rem; }}
h3 {{ color: #3949ab; }}
table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
th, td {{ border: 1px solid #dee2e6; padding: 0.5rem 0.75rem; text-align: left; }}
th {{ background: #e8eaf6; font-weight: 600; }}
tr:nth-child(even) {{ background: #f5f5f5; }}
code {{ background: #e8eaf6; padding: 0.15rem 0.4rem; border-radius: 3px; font-size: 0.9em; }}
blockquote {{ border-left: 4px solid #3949ab; margin: 1rem 0; padding: 0.5rem 1rem; background: #e8eaf6; }}
.risk-low {{ color: #2e7d32; }} .risk-moderate {{ color: #f57f17; }}
.risk-high {{ color: #e65100; }} .risk-critical {{ color: #b71c1c; }}
.pass {{ color: #2e7d32; font-weight: bold; }} .fail {{ color: #b71c1c; font-weight: bold; }}
pre {{ white-space: pre-wrap; word-wrap: break-word; font-size: 0.9em; line-height: 1.6; }}
.metadata {{ color: #616161; font-size: 0.9em; }}
</style>
</head>
<body>
<div class="report">
<pre>{escaped}</pre>
</div>
</body>
</html>"""
