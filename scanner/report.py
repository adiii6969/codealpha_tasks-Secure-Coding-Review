import html
import json
import shutil
import subprocess
import sys
from collections import Counter
from dataclasses import asdict
from datetime import datetime
from importlib.util import find_spec
from pathlib import Path

from scanner.rules import SEVERITY_ORDER


def summarize(findings):
    counts = Counter(f.severity for f in findings)
    return {severity: counts.get(severity, 0) for severity in SEVERITY_ORDER}


def print_summary(findings, label):
    summary = summarize(findings)
    parts = "  ".join(f"{key}={value}" for key, value in summary.items())
    print(f"[{label}] total findings: {len(findings)}  {parts}")
    for f in findings:
        print(f"  {f.severity:<6} {f.rule_id}  {f.file}:{f.line}  {f.title}")


def write_json(findings, path):
    payload = {
        "generated": datetime.now().isoformat(timespec="seconds"),
        "total": len(findings),
        "summary": summarize(findings),
        "findings": [asdict(f) for f in findings],
    }
    Path(path).write_text(json.dumps(payload, indent=2), encoding="utf-8")


def render_markdown(findings, title):
    summary = summarize(findings)
    lines = [
        f"# {title}",
        "",
        f"Generated: {datetime.now():%Y-%m-%d %H:%M}",
        "",
        f"Total findings: {len(findings)}",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    for severity, count in summary.items():
        lines.append(f"| {severity} | {count} |")
    lines += ["", "## Findings", ""]
    if not findings:
        lines.append("No issues detected by the enabled rules.")
    for index, f in enumerate(findings, 1):
        lines += [
            f"### {index}. [{f.severity}] {f.title} ({f.rule_id})",
            "",
            f"- Location: `{f.file}:{f.line}`",
            f"- CWE: {f.cwe}",
            f"- OWASP: {f.owasp}",
            "",
            "```python",
            f.code,
            "```",
            "",
            f"Remediation: {f.recommendation}",
            "",
        ]
    return "\n".join(lines)


def render_html(findings, title):
    summary = summarize(findings)
    badges = " ".join(f"<span class='badge {k.lower()}'>{k}: {v}</span>" for k, v in summary.items())
    rows = "".join(
        f"<tr><td class='{f.severity.lower()}'>{f.severity}</td><td>{f.rule_id}</td>"
        f"<td>{html.escape(f.title)}</td><td>{html.escape(f.cwe)}</td>"
        f"<td>{html.escape(f.file)}:{f.line}</td><td><code>{html.escape(f.code)}</code></td>"
        f"<td>{html.escape(f.recommendation)}</td></tr>"
        for f in findings
    )
    style = (
        "body{font-family:Segoe UI,Arial,sans-serif;margin:2rem;color:#1f2933}"
        "table{border-collapse:collapse;width:100%}th,td{border:1px solid #d0d7de;padding:8px;text-align:left;vertical-align:top}"
        "th{background:#f3f4f6}code{background:#f3f4f6;padding:2px 4px}"
        ".badge{padding:4px 10px;border-radius:12px;color:#fff;margin-right:6px}"
        ".badge.high,td.high{background:#c0392b;color:#fff}.badge.medium,td.medium{background:#d68910;color:#fff}"
        ".badge.low,td.low{background:#2874a6;color:#fff}"
    )
    return (
        f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{html.escape(title)}</title>"
        f"<style>{style}</style></head><body><h1>{html.escape(title)}</h1>"
        f"<p>Generated: {datetime.now():%Y-%m-%d %H:%M}</p><p>{badges}</p>"
        "<table><tr><th>Severity</th><th>Rule</th><th>Issue</th><th>CWE</th><th>Location</th><th>Code</th><th>Remediation</th></tr>"
        f"{rows}</table></body></html>"
    )


def write_all(findings, out_dir, name, title):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    write_json(findings, out / f"{name}.json")
    (out / f"{name}.md").write_text(render_markdown(findings, title), encoding="utf-8")
    (out / f"{name}.html").write_text(render_html(findings, title), encoding="utf-8")
    return out


def run_bandit(target, out_dir, name):
    if find_spec("bandit") is None:
        print("bandit is not installed. Run: pip install bandit")
        return False
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    destination = out / f"{name}_bandit.json"
    command = [sys.executable, "-m", "bandit", "-r", str(target), "-f", "json", "-o", str(destination), "-q"]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode in (0, 1) and destination.exists():
        print(f"bandit report written to {destination}")
        return True
    print(f"bandit failed: {result.stderr.strip() or result.stdout.strip()}")
    return False
