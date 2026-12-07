"""Report rendering: rich console, JSON and Markdown."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.table import Table

from reconx.context import Context
from reconx.models import Finding, Severity

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def sorted_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity.rank, f.module, f.target))


def render_console(console: Console, ctx: Context, findings: list[Finding]) -> None:
    if not findings:
        console.print("[dim]no findings[/dim]")
        return
    table = Table(title=f"reconx - {ctx.target.raw}", show_lines=False, expand=True)
    table.add_column("sev", width=8)
    table.add_column("module", width=10)
    table.add_column("target", overflow="fold")
    table.add_column("detail", overflow="fold")

    for finding in sorted_findings(findings):
        style = SEVERITY_STYLE[finding.severity]
        detail = _detail(finding)
        table.add_row(
            f"[{style}]{finding.severity.value}[/{style}]",
            finding.module,
            finding.target,
            detail,
        )
    console.print(table)

    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
    summary = "  ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    console.print(f"[bold]{len(findings)} findings[/bold]  [dim]{summary}[/dim]")


def _detail(finding: Finding) -> str:
    parts: list[str] = []
    if finding.note:
        parts.append(finding.note)
    for key, value in finding.data.items():
        if isinstance(value, list):
            parts.append(f"{key}: {', '.join(str(v) for v in value[:8])}")
        elif isinstance(value, dict):
            parts.append(f"{key}: {json.dumps(value, ensure_ascii=False)[:160]}")
        else:
            parts.append(f"{key}: {value}")
    return " | ".join(parts)[:400]


def _cell(text: str) -> str:
    """Make a detail string safe for a single Markdown table cell."""
    return " ".join(text.split()).replace("|", "\\|")


def to_json(ctx: Context, findings: list[Finding]) -> dict:
    return {
        "tool": "reconx",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": ctx.target.raw,
        "domain": ctx.domain,
        "hosts": [h.to_dict() for h in ctx.hosts],
        "findings": [f.to_dict() for f in sorted_findings(findings)],
    }


def to_markdown(ctx: Context, findings: list[Finding]) -> str:
    lines = [
        f"# reconx report - {ctx.target.raw}",
        "",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        f"Hosts discovered: {len(ctx.hosts)}",
        "",
        "| Severity | Module | Target | Detail |",
        "|---|---|---|---|",
    ]
    for finding in sorted_findings(findings):
        detail = _cell(_detail(finding))
        lines.append(
            f"| {finding.severity.value} | {finding.module} | {finding.target} | {detail} |"
        )
    lines.append("")
    if ctx.hosts:
        lines.append("## Hosts")
        lines.append("")
        for host in ctx.hosts:
            lines.append(f"- `{host.name}` ({host.source})")
    return "\n".join(lines)


def _safe(name: str) -> str:
    """Filesystem-safe slug: IPv6 colons and stray dots would break the filename."""
    slug = "".join(c if c.isalnum() or c in "-_." else "_" for c in name).strip("._")
    return slug.replace(".", "_") or "target"


def write_reports(ctx: Context, findings: list[Finding], out_dir: Path, stamp: str,
                  *, as_json: bool = True, as_md: bool = True) -> list[Path]:
    """Write the requested report formats and return the paths."""
    out_dir.mkdir(parents=True, exist_ok=True)
    base = out_dir / f"reconx-{_safe(ctx.domain)}-{stamp}"
    written: list[Path] = []
    if as_json:
        json_path = base.with_suffix(".json")
        json_path.write_text(
            json.dumps(to_json(ctx, findings), indent=2, ensure_ascii=False), encoding="utf-8"
        )
        written.append(json_path)
    if as_md:
        md_path = base.with_suffix(".md")
        md_path.write_text(to_markdown(ctx, findings), encoding="utf-8")
        written.append(md_path)
    return written
