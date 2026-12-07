"""reconx command line interface."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

import reconx.modules  # noqa: F401  (registers modules)
from reconx import __version__
from reconx.config import Config
from reconx.engine import execute
from reconx.net import TargetError
from reconx.registry import get
from reconx.report import render_console, write_reports

app = typer.Typer(
    add_completion=True,
    no_args_is_help=True,
    help="reconx - reconnaissance CLI for authorized security testing.",
)
console = Console()
err_console = Console(stderr=True)

# order matters: wildcard runs before subdomains so brute force hits can be filtered,
# and the cheap passive/HTTP work runs before the connect scan
PASSIVE = ["dns", "rdap", "crtsh", "urlscan", "github"]
# axfr sits with the active work: it needs the nameservers from `dns` but sends queries
ACTIVE = ["wildcard", "subdomains", "axfr", "tls", "http", "takeover", "ports", "shodan"]
DEFAULT = PASSIVE + ["wildcard", "subdomains", "tls", "http", "takeover"]


def _version_cb(value: bool) -> None:
    if value:
        console.print(f"reconx {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(False, "--version", "-V", callback=_version_cb,
                                 is_eager=True, help="Show version and exit."),
) -> None:
    """reconx - recon for people with authorization."""


PROFILES = ("default", "passive", "active", "full")


def _order(names: list[str]) -> list[str]:
    """Keep the given order but force `wildcard` in front of `subdomains`.

    The brute force can only drop wildcard false positives once the wildcard sample is
    known, so the two must never run the other way round - including lists the user
    passed with -m.
    """
    ordered = list(dict.fromkeys(names))
    if "wildcard" in ordered and "subdomains" in ordered:
        ordered.remove("wildcard")
        ordered.insert(ordered.index("subdomains"), "wildcard")
    return ordered


def _resolve_modules(profile: str, explicit: Optional[str]) -> list[str]:
    if explicit:
        names = [n.strip() for n in explicit.split(",") if n.strip()]
        if names:
            return _order(names)
    if profile == "passive":
        return _order(PASSIVE)
    if profile == "active":
        return _order(ACTIVE)
    if profile == "full":
        # no sorting: alphabetical order would put subdomains before wildcard
        return _order(list(dict.fromkeys(PASSIVE + ACTIVE)))
    return _order(DEFAULT)


@app.command("scan")
def scan(
    target: str = typer.Argument(..., help="Domain, IP, host:port, [ipv6]:port or URL."),
    modules: Optional[str] = typer.Option(None, "--modules", "-m",
                                          help="Comma separated module list."),
    profile: str = typer.Option("default", "--profile", "-p",
                                help="default | passive | active | full"),
    timeout: Optional[float] = typer.Option(None, "--timeout",
                                            help="Per-request timeout in seconds."),
    concurrency: Optional[int] = typer.Option(None, "--concurrency", "-c", help="Parallel tasks."),
    max_hosts: Optional[int] = typer.Option(None, "--max-hosts", help="Cap on processed hosts."),
    proxy: Optional[str] = typer.Option(None, "--proxy", help="HTTP(S) proxy URL."),
    resolvers: Optional[str] = typer.Option(None, "--resolvers",
                                            help="Comma separated DNS resolvers."),
    json_out: bool = typer.Option(False, "--json", help="Write a JSON report."),
    md_out: bool = typer.Option(False, "--md", help="Write a Markdown report."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Only print the final table."),
) -> None:
    """Run modules against TARGET."""
    if profile not in PROFILES:
        err_console.print(
            f"[red]unknown profile {profile!r}[/red], pick one of: {', '.join(PROFILES)}"
        )
        raise typer.Exit(2)
    names = _resolve_modules(profile, modules)
    try:
        selected = get(names)
    except KeyError as exc:
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(2) from exc

    cfg = Config.from_env().overridden(
        timeout=timeout,
        concurrency=concurrency,
        max_hosts=max_hosts,
        proxy=proxy,
        resolvers=[r.strip() for r in resolvers.split(",") if r.strip()] if resolvers else None,
    )

    if not quiet:
        console.print(Panel.fit(
            f"[bold]target[/bold] {target}\n"
            f"[bold]modules[/bold] {', '.join(m.name for m in selected)}",
            title="reconx", border_style="cyan"))

    try:
        result = asyncio.run(execute(target, selected, cfg, None if quiet else console))
    except TargetError as exc:
        err_console.print(f"[red]bad target:[/red] {exc}")
        raise typer.Exit(2) from exc

    console.print()
    render_console(console, result.ctx, result.findings)
    console.print(f"[dim]finished in {result.duration:.1f}s[/dim]")

    if result.errors:
        console.print("\n[yellow]module errors:[/yellow]")
        for err in result.errors:
            console.print(f"  [dim]{err}[/dim]")

    if json_out or md_out:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        paths = write_reports(result.ctx, result.findings, cfg.output_dir, stamp,
                              as_json=json_out, as_md=md_out)
        for path in paths:
            console.print(f"[green]report:[/green] {path}")


@app.command("modules")
def list_modules() -> None:
    """List available modules."""
    from reconx.registry import available

    table = Table(title="modules")
    table.add_column("name", style="bold")
    table.add_column("description")
    table.add_column("requires", style="dim")
    for name, module in sorted(available().items()):
        table.add_row(name, module.description, ", ".join(module.requires))
    console.print(table)


@app.command("targets")
def expand(target: str = typer.Argument(..., help="Domain to expand passively.")) -> None:
    """Passively collect hosts for TARGET (DNS + CT logs + urlscan)."""
    try:
        selected = get(["dns", "crtsh", "urlscan"])
    except KeyError as exc:  # pragma: no cover
        err_console.print(f"[red]{exc}[/red]")
        raise typer.Exit(2) from exc
    cfg = Config.from_env()
    try:
        result = asyncio.run(execute(target, selected, cfg, console))
    except TargetError as exc:
        err_console.print(f"[red]bad target:[/red] {exc}")
        raise typer.Exit(2) from exc
    for host in result.hosts:
        console.print(f"{host.name}\t[dim]{host.source}[/dim]")


if __name__ == "__main__":
    app()
