"""Async engine that executes modules against a context."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field

from rich.console import Console

from reconx.config import Config
from reconx.context import Context
from reconx.models import Finding, Host
from reconx.net import Target, make_resolver, parse_target
from reconx.registry import Module


@dataclass(slots=True)
class RunResult:
    target: Target
    ctx: Context
    findings: list[Finding] = field(default_factory=list)
    hosts: list[Host] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    duration: float = 0.0


async def execute(target_raw: str, modules: list[Module], cfg: Config,
                  console: Console | None = None) -> RunResult:
    target = parse_target(target_raw)
    ctx = Context(cfg=cfg, target=target)
    ctx.add_host(target.host, "target")
    ctx.resolver = make_resolver(cfg)

    started = time.perf_counter()
    result = RunResult(target=target, ctx=ctx)

    for module in modules:
        if "domain" in module.requires and target.is_ip:
            if console:
                console.print(f"[dim]skip[/dim] {module.name} (needs a domain)")
            continue
        if console:
            console.print(f"[dim]running[/dim] [bold]{module.name}[/bold] ...")
        try:
            findings = await module.run(ctx)
        except Exception as exc:  # a broken module must not kill the run
            result.errors.append(f"{module.name}: {exc.__class__.__name__}: {exc}")
            if console:
                console.print(f"[red]{module.name} failed:[/red] {exc}")
            continue
        if findings:
            ctx.findings.extend(findings)
            if console:
                console.print(f"  [green]+{len(findings)}[/green] from {module.name}")

    result.findings = ctx.findings
    result.hosts = ctx.hosts
    result.duration = time.perf_counter() - started
    return result


def run(target_raw: str, modules: list[Module], cfg: Config,
        console: Console | None = None) -> RunResult:
    return asyncio.run(execute(target_raw, modules, cfg, console))
