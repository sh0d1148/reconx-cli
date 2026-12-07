"""Shared run context handed to every module."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

import dns.asyncresolver

from reconx.config import Config
from reconx.models import Finding, Host
from reconx.net import Target


@dataclass(slots=True)
class Context:
    cfg: Config
    target: Target
    hosts: list[Host] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    resolver: dns.asyncresolver.Resolver | None = None
    #: IPs returned for random labels; used to filter wildcard false positives
    wildcard_ips: set[str] = field(default_factory=set)
    #: True once a wildcard probe ran, so "no wildcard" is distinguishable from "not checked"
    wildcard_checked: bool = False

    @property
    def domain(self) -> str:
        # an IP has no registrable domain, so report and filename use the literal
        return self.target.host if self.target.is_ip else self.target.root_domain

    @property
    def domain_is_ip(self) -> bool:
        return self.target.is_ip

    def add_host(self, name: str, source: str) -> Host | None:
        """Register a host once; returns None when it was already known."""
        name = name.lower().rstrip(".")
        if not name:
            return None
        for existing in self.hosts:
            if existing.name == name:
                return None
        host = Host(name=name, source=source)
        self.hosts.append(host)
        return host

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def port_for(self, name: str) -> int | None:
        """Explicit port the user gave, but only for the target host itself."""
        if name.lower().rstrip(".") == self.target.host.lower().rstrip("."):
            return self.target.port
        return None

    def host_names(self, limit: int | None = None) -> list[str]:
        cap = limit if limit is not None else self.cfg.max_hosts
        return [h.name for h in self.hosts[:cap]]

    def semaphore(self, factor: float = 1.0) -> asyncio.Semaphore:
        return asyncio.Semaphore(max(1, int(self.cfg.concurrency * factor)))
