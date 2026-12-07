"""DNS enumeration: records, zone transfer, subdomain brute force."""

from __future__ import annotations

import asyncio
import secrets
from importlib import resources

import dns.exception
import dns.query
import dns.zone

from reconx.context import Context
from reconx.models import Finding, Severity
from reconx.net import resolve_a, resolve_record
from reconx.registry import Module, register

RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME", "SRV", "CAA", "DS")

#: how many random labels are probed when looking for a wildcard record
WILDCARD_PROBES = 3


def load_wordlist() -> list[str]:
    try:
        text = resources.files("reconx").joinpath("wordlists").joinpath("subdomains.txt").read_text()
    except (FileNotFoundError, ModuleNotFoundError):
        return []
    return [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")]


def wildcard_label() -> str:
    """A random, practically never-registered label such as reconx-wildcard-3f9a0c1e7b2d."""
    return f"reconx-wildcard-{secrets.token_hex(6)}"


async def _probe_wildcard(ctx: Context) -> Finding | None:
    """Probe a few random labels and record every IP a wildcard hands out.

    Several probes are used because wildcard records often rotate between a pool of
    addresses; a single sample would miss the rest and let fakes slip through.
    """
    assert ctx.resolver is not None
    # fresh random labels every run: fixed names could be learned and answered honestly
    # by a resolver that only fakes wildcard answers for names it has not seen before
    probes = [f"{wildcard_label()}.{ctx.domain}" for _ in range(WILDCARD_PROBES)]
    samples: list[str] = []
    ips: set[str] = set()
    for probe in probes:
        found = await resolve_a(ctx.resolver, probe)
        if not found:
            continue
        samples.append(probe)
        ips.update(found)
    ctx.wildcard_checked = True
    ctx.wildcard_ips = ips
    if not ips:
        return None
    return Finding(
        module="wildcard",
        target=ctx.domain,
        kind="dns.wildcard",
        severity=Severity.INFO,
        data={"samples": samples, "ips": sorted(ips)},
        note="wildcard DNS is active, brute force hits on these IPs are filtered",
    )


@register
class DnsRecords(Module):
    name = "dns"
    description = "Enumerate DNS records for the target domain"
    requires = ("domain",)

    async def run(self, ctx: Context) -> list[Finding]:
        assert ctx.resolver is not None
        out: list[Finding] = []
        for rdtype in RECORD_TYPES:
            values = await resolve_record(ctx.resolver, ctx.domain, rdtype)
            if not values:
                continue
            severity = Severity.LOW if rdtype in ("TXT", "CAA") else Severity.INFO
            out.append(
                Finding(
                    module=self.name,
                    target=ctx.domain,
                    kind=f"dns.{rdtype.lower()}",
                    severity=severity,
                    data={"type": rdtype, "values": values},
                )
            )
            if rdtype in ("A", "AAAA"):
                for ip in values:
                    ctx.add_host(ip, f"dns-{rdtype.lower()}")
            if rdtype == "MX":
                for entry in values:
                    exchange = entry.split()[-1]
                    ctx.add_host(exchange, "dns-mx")
            if rdtype == "NS":
                for ns in values:
                    ctx.add_host(ns, "dns-ns")
        return out


@register
class ZoneTransfer(Module):
    name = "axfr"
    description = "Try a DNS zone transfer against every authoritative nameserver"
    requires = ("domain",)

    async def run(self, ctx: Context) -> list[Finding]:
        assert ctx.resolver is not None
        out: list[Finding] = []
        if ctx.domain_is_ip:
            return out
        ns_names = await resolve_record(ctx.resolver, ctx.domain, "NS")
        if not ns_names:
            return out
        for ns in ns_names:
            ips = await resolve_a(ctx.resolver, ns)
            if not ips:
                continue
            names = await asyncio.to_thread(self._try_axfr, ctx.domain, ips[0], ctx.cfg.timeout)
            if not names:
                continue
            out.append(
                Finding(
                    module=self.name,
                    target=ns,
                    kind="dns.axfr",
                    severity=Severity.HIGH,
                    data={"nameserver": ns, "records": len(names), "hosts": names[:200]},
                    note="zone transfer allowed",
                )
            )
            for name in names:
                ctx.add_host(name, "axfr")
        return out

    @staticmethod
    def _try_axfr(domain: str, nameserver: str, timeout: float) -> list[str] | None:
        """Return absolute owner names, or None when the transfer is refused.

        Zone node names are relative to the origin, so they are derelativized here -
        otherwise every host would be stored as a bare label like ``www``.
        """
        try:
            zone = dns.zone.from_xfr(dns.query.xfr(nameserver, domain, timeout=timeout))
        except (dns.exception.DNSException, OSError):
            return None
        names = []
        for node in zone.nodes.keys():
            absolute = node.derelativize(zone.origin).to_text().rstrip(".")
            if absolute:
                names.append(absolute)
        return sorted(names)


@register
class SubdomainBrute(Module):
    name = "subdomains"
    description = "Brute force subdomains from the bundled wordlist"
    requires = ("domain",)

    async def run(self, ctx: Context) -> list[Finding]:
        assert ctx.resolver is not None
        words = load_wordlist()
        if not words or ctx.domain_is_ip:
            return []
        # running without the wildcard module still has to know what a fake answer looks like
        if not ctx.wildcard_checked:
            await _probe_wildcard(ctx)
        sem = ctx.semaphore()
        out: list[Finding] = []
        dropped: list[str] = []

        async def probe(word: str) -> None:
            candidate = f"{word}.{ctx.domain}"
            async with sem:
                ips = await resolve_a(ctx.resolver, candidate)
            if not ips:
                return
            # every address of the hit is one the wildcard hands out -> almost certainly fake
            if ctx.wildcard_ips and set(ips) <= ctx.wildcard_ips:
                dropped.append(candidate)
                return
            host = ctx.add_host(candidate, "bruteforce")
            if host is None:
                return
            host.ips = ips
            out.append(
                Finding(
                    module=self.name,
                    target=candidate,
                    kind="dns.subdomain",
                    severity=Severity.LOW,
                    data={"ips": ips},
                )
            )

        await asyncio.gather(*(probe(w) for w in words))
        if dropped:
            out.append(
                Finding(
                    module=self.name,
                    target=ctx.domain,
                    kind="dns.subdomain.wildcard_filtered",
                    severity=Severity.INFO,
                    data={"count": len(dropped), "hosts": sorted(dropped)[:200]},
                    note="resolved only to wildcard addresses, dropped",
                )
            )
        return out


@register
class WildcardCheck(Module):
    name = "wildcard"
    description = "Detect wildcard DNS that would poison brute force results"
    requires = ("domain",)

    async def run(self, ctx: Context) -> list[Finding]:
        assert ctx.resolver is not None
        if ctx.domain_is_ip:
            return []
        if not ctx.wildcard_checked:
            finding = await _probe_wildcard(ctx)
            return [finding] if finding else []
        if not ctx.wildcard_ips:
            return []
        return [
            Finding(
                module=self.name,
                target=ctx.domain,
                kind="dns.wildcard",
                severity=Severity.INFO,
                data={"ips": sorted(ctx.wildcard_ips)},
                note="wildcard DNS is active, brute force hits on these IPs are filtered",
            )
        ]
