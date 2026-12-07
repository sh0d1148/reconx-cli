"""TCP port scan with service fingerprinting and banner grabbing."""

from __future__ import annotations

import asyncio
from importlib import resources

from reconx.context import Context
from reconx.models import Finding, Severity
from reconx.net import grab_banner, tcp_probe
from reconx.registry import Module, register

TOP_PORTS = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 636, 873, 993, 995,
    1080, 1433, 1521, 2049, 2375, 2376, 3000, 3306, 3389, 4443, 5000, 5432, 5601, 5672, 5900,
    5984, 6379, 6443, 7001, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9300, 10000,
    11211, 27017, 50000,
)

#: how many hosts the port scan touches (target first)
PORT_HOST_CAP = 12

RISKY = {
    23: ("telnet", Severity.MEDIUM, "cleartext protocol"),
    21: ("ftp", Severity.LOW, "cleartext protocol"),
    2375: ("docker-api", Severity.HIGH, "unauthenticated Docker API is common"),
    6379: ("redis", Severity.MEDIUM, "often unauthenticated"),
    9200: ("elasticsearch", Severity.MEDIUM, "often unauthenticated"),
    11211: ("memcached", Severity.MEDIUM, "often unauthenticated"),
    27017: ("mongodb", Severity.MEDIUM, "often unauthenticated"),
    5900: ("vnc", Severity.MEDIUM, "weak auth common"),
    3306: ("mysql", Severity.LOW, "exposed database"),
    5432: ("postgresql", Severity.LOW, "exposed database"),
    3389: ("rdp", Severity.MEDIUM, "exposed remote desktop"),
}


def load_signatures() -> list[tuple[str, str]]:
    try:
        text = (
            resources.files("reconx")
            .joinpath("wordlists")
            .joinpath("services.txt")
            .read_text()
        )
    except (FileNotFoundError, ModuleNotFoundError):
        return []
    sigs = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "|" not in line:
            continue
        needle, service = line.split("|", 1)
        sigs.append((needle.strip().lower(), service.strip()))
    return sigs


def identify(banner: str, signatures: list[tuple[str, str]]) -> str:
    low = banner.lower()
    for needle, service in signatures:
        if needle in low:
            return service
    return ""


@register
class PortScan(Module):
    name = "ports"
    description = "TCP connect scan of common ports with banner-based service detection"
    requires = ("host", "network")

    async def run(self, ctx: Context) -> list[Finding]:
        signatures = load_signatures()
        ports = list(TOP_PORTS)
        sem = ctx.semaphore(2.0)
        out: list[Finding] = []

        def ports_for(host: str) -> list[int]:
            """An explicitly requested port is always probed, but only on the target host."""
            extra = ctx.port_for(host)
            if extra and extra not in ports:
                return [extra, *ports]
            return ports

        async def scan(host: str, port: int) -> None:
            async with sem:
                open_ = await tcp_probe(host, port, ctx.cfg.timeout)
            if not open_:
                return
            banner = ""
            if port not in (80, 443, 8080, 8443):
                banner = await asyncio.to_thread(grab_banner, host, port, ctx.cfg.timeout)
            service = identify(banner, signatures) or str(port)
            severity = Severity.INFO
            note = ""
            if port in RISKY:
                _, severity, note = RISKY[port]
            out.append(
                Finding(
                    module=self.name,
                    target=host,
                    kind="port.open",
                    severity=severity,
                    data={"port": port, "service": service, "banner": banner[:200]},
                    note=note,
                )
            )

        # the connect scan is the most expensive module: target host plus a few
        # discovered hosts only, so a wide recon does not turn into a full sweep
        hosts = ctx.host_names()[:PORT_HOST_CAP]
        if not hosts:
            return out
        await asyncio.gather(*(scan(h, p) for h in hosts for p in ports_for(h)))
        return out
