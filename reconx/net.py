"""Small networking helpers: target parsing, DNS, HTTP client, TCP probes."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from reconx.config import Config

_LABEL = r"(?!-)[A-Za-z0-9_-]{1,63}(?<!-)"
_HOST_RE = re.compile(rf"^(?=.{{1,253}}$){_LABEL}(\.{_LABEL})*\.?$")
_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


class TargetError(ValueError):
    """Raised when the user supplied something that is not a usable target."""


@dataclass(slots=True)
class Target:
    raw: str
    host: str
    port: int | None = None
    scheme: str | None = None

    @property
    def is_ip(self) -> bool:
        try:
            ipaddress.ip_address(self.host)
        except ValueError:
            return False
        return True

    @property
    def netloc(self) -> str:
        """Host part of a URL, with IPv6 literals bracketed."""
        return f"[{self.host}]" if ":" in self.host else self.host

    def url_for(self, scheme: str | None = None) -> str:
        """Build a URL for this target, keeping an explicit non-default port."""
        scheme = scheme or self.scheme or "https"
        default = 443 if scheme == "https" else 80
        netloc = self.netloc
        if self.port and self.port != default:
            netloc = f"{netloc}:{self.port}"
        return f"{scheme}://{netloc}"

    @property
    def base_url(self) -> str:
        return self.url_for()

    @property
    def root_domain(self) -> str:
        return root_domain(self.host)


def root_domain(host: str) -> str:
    """Best-effort registrable domain (no public suffix list dependency)."""
    labels = host.rstrip(".").split(".")
    if len(labels) <= 2:
        return host.rstrip(".")
    # handle common two-label public suffixes (co.uk, com.au, ...)
    two_part = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "sch"}
    if labels[-2].lower() in two_part:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def clean_hostname(raw: str) -> str | None:
    """Normalise a name from a passive source; None if it is not a hostname.

    Strips a leading wildcard (``*.``) and the trailing dot. Certificate subjects
    such as ``"AS207960 Test Intermediate - example.com"`` or e-mail SANs return None.
    """
    name = raw.strip().lower().rstrip(".").removeprefix("*.")
    if not name or not _HOST_RE.match(name):
        return None
    return name


def in_scope(name: str, domain: str) -> bool:
    """True for ``domain`` itself or a subdomain of it, on a label boundary.

    ``dev.example.com`` is in scope for ``example.com``; ``testexample.com`` is not.
    """
    name = name.lower().rstrip(".")
    domain = domain.lower().rstrip(".")
    return name == domain or name.endswith("." + domain)


def host_url(host: str, scheme: str = "https", port: int | None = None) -> str:
    """URL for a bare host, bracketing IPv6 literals and keeping an explicit port."""
    netloc = f"[{host}]" if ":" in host else host
    default = 443 if scheme == "https" else 80
    if port and port != default:
        netloc = f"{netloc}:{port}"
    return f"{scheme}://{netloc}"


def parse_target(raw: str) -> Target:
    raw = raw.strip()
    if not raw:
        raise TargetError("empty target")

    if _URL_SCHEME_RE.match(raw):
        parts = urlsplit(raw)
        host = parts.hostname or ""
        if not host:
            raise TargetError(f"no host in {raw!r}")
        try:
            port = parts.port
        except ValueError as exc:  # urlsplit only validates lazily
            raise TargetError(f"invalid port in {raw!r}") from exc
        _validate_port(port, raw)
        _validate_host(host)
        return Target(raw=raw, host=host, port=port, scheme=parts.scheme.lower())

    if "/" in raw:
        return _target_from_hostport(raw, raw.partition("/")[0])

    return _target_from_hostport(raw, raw)


def _target_from_hostport(raw: str, hostport: str) -> Target:
    """Split `host[:port]`, accepting bracketed IPv6 literals."""
    if hostport.startswith("["):
        end = hostport.find("]")
        if end == -1:
            raise TargetError(f"unterminated IPv6 literal: {hostport!r}")
        host, rest = hostport[1:end], hostport[end + 1:]
        port = None
        if rest.startswith(":"):
            port_s = rest[1:]
            if not port_s.isdigit():
                raise TargetError(f"invalid port in {hostport!r}")
            port = int(port_s)
            _validate_port(port, hostport)
        elif rest:
            raise TargetError(f"trailing junk after IPv6 literal: {hostport!r}")
        _validate_host(host)
        return Target(raw=raw, host=host, port=port)

    host, port = hostport, None
    if hostport.count(":") == 1:
        maybe_host, _, port_s = hostport.partition(":")
        if port_s.isdigit():
            host, port = maybe_host, int(port_s)
            _validate_port(port, hostport)
    _validate_host(host)
    return Target(raw=raw, host=host, port=port)


def _validate_port(port: int | None, raw: str) -> None:
    """Reject ports outside the TCP range instead of failing later in a socket call."""
    if port is not None and not 1 <= port <= 65535:
        raise TargetError(f"port out of range in {raw!r}")


def _validate_host(host: str) -> None:
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass
    if not _HOST_RE.match(host):
        raise TargetError(f"invalid host: {host!r}")


def make_resolver(cfg: Config) -> dns.asyncresolver.Resolver:
    resolver = dns.asyncresolver.Resolver(configure=not cfg.resolvers)
    if cfg.resolvers:
        resolver.nameservers = cfg.resolvers
    resolver.timeout = cfg.timeout
    resolver.lifetime = max(cfg.timeout, 2.0)
    return resolver


async def resolve_record(
    resolver: dns.asyncresolver.Resolver, name: str, rdtype: str
) -> list[str]:
    """Resolve one record type, returning string representations."""
    try:
        answer = await resolver.resolve(name, rdtype, raise_on_no_answer=False)
    except (dns.exception.DNSException, OSError):
        return []
    if answer.rrset is None:
        return []
    out: list[str] = []
    for rr in answer.rrset:
        if rdtype == "MX":
            out.append(f"{rr.preference} {rr.exchange}".strip())
        elif rdtype == "TXT":
            out.append(
                "".join(
                    part.decode() if isinstance(part, bytes) else str(part) for part in rr.strings
                )
            )
        elif rdtype == "SOA":
            out.append(f"{rr.mname} {rr.rname} {rr.serial}")
        else:
            out.append(str(rr).rstrip("."))
    return out


async def resolve_a(resolver: dns.asyncresolver.Resolver, name: str) -> list[str]:
    v4 = await resolve_record(resolver, name, "A")
    if v4:
        return v4
    return await resolve_record(resolver, name, "AAAA")


def http_client(cfg: Config) -> httpx.AsyncClient:
    headers = {"User-Agent": cfg.user_agent, "Accept": "*/*"}
    return httpx.AsyncClient(
        timeout=cfg.timeout,
        follow_redirects=True,
        verify=False,
        headers=headers,
        proxy=cfg.proxy,
        trust_env=True,
    )


async def tcp_probe(host: str, port: int, timeout: float) -> bool:
    loop = asyncio.get_running_loop()
    try:
        fut = loop.create_connection(asyncio.Protocol, host, port)
        transport, _ = await asyncio.wait_for(fut, timeout=timeout)
        transport.close()
        return True
    except (OSError, asyncio.TimeoutError):
        return False


def grab_banner(host: str, port: int, timeout: float) -> str:
    """Blocking banner read - call through asyncio.to_thread."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                return sock.recv(512).decode("utf-8", "replace").strip()
            except (socket.timeout, OSError):
                return ""
    except OSError:
        return ""
