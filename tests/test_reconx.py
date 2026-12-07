from __future__ import annotations

import asyncio

import pytest

from reconx.models import Finding, Severity
from reconx.net import TargetError, parse_target, root_domain
from reconx.report import sorted_findings, to_json, to_markdown
from reconx.context import Context
from reconx.config import Config


@pytest.mark.parametrize(
    "raw,host,port,scheme",
    [
        ("example.com", "example.com", None, None),
        ("example.com:8443", "example.com", 8443, None),
        ("https://sub.example.com/path", "sub.example.com", None, "https"),
        ("http://example.com:8080/x", "example.com", 8080, "http"),
        ("10.0.0.5", "10.0.0.5", None, None),
    ],
)
def test_parse_target(raw, host, port, scheme):
    target = parse_target(raw)
    assert target.host == host
    assert target.port == port
    assert target.scheme == scheme


@pytest.mark.parametrize("raw", ["", "   ", "not a host!", "https://"])
def test_parse_target_rejects(raw):
    with pytest.raises(TargetError):
        parse_target(raw)


def test_base_url_defaults_to_https():
    assert parse_target("example.com").base_url == "https://example.com"
    assert parse_target("example.com:443").base_url == "https://example.com"
    assert parse_target("example.com:80").base_url == "https://example.com:80"


@pytest.mark.parametrize(
    "host,expected",
    [
        ("example.com", "example.com"),
        ("a.b.example.com", "example.com"),
        ("shop.example.co.uk", "example.co.uk"),
        ("deep.sub.example.org", "example.org"),
    ],
)
def test_root_domain(host, expected):
    assert root_domain(host) == expected


def test_wordlists_load():
    from reconx.modules.dns import load_wordlist
    from reconx.modules.ports import load_signatures

    assert "www" in load_wordlist()
    sigs = dict(load_signatures())
    assert sigs["nginx"] == "nginx"


def test_identify_banner():
    from reconx.modules.ports import identify

    sigs = [("openssh", "openssh")]
    assert identify("SSH-2.0-OpenSSH_9.6", sigs) == "openssh"
    assert identify("garbage", sigs) == ""


def test_context_add_host_dedupes():
    ctx = Context(cfg=Config(), target=parse_target("example.com"))
    assert ctx.add_host("a.example.com", "test") is not None
    assert ctx.add_host("A.example.com", "test") is None
    assert len(ctx.hosts) == 1


def test_findings_sort_by_severity():
    findings = [
        Finding(module="m", target="t", kind="k", severity=Severity.INFO),
        Finding(module="m", target="t", kind="k", severity=Severity.HIGH),
        Finding(module="m", target="t", kind="k", severity=Severity.LOW),
    ]
    ordered = [f.severity for f in sorted_findings(findings)]
    assert ordered == [Severity.HIGH, Severity.LOW, Severity.INFO]


@pytest.mark.parametrize("profile", ["default", "passive", "active", "full"])
def test_wildcard_runs_before_subdomains_in_every_profile(profile):
    from reconx.cli import _resolve_modules

    names = _resolve_modules(profile, None)
    if "subdomains" in names and "wildcard" in names:
        assert names.index("wildcard") < names.index("subdomains")


def test_explicit_module_list_is_reordered():
    from reconx.cli import _resolve_modules

    assert _resolve_modules("default", "subdomains,wildcard,tls") == ["wildcard", "subdomains", "tls"]
    assert _resolve_modules("default", "tls,dns") == ["tls", "dns"]


def test_full_profile_keeps_profile_order():
    from reconx.cli import ACTIVE, PASSIVE, _resolve_modules

    assert _resolve_modules("full", None) == PASSIVE + ACTIVE


def test_bruteforce_drops_wildcard_hits(monkeypatch):
    import reconx.modules.dns as dnsmod

    # probe labels are random, so hand out the wildcard pool in the order probes arrive
    wildcard_pool = iter([["1.2.3.4"], ["1.2.3.5"], []])
    answers = {
        "www.example.com": ["1.2.3.4"],
        "real.example.com": ["9.9.9.9"],
        "mixed.example.com": ["1.2.3.5", "9.9.9.9"],
    }

    async def fake_resolve_a(_resolver, name):
        if name.startswith("reconx-wildcard-"):
            return next(wildcard_pool)
        return answers.get(name, [])

    monkeypatch.setattr(dnsmod, "resolve_a", fake_resolve_a)
    monkeypatch.setattr(dnsmod, "load_wordlist", lambda: ["www", "real", "mixed"])

    ctx = Context(cfg=Config(), target=parse_target("example.com"))
    ctx.resolver = object()
    findings = asyncio.run(dnsmod.SubdomainBrute().run(ctx))

    kinds = {f.kind for f in findings}
    assert "dns.subdomain.wildcard_filtered" in kinds
    kept = {f.target for f in findings if f.kind == "dns.subdomain"}
    assert kept == {"real.example.com", "mixed.example.com"}
    assert [h.name for h in ctx.hosts] == ["real.example.com", "mixed.example.com"]

    summary = next(f for f in findings if f.kind == "dns.subdomain.wildcard_filtered")
    assert summary.data["count"] == 1
    assert summary.data["hosts"] == ["www.example.com"]


def test_bruteforce_without_wildcard_module_still_filters(monkeypatch):
    import reconx.modules.dns as dnsmod

    async def fake_resolve_a(_resolver, name):
        return ["5.5.5.5"]

    monkeypatch.setattr(dnsmod, "resolve_a", fake_resolve_a)
    monkeypatch.setattr(dnsmod, "load_wordlist", lambda: ["www", "mail"])

    ctx = Context(cfg=Config(), target=parse_target("example.com"))
    ctx.resolver = object()
    findings = asyncio.run(dnsmod.SubdomainBrute().run(ctx))

    assert ctx.wildcard_checked is True
    assert all(f.kind != "dns.subdomain" for f in findings)
    assert findings[0].data["count"] == 2


def test_bruteforce_keeps_hits_when_no_wildcard(monkeypatch):
    import reconx.modules.dns as dnsmod

    async def fake_resolve_a(_resolver, name):
        if name.startswith("reconx-wildcard"):
            return []
        return ["9.9.9.9"]

    monkeypatch.setattr(dnsmod, "resolve_a", fake_resolve_a)
    monkeypatch.setattr(dnsmod, "load_wordlist", lambda: ["www"])

    ctx = Context(cfg=Config(), target=parse_target("example.com"))
    ctx.resolver = object()
    findings = asyncio.run(dnsmod.SubdomainBrute().run(ctx))

    assert [f.target for f in findings] == ["www.example.com"]
    assert findings[0].severity is Severity.LOW


def test_wildcard_probe_labels_are_random(monkeypatch):
    import reconx.modules.dns as dnsmod

    seen: list[str] = []

    async def fake_resolve_a(_resolver, name):
        seen.append(name)
        return []

    monkeypatch.setattr(dnsmod, "resolve_a", fake_resolve_a)
    for _ in range(2):
        ctx = Context(cfg=Config(), target=parse_target("example.com"))
        ctx.resolver = object()
        asyncio.run(dnsmod._probe_wildcard(ctx))

    assert len(seen) == 2 * dnsmod.WILDCARD_PROBES
    assert len(set(seen)) == len(seen)  # no label repeats, within or across runs
    assert all(n.startswith("reconx-wildcard-") and n.endswith(".example.com") for n in seen)


def test_reports_render():
    ctx = Context(cfg=Config(), target=parse_target("example.com"))
    ctx.add_host("example.com", "target")
    findings = [
        Finding(module="http", target="https://example.com", kind="http.exposed.git",
                severity=Severity.HIGH, data={"status": 200}, note="exposed")
    ]
    payload = to_json(ctx, findings)
    assert payload["findings"][0]["severity"] == "high"
    md = to_markdown(ctx, findings)
    assert "| high | http |" in md
    assert "example.com" in md
