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


def test_explicit_port_survives_in_urls():
    target = parse_target("example.com:8443")
    assert target.url_for("https") == "https://example.com:8443"
    assert target.url_for("http") == "http://example.com:8443"


@pytest.mark.parametrize(
    "raw,host,port",
    [
        ("[::1]", "::1", None),
        ("[::1]:8443", "::1", 8443),
        ("http://[2001:db8::1]:8080/x", "2001:db8::1", 8080),
        ("[2001:db8::1]/path", "2001:db8::1", None),
    ],
)
def test_ipv6_targets(raw, host, port):
    target = parse_target(raw)
    assert target.host == host
    assert target.port == port
    assert target.is_ip
    assert target.url_for("https").startswith("https://[")


@pytest.mark.parametrize("raw", ["[::1", "[::1]junk", "[::1]:abc"])
def test_ipv6_targets_reject(raw):
    with pytest.raises(TargetError):
        parse_target(raw)


def test_host_url_brackets_ipv6_and_keeps_port():
    from reconx.net import host_url

    assert host_url("example.com") == "https://example.com"
    assert host_url("example.com", "http", 80) == "http://example.com"
    assert host_url("example.com", "http", 8080) == "http://example.com:8080"
    assert host_url("::1", "https", 8443) == "https://[::1]:8443"


def test_port_for_applies_only_to_the_target_host():
    ctx = Context(cfg=Config(), target=parse_target("example.com:8443"))
    assert ctx.port_for("example.com") == 8443
    assert ctx.port_for("EXAMPLE.com.") == 8443
    assert ctx.port_for("sub.example.com") is None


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

    assert _resolve_modules("default", "subdomains,wildcard,tls") == [
        "wildcard", "subdomains", "tls",
    ]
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


def test_report_filename_is_filesystem_safe(tmp_path):
    from reconx.report import write_reports

    ctx = Context(cfg=Config(), target=parse_target("[2001:db8::1]"))
    paths = write_reports(ctx, [], tmp_path, "20240101-000000", as_json=True, as_md=False)
    assert paths[0].exists()
    assert ":" not in paths[0].name


@pytest.mark.parametrize(
    "raw", ["example.com:0", "example.com:70000", "https://example.com:99999"]
)
def test_port_range_is_validated(raw):
    with pytest.raises(TargetError):
        parse_target(raw)


def test_domain_falls_back_to_the_ip_literal():
    ctx = Context(cfg=Config(), target=parse_target("[2001:db8::1]"))
    assert ctx.domain == "2001:db8::1"
    assert Context(cfg=Config(), target=parse_target("a.b.example.com")).domain == "example.com"


def test_port_scan_probes_the_explicit_port_only_on_the_target(monkeypatch):
    import reconx.modules.ports as portsmod

    probed: list[tuple[str, int]] = []

    async def fake_probe(host, port, _timeout):
        probed.append((host, port))
        return False

    monkeypatch.setattr(portsmod, "tcp_probe", fake_probe)
    ctx = Context(cfg=Config(), target=parse_target("example.com:9999"))
    ctx.add_host("example.com", "target")  # the engine always seeds the target host
    ctx.add_host("sub.example.com", "test")

    asyncio.run(portsmod.PortScan().run(ctx))

    assert ("example.com", 9999) in probed
    assert ("sub.example.com", 9999) not in probed
    # the target is not scanned twice for the same port
    assert probed.count(("example.com", 9999)) == 1


def test_markdown_cell_escapes_pipes_and_newlines():
    from reconx.report import _cell

    assert _cell("a | b\nc") == "a \\| b c"


def test_html_soft_404_is_not_an_exposure():
    import httpx

    from reconx.modules.http import _is_html

    html = httpx.Response(200, headers={"content-type": "text/html"}, content=b"<html>x</html>")
    plain = httpx.Response(200, content=b"ref: refs/heads/main\n")
    sniffed = httpx.Response(200, content=b"<!DOCTYPE html><p>nope")
    assert _is_html(html) is True
    assert _is_html(sniffed) is True
    assert _is_html(plain) is False


def test_axfr_returns_absolute_node_names(monkeypatch):
    """Zone nodes are relative to the origin; hosts must come out fully qualified."""
    import dns.query
    import dns.zone

    import reconx.modules.dns as dnsmod

    zone = dns.zone.from_text(
        "$ORIGIN example.com.\n@ 3600 IN SOA ns.example.com. root.example.com. 1 2 3 4 5\n"
        "@ 3600 IN NS ns.example.com.\nwww 3600 IN A 192.0.2.1\nmail 3600 IN A 192.0.2.2\n",
        origin="example.com.",
    )
    monkeypatch.setattr(dns.query, "xfr", lambda *a, **k: [])
    monkeypatch.setattr(dns.zone, "from_xfr", lambda *a, **k: zone)

    names = dnsmod.ZoneTransfer._try_axfr("example.com", "192.0.2.53", 1.0)
    assert names is not None
    assert "www.example.com" in names
    assert "mail.example.com" in names
    assert "www" not in names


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


@pytest.mark.parametrize(
    "name,expected",
    [
        ("dev.example.com", True),
        ("example.com", True),
        ("A.B.Example.COM.", True),
        ("testexample.com", False),
        ("m.testexample.com", False),
        ("example.com.evil.net", False),
        ("yahoo.com", False),
    ],
)
def test_in_scope(name, expected):
    from reconx.net import in_scope

    assert in_scope(name, "example.com") is expected


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("*.dev.example.com", "dev.example.com"),
        ("WWW.Example.com.", "www.example.com"),
        ("as207960 test intermediate - example.com", None),
        ("admin@example.com", None),
        ("", None),
    ],
)
def test_clean_hostname(raw, expected):
    from reconx.net import clean_hostname

    assert clean_hostname(raw) == expected


def _mock_http(monkeypatch, handler):
    """Route the passive modules' httpx clients through an in-process handler."""
    import httpx

    from reconx.modules import passive

    real_client = httpx.AsyncClient

    def factory(*args, **kwargs):
        kwargs.pop("proxy", None)
        return real_client(*args, transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(passive.httpx, "AsyncClient", factory)


def test_crtsh_keeps_only_in_scope_hostnames(monkeypatch):
    import httpx

    from reconx.modules import passive

    rows = [
        {"name_value": "*.example.com\nwww.example.com"},
        {"name_value": "dev.example.com"},
        {"name_value": "m.testexample.com"},
        {"name_value": "AS207960 Test Intermediate - example.com"},
        {"name_value": "hostmaster@example.com"},
    ]
    _mock_http(monkeypatch, lambda request: httpx.Response(200, json=rows))
    ctx = Context(cfg=Config(), target=parse_target("example.com"))

    findings = asyncio.run(passive.CrtSh().run(ctx))

    assert [f.target for f in findings] == ["dev.example.com", "example.com", "www.example.com"]


def test_urlscan_queries_apex_and_drops_offsite_pages(monkeypatch):
    import httpx

    from reconx.modules import passive

    seen_queries = []

    def handler(request):
        seen_queries.append(request.url.params["q"])
        results = [
            {"page": {"domain": "www.example.com", "url": "https://www.example.com/", "ip": "1.1.1.1"}},
            {"page": {"domain": "ca.yahoo.com", "url": "https://ca.yahoo.com/", "ip": "2.2.2.2"}},
            {"page": {"domain": "m.testexample.com", "url": "https://m.testexample.com/"}},
            {"page": {"domain": "www.example.com", "url": "https://www.example.com/x"}},
        ]
        return httpx.Response(200, json={"results": results})

    _mock_http(monkeypatch, handler)
    ctx = Context(cfg=Config(), target=parse_target("example.com"))

    findings = asyncio.run(passive.UrlScan().run(ctx))

    assert seen_queries == ["page.apexDomain:example.com"]
    assert [f.target for f in findings] == ["www.example.com"]
    assert [h.name for h in ctx.hosts] == ["www.example.com"]
