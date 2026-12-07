"""Passive sources: crt.sh certificate transparency, urlscan, Shodan, GitHub code search."""

from __future__ import annotations

import json

import httpx

from reconx.context import Context
from reconx.models import Finding, Severity
from reconx.net import clean_hostname, in_scope
from reconx.registry import Module, register


@register
class CrtSh(Module):
    name = "crtsh"
    description = "Harvest subdomains from certificate transparency logs (crt.sh)"
    requires = ("domain", "network")

    async def run(self, ctx: Context) -> list[Finding]:
        if ctx.domain_is_ip:
            return []
        url = "https://crt.sh/"
        params = {"q": f"%.{ctx.domain}", "output": "json"}
        try:
            async with httpx.AsyncClient(
                timeout=max(ctx.cfg.timeout, 30), headers={"User-Agent": ctx.cfg.user_agent},
                proxy=ctx.cfg.proxy,
            ) as client:
                resp = await client.get(url, params=params)
        except httpx.HTTPError as exc:
            return [Finding(module=self.name, target=ctx.domain, kind="crtsh.error",
                            severity=Severity.INFO, note=str(exc))]
        if resp.status_code != 200:
            return [Finding(module=self.name, target=ctx.domain, kind="crtsh.error",
                            severity=Severity.INFO, note=f"HTTP {resp.status_code}")]
        try:
            rows = resp.json()
        except json.JSONDecodeError:
            return []
        if not isinstance(rows, list):
            # crt.sh returns an object with a message on rate limit / bad query
            return [
                Finding(module=self.name, target=ctx.domain, kind="crtsh.error",
                        severity=Severity.INFO, note="unexpected crt.sh payload")
            ]

        names: set[str] = set()
        for row in rows:
            if not isinstance(row, dict):
                continue
            # name_value holds SANs, but also certificate subjects and e-mail addresses
            for entry in str(row.get("name_value") or "").splitlines():
                name = clean_hostname(entry)
                if name and in_scope(name, ctx.domain):
                    names.add(name)

        out: list[Finding] = []
        for name in sorted(names):
            if ctx.add_host(name, "crtsh") is None:
                continue
            out.append(
                Finding(module=self.name, target=name, kind="ct.subdomain",
                        severity=Severity.LOW, data={"source": "crt.sh"})
            )
        return out


@register
class UrlScan(Module):
    name = "urlscan"
    description = "Pull previously observed URLs and IPs from urlscan.io"
    requires = ("domain", "network")

    async def run(self, ctx: Context) -> list[Finding]:
        if ctx.domain_is_ip:
            return []
        # `domain:` matches every scan that merely *contacted* the domain (any page that
        # loads or links to it); page.apexDomain keeps scans of the domain and its subdomains
        params = {"q": f"page.apexDomain:{ctx.domain}", "size": "100"}
        headers = {"User-Agent": ctx.cfg.user_agent}
        if ctx.cfg.urlscan_key:
            headers["API-Key"] = ctx.cfg.urlscan_key
        try:
            async with httpx.AsyncClient(timeout=ctx.cfg.timeout, headers=headers,
                                         proxy=ctx.cfg.proxy) as client:
                resp = await client.get("https://urlscan.io/api/v1/search/", params=params)
        except httpx.HTTPError as exc:
            return [Finding(module=self.name, target=ctx.domain, kind="urlscan.error",
                            severity=Severity.INFO, note=str(exc))]
        if resp.status_code != 200:
            return [Finding(module=self.name, target=ctx.domain, kind="urlscan.error",
                            severity=Severity.INFO, note=f"HTTP {resp.status_code}")]
        try:
            results = resp.json().get("results", [])
        except (json.JSONDecodeError, AttributeError):
            return []
        if not isinstance(results, list):
            return []

        out: list[Finding] = []
        seen: set[str] = set()
        for item in results:
            if not isinstance(item, dict):
                continue
            page = item.get("page") or {}
            # the query should already be scoped; filter again so a loose match
            # never adds an unrelated site to the host list
            host = clean_hostname(str(page.get("domain") or ""))
            if not host or host in seen or not in_scope(host, ctx.domain):
                continue
            seen.add(host)
            if ctx.add_host(host, "urlscan") is None:
                continue
            out.append(
                Finding(module=self.name, target=host, kind="passive.host",
                        severity=Severity.INFO,
                        data={"url": page.get("url", ""), "ip": page.get("ip", "")})
            )
        return out


@register
class Shodan(Module):
    name = "shodan"
    description = "Query Shodan for the target's exposed services (needs SHODAN_API_KEY)"
    requires = ("domain", "network")

    async def run(self, ctx: Context) -> list[Finding]:
        if ctx.domain_is_ip:
            return []
        if not ctx.cfg.shodan_key:
            return [Finding(module=self.name, target=ctx.domain, kind="shodan.skipped",
                            severity=Severity.INFO, note="SHODAN_API_KEY not set")]
        params = {"query": f"hostname:{ctx.domain}", "key": ctx.cfg.shodan_key}
        try:
            async with httpx.AsyncClient(timeout=ctx.cfg.timeout,
                                         proxy=ctx.cfg.proxy) as client:
                resp = await client.get("https://api.shodan.io/shodan/host/search", params=params)
        except httpx.HTTPError as exc:
            return [Finding(module=self.name, target=ctx.domain, kind="shodan.error",
                            severity=Severity.INFO, note=str(exc))]
        if resp.status_code != 200:
            return [
                Finding(module=self.name, target=ctx.domain, kind="shodan.error",
                        severity=Severity.INFO,
                        note=f"HTTP {resp.status_code} {resp.text[:120]}")
            ]
        try:
            matches = resp.json().get("matches", [])
        except (json.JSONDecodeError, AttributeError):
            return []
        if not isinstance(matches, list):
            return []

        out: list[Finding] = []
        for match in matches[:200]:
            out.append(
                Finding(
                    module=self.name,
                    target=match.get("ip_str", ""),
                    kind="shodan.service",
                    severity=Severity.LOW,
                    data={
                        "port": match.get("port"),
                        "product": match.get("product", ""),
                        "banner": (match.get("data") or "")[:200],
                    },
                )
            )
        return out


@register
class GithubDork(Module):
    name = "github"
    description = "Search GitHub code for the domain (leaked configs, keys)"
    requires = ("domain", "network")

    async def run(self, ctx: Context) -> list[Finding]:
        if ctx.domain_is_ip:
            return []
        headers = {"Accept": "application/vnd.github+json", "User-Agent": ctx.cfg.user_agent}
        if ctx.cfg.github_token:
            headers["Authorization"] = f"Bearer {ctx.cfg.github_token}"
        params = {"q": f'"{ctx.domain}" password OR secret OR api_key', "per_page": "30"}
        try:
            async with httpx.AsyncClient(timeout=ctx.cfg.timeout, headers=headers,
                                         proxy=ctx.cfg.proxy) as client:
                resp = await client.get("https://api.github.com/search/code", params=params)
        except httpx.HTTPError as exc:
            return [Finding(module=self.name, target=ctx.domain, kind="github.error",
                            severity=Severity.INFO, note=str(exc))]
        if resp.status_code != 200:
            if resp.status_code in (401, 403):
                note = "GITHUB_TOKEN recommended (code search needs auth)"
            else:
                note = f"HTTP {resp.status_code}"
            return [Finding(module=self.name, target=ctx.domain, kind="github.error",
                            severity=Severity.INFO, note=note)]
        try:
            items = resp.json().get("items", [])
        except (json.JSONDecodeError, AttributeError):
            return []
        if not isinstance(items, list):
            return []

        out: list[Finding] = []
        for item in items:
            out.append(
                Finding(
                    module=self.name,
                    target=item.get("html_url", ""),
                    kind="github.code_hit",
                    severity=Severity.LOW,
                    data={"repo": (item.get("repository") or {}).get("full_name", ""),
                          "path": item.get("path", "")},
                )
            )
        return out
