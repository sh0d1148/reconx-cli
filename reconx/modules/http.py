"""HTTP fingerprinting: status, headers, missing security headers, tech hints."""

from __future__ import annotations

import asyncio
import re

import httpx

from reconx.context import Context
from reconx.models import Finding, Severity
from reconx.net import host_url, http_client
from reconx.registry import Module, register

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS missing",
    "content-security-policy": "CSP missing",
    "x-content-type-options": "X-Content-Type-Options missing",
    "x-frame-options": "X-Frame-Options missing",
    "referrer-policy": "Referrer-Policy missing",
    "permissions-policy": "Permissions-Policy missing",
}

TECH_HEADERS = ("server", "x-powered-by", "x-generator", "x-aspnet-version", "via", "x-cache")

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.IGNORECASE
)


@register
class HttpFingerprint(Module):
    name = "http"
    description = "Fingerprint HTTP responses, headers, titles and security headers"
    requires = ("host", "network")

    async def run(self, ctx: Context) -> list[Finding]:
        sem = ctx.semaphore(0.5)
        out: list[Finding] = []
        async with http_client(ctx.cfg) as client:

            async def probe(host: str) -> None:
                async with sem:
                    await self._probe(ctx, client, host, out)

            await asyncio.gather(*(probe(h) for h in ctx.host_names()))
        return out

    async def _probe(
        self, ctx: Context, client: httpx.AsyncClient, host: str, out: list[Finding]
    ) -> None:
        # https first; fall back to plain http only when the TLS attempt fails
        for scheme in ("https", "http"):
            url = host_url(host, scheme, ctx.port_for(host))
            try:
                resp = await client.get(url)
            except httpx.HTTPError:
                continue

            headers = {k.lower(): v for k, v in resp.headers.items()}
            tech = {h: headers[h] for h in TECH_HEADERS if h in headers}
            body = resp.text[:20000] if resp.content else ""
            title_match = TITLE_RE.search(body)
            generator = GENERATOR_RE.search(body)
            if generator:
                tech["generator"] = generator.group(1)

            out.append(
                Finding(
                    module=self.name,
                    target=url,
                    kind="http.response",
                    severity=Severity.INFO,
                    data={
                        "status": resp.status_code,
                        "final_url": str(resp.url),
                        "title": title_match.group(1).strip()[:120] if title_match else "",
                        "tech": tech,
                        "content_length": len(resp.content or b""),
                    },
                )
            )

            if scheme == "https":
                missing = [msg for h, msg in SECURITY_HEADERS.items() if h not in headers]
                if missing:
                    out.append(
                        Finding(
                            module=self.name,
                            target=url,
                            kind="http.missing_headers",
                            severity=Severity.LOW if len(missing) > 2 else Severity.INFO,
                            data={"missing": missing},
                        )
                    )

            if resp.status_code in (401, 403):
                out.append(
                    Finding(module=self.name, target=url, kind="http.protected",
                            severity=Severity.INFO, data={"status": resp.status_code})
                )
            if resp.status_code >= 500:
                out.append(
                    Finding(module=self.name, target=url, kind="http.server_error",
                            severity=Severity.LOW, data={"status": resp.status_code})
                )

            # directory listing heuristics
            if "index of /" in body[:2000].lower():
                out.append(
                    Finding(module=self.name, target=url, kind="http.directory_listing",
                            severity=Severity.MEDIUM)
                )
            # exposed common files
            for path, label in (
                ("/.git/HEAD", "git"),
                ("/.env", "dotenv"),
                ("/robots.txt", "robots"),
            ):
                try:
                    sub = await client.get(f"{url}{path}")
                except httpx.HTTPError:
                    continue
                if sub.status_code != 200 or _is_html(sub):
                    continue
                out.append(
                    Finding(
                        module=self.name,
                        target=f"{url}{path}",
                        kind=f"http.exposed.{label}",
                        severity=Severity.HIGH if label in ("git", "dotenv") else Severity.INFO,
                        data={"status": sub.status_code, "size": len(sub.content or b"")},
                    )
                )
            return  # one working scheme per host is enough


def _is_html(resp: httpx.Response) -> bool:
    """Soft-404 pages are served as HTML with status 200, so they are not exposures."""
    ctype = resp.headers.get("content-type", "").lower()
    if "html" in ctype:
        return True
    body = (resp.text[:400] if resp.content else "").lstrip().lower()
    return body.startswith("<!doctype html") or body.startswith("<html")
