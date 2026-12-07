"""Subdomain takeover detection via dangling CNAME fingerprints."""

from __future__ import annotations

import asyncio

import httpx

from reconx.context import Context
from reconx.models import Finding, Severity
from reconx.net import host_url, http_client, resolve_record
from reconx.registry import Module, register

# (cname suffix, service, body marker)
FINGERPRINTS: tuple[tuple[str, str, str], ...] = (
    ("github.io", "GitHub Pages", "there isn't a github pages site here"),
    ("herokuapp.com", "Heroku", "no such app"),
    ("herokudns.com", "Heroku", "no such app"),
    ("s3.amazonaws.com", "AWS S3", "nosuchbucket"),
    ("cloudfront.net", "CloudFront", "bad request"),
    ("azurewebsites.net", "Azure App Service", "404 web site not found"),
    ("cloudapp.azure.com", "Azure Cloud App", ""),
    ("trafficmanager.net", "Azure Traffic Manager", ""),
    ("blob.core.windows.net", "Azure Blob", "blobnotfound"),
    ("netlify.app", "Netlify", "not found - request id"),
    ("netlify.com", "Netlify", "not found - request id"),
    ("vercel.app", "Vercel", "the deployment could not be found"),
    ("surge.sh", "Surge", "project not found"),
    ("bitbucket.io", "Bitbucket", "repository not found"),
    ("readthedocs.io", "ReadTheDocs", "unknown to read the docs"),
    ("ghost.io", "Ghost", "domain is not configured"),
    ("wordpress.com", "WordPress", "doesn't exist"),
    ("cargocollective.com", "Cargo", "404 not found"),
    ("tumblr.com", "Tumblr", "there's nothing here"),
    ("zendesk.com", "Zendesk", "help center closed"),
    ("freshdesk.com", "Freshdesk", "may have been moved"),
    ("statuspage.io", "Statuspage", "better luck next time"),
    ("pantheonsite.io", "Pantheon", "404 unknown site"),
    ("unbounce.com", "Unbounce", "the requested url was not found"),
    ("smartjobboard.com", "SmartJobBoard", "this job board website is either expired"),
    ("fastly.net", "Fastly", "fastly error: unknown domain"),
    ("shopify.com", "Shopify", "sorry, this shop is currently unavailable"),
    ("myshopify.com", "Shopify", "sorry, this shop is currently unavailable"),
    ("kinsta.cloud", "Kinsta", "no site configured at this address"),
    ("ngrok.io", "ngrok", "tunnel"),
    ("ngrok-free.app", "ngrok", "tunnel"),
)


@register
class Takeover(Module):
    name = "takeover"
    description = "Detect dangling CNAMEs pointing at unclaimed SaaS resources"
    requires = ("host", "network")

    async def run(self, ctx: Context) -> list[Finding]:
        assert ctx.resolver is not None
        sem = ctx.semaphore(0.5)
        out: list[Finding] = []
        async with http_client(ctx.cfg) as client:

            async def check(host: str) -> None:
                async with sem:
                    cnames = await resolve_record(ctx.resolver, host, "CNAME")
                if not cnames:
                    return
                for cname in cnames:
                    low = cname.lower().rstrip(".")
                    for suffix, service, marker in FINGERPRINTS:
                        # boundary match: "evilgithub.io" must not match "github.io"
                        if low != suffix and not low.endswith(f".{suffix}"):
                            continue
                        body = await self._fetch(client, host, ctx.port_for(host))
                        if marker and marker not in body.lower():
                            continue
                        out.append(
                            Finding(
                                module=self.name,
                                target=host,
                                kind="takeover.suspect",
                                severity=Severity.HIGH,
                                data={"cname": cname, "service": service},
                                note=f"dangling CNAME to {service}, claim it to hijack the host",
                            )
                        )
                        break

            await asyncio.gather(*(check(h) for h in ctx.host_names()))
        return out

    @staticmethod
    async def _fetch(client: httpx.AsyncClient, host: str, port: int | None = None) -> str:
        """Body of the unclaimed-resource page; https first, http as fallback."""
        for scheme in ("https", "http"):
            try:
                resp = await client.get(host_url(host, scheme, port))
            except httpx.HTTPError:
                continue
            if resp.content:
                return resp.text[:4000]
        return ""
