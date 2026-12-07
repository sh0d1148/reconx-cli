"""RDAP registration data (whois successor, structured JSON)."""

from __future__ import annotations

import httpx

from reconx.context import Context
from reconx.models import Finding, Severity
from reconx.registry import Module, register

BOOTSTRAP = "https://rdap.org/domain/{name}"


@register
class Rdap(Module):
    name = "rdap"
    description = "Fetch registry registration data (registrar, dates, status, nameservers)"
    requires = ("domain", "network")

    async def run(self, ctx: Context) -> list[Finding]:
        if ctx.domain_is_ip:
            return []
        url = BOOTSTRAP.format(name=ctx.domain)
        try:
            async with httpx.AsyncClient(
                timeout=ctx.cfg.timeout,
                follow_redirects=True,
                headers={"Accept": "application/rdap+json", "User-Agent": ctx.cfg.user_agent},
                proxy=ctx.cfg.proxy,
            ) as client:
                resp = await client.get(url)
        except httpx.HTTPError as exc:
            return [
                Finding(module=self.name, target=ctx.domain, kind="rdap.error",
                        severity=Severity.INFO, note=str(exc))
            ]
        if resp.status_code != 200:
            return [
                Finding(module=self.name, target=ctx.domain, kind="rdap.error",
                        severity=Severity.INFO, note=f"HTTP {resp.status_code}")
            ]
        try:
            payload = resp.json()
        except ValueError:
            return []
        if not isinstance(payload, dict):
            return []

        out: list[Finding] = []
        statuses = [str(s) for s in payload.get("status") or []]
        events = {
            e.get("eventAction"): e.get("eventDate")
            for e in payload.get("events") or []
            if isinstance(e, dict)
        }
        nameservers = [
            str(ns.get("ldhName", "")).rstrip(".")
            for ns in payload.get("nameservers") or []
            if isinstance(ns, dict) and ns.get("ldhName")
        ]
        registrar = ""
        for entity in payload.get("entities") or []:
            if not isinstance(entity, dict):
                continue
            if "registrar" not in (entity.get("roles") or []):
                continue
            vcard = entity.get("vcardArray") or [None, []]
            if len(vcard) < 2 or not isinstance(vcard[1], list):
                continue
            for item in vcard[1]:
                if isinstance(item, list) and item and item[0] == "fn" and len(item) > 3:
                    registrar = str(item[3])
                    break
            if registrar:
                break

        out.append(
            Finding(
                module=self.name,
                target=ctx.domain,
                kind="domain.registration",
                severity=Severity.INFO,
                data={
                    "registrar": registrar,
                    "status": statuses,
                    "events": events,
                    "nameservers": nameservers,
                    "handle": payload.get("handle", ""),
                },
            )
        )
        for ns in nameservers:
            if ns:
                ctx.add_host(ns, "rdap-ns")

        risky = {"client transfer prohibited", "client hold", "pending delete", "redemption period"}
        hits = sorted(risky.intersection({s.lower() for s in statuses}))
        if hits:
            out.append(
                Finding(
                    module=self.name,
                    target=ctx.domain,
                    kind="domain.status",
                    severity=(
                        Severity.MEDIUM
                        if {"pending delete", "redemption period"} & set(hits)
                        else Severity.LOW
                    ),
                    data={"status": hits},
                )
            )
        if "expiration" in events:
            out.append(
                Finding(
                    module=self.name,
                    target=ctx.domain,
                    kind="domain.expiry",
                    severity=Severity.INFO,
                    data={"expires": events["expiration"]},
                    note="check for expiry-based hijacking risk",
                )
            )
        return out
