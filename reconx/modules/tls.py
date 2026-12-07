"""TLS certificate inspection: expiry, SANs, weak protocol versions."""

from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import ExtensionOID

from reconx.context import Context
from reconx.models import Finding, Severity
from reconx.registry import Module, register


@register
class TlsInfo(Module):
    name = "tls"
    description = "Inspect TLS certificates: expiry, SANs, protocol version"
    requires = ("host", "network")

    async def run(self, ctx: Context) -> list[Finding]:
        sem = ctx.semaphore(0.5)
        results: list[Finding] = []

        async def inspect(host: str) -> None:
            port = ctx.port_for(host)
            async with sem:
                info = await asyncio.to_thread(self._fetch, host, ctx.cfg.timeout, port)
            if info is None:
                return
            results.append(
                Finding(
                    module=self.name,
                    target=host,
                    kind="tls.certificate",
                    severity=Severity.INFO,
                    data=info,
                )
            )
            for san in info.get("sans", []):
                if san and "." in san:
                    ctx.add_host(san, "tls-san")
            days = info.get("days_left")
            if days is not None and days < 0:
                results.append(
                    Finding(module=self.name, target=host, kind="tls.expired",
                            severity=Severity.MEDIUM, data={"days_left": days})
                )
            elif days is not None and days < 15:
                results.append(
                    Finding(module=self.name, target=host, kind="tls.expiring",
                            severity=Severity.LOW, data={"days_left": days})
                )
            if info.get("protocol") in ("TLSv1", "TLSv1.1"):
                results.append(
                    Finding(module=self.name, target=host, kind="tls.legacy_protocol",
                            severity=Severity.LOW, data={"protocol": info["protocol"]})
                )

        await asyncio.gather(*(inspect(h) for h in ctx.host_names()))
        return results

    @staticmethod
    def _fetch(host: str, timeout: float, port: int | None = None) -> dict | None:
        ctx_ssl = ssl.create_default_context()
        ctx_ssl.check_hostname = False
        ctx_ssl.verify_mode = ssl.CERT_NONE
        # allow old versions so the protocol version report is meaningful
        try:
            ctx_ssl.minimum_version = ssl.TLSVersion.TLSv1
        except (AttributeError, ValueError):  # pragma: no cover
            pass
        try:
            with socket.create_connection((host, port or 443), timeout=timeout) as raw:
                with ctx_ssl.wrap_socket(raw, server_hostname=host) as tls:
                    der = tls.getpeercert(binary_form=True)
                    protocol = tls.version()
        except (OSError, ssl.SSLError):
            return None
        if not der:
            return None
        try:
            cert = x509.load_der_x509_certificate(der, default_backend())
        except ValueError:
            return None

        sans: list[str] = []
        try:
            ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            sans = [str(name.value).removeprefix("*.") for name in ext.value][:50]
        except x509.ExtensionNotFound:
            pass

        not_after = (
            cert.not_valid_after_utc
            if hasattr(cert, "not_valid_after_utc")
            else cert.not_valid_after.replace(tzinfo=timezone.utc)
        )
        days_left = (not_after - datetime.now(timezone.utc)).days
        not_before = (
            cert.not_valid_before_utc
            if hasattr(cert, "not_valid_before_utc")
            else cert.not_valid_before.replace(tzinfo=timezone.utc)
        )
        return {
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "days_left": days_left,
            "sans": sorted(set(sans)),
            "protocol": protocol,
        }
