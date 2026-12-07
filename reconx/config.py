"""Runtime configuration, loaded from environment / .env file."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

try:  # python-dotenv is optional at import time
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    load_dotenv = None


def _load_env() -> None:
    if load_dotenv is not None:
        for candidate in (Path.cwd() / ".env", Path(__file__).resolve().parent.parent / ".env"):
            if candidate.is_file():
                load_dotenv(candidate, override=False)
                break


def _int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _float(name: str, default: float) -> float:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _list(name: str) -> list[str]:
    raw = os.getenv(name, "")
    return [item.strip() for item in raw.split(",") if item.strip()]


@dataclass(slots=True)
class Config:
    """Everything the modules need to run."""

    timeout: float = 10.0
    concurrency: int = 40
    max_hosts: int = 60
    user_agent: str = "reconx/1.0"
    proxy: str | None = None
    resolvers: list[str] = field(default_factory=list)
    output_dir: Path = field(default_factory=lambda: Path("reports"))
    shodan_key: str | None = None
    github_token: str | None = None
    urlscan_key: str | None = None

    @classmethod
    def from_env(cls) -> "Config":
        _load_env()
        proxy = os.getenv("RECONX_PROXY", "").strip() or None
        return cls(
            timeout=max(0.5, _float("RECONX_TIMEOUT", 10.0)),
            concurrency=max(1, _int("RECONX_CONCURRENCY", 40)),
            max_hosts=max(1, _int("RECONX_MAX_HOSTS", 60)),
            user_agent=os.getenv("RECONX_USER_AGENT", "").strip() or "reconx/1.0",
            proxy=proxy,
            resolvers=_list("RECONX_RESOLVERS"),
            output_dir=Path(os.getenv("RECONX_OUTPUT_DIR", "reports").strip() or "reports"),
            shodan_key=os.getenv("SHODAN_API_KEY", "").strip() or None,
            github_token=os.getenv("GITHUB_TOKEN", "").strip() or None,
            urlscan_key=os.getenv("URLSCAN_API_KEY", "").strip() or None,
        )

    def overridden(
        self,
        *,
        timeout: float | None = None,
        concurrency: int | None = None,
        max_hosts: int | None = None,
        proxy: str | None = None,
        resolvers: list[str] | None = None,
    ) -> "Config":
        """Return a copy with CLI flags applied on top of the env defaults."""
        clone = Config(
            timeout=self.timeout,
            concurrency=self.concurrency,
            max_hosts=self.max_hosts,
            user_agent=self.user_agent,
            proxy=self.proxy,
            resolvers=list(self.resolvers),
            output_dir=self.output_dir,
            shodan_key=self.shodan_key,
            github_token=self.github_token,
            urlscan_key=self.urlscan_key,
        )
        if timeout is not None:
            clone.timeout = max(0.5, timeout)
        if concurrency is not None:
            clone.concurrency = max(1, concurrency)
        if max_hosts is not None:
            clone.max_hosts = max(1, max_hosts)
        if proxy is not None:
            clone.proxy = proxy or None
        if resolvers:
            clone.resolvers = list(resolvers)
        return clone
