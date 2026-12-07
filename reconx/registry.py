"""Module base class and registry."""

from __future__ import annotations

from typing import Callable

from reconx.context import Context
from reconx.models import Finding


class Module:
    """A recon unit. Subclasses implement `run`."""

    name: str = "module"
    description: str = ""
    #: what the module needs: "domain" (registrable domain), "host" (resolvable hosts),
    #: "network" (outbound traffic). Used for display and for skipping on IP targets.
    requires: tuple[str, ...] = ()

    async def run(self, ctx: Context) -> list[Finding]:  # pragma: no cover - interface
        raise NotImplementedError


_REGISTRY: dict[str, Callable[[], Module]] = {}


def register(cls: type[Module]) -> type[Module]:
    _REGISTRY[cls.name] = cls
    return cls


def available() -> dict[str, Module]:
    return {name: factory() for name, factory in _REGISTRY.items()}


def get(names: list[str]) -> list[Module]:
    mods = available()
    unknown = [n for n in names if n not in mods]
    if unknown:
        raise KeyError(f"unknown module(s): {', '.join(unknown)}")
    return [mods[n] for n in names]


def all_names() -> list[str]:
    return sorted(_REGISTRY)
