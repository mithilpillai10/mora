"""Validate Mora tool identities and build immutable, exact-match route indexes."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from tripwire.tool_integrity import DEFAULT_MAX_REGISTRY_ENTRIES, tool_name_key

_SEPARATOR = "__"
_MAX_TOOL_NAME_LENGTH = 128
_SERVER_ID = re.compile(r"[a-z][a-z0-9-]{0,31}")
# Match the manifest registry's name grammar before applying the namespace limit.
_TOOL_NAME = re.compile(rf"[A-Za-z0-9_.-]{{1,{_MAX_TOOL_NAME_LENGTH}}}")
_MAX_RESERVED_NAMES = 1024


class ToolIdentityError(ValueError):
    """An invalid identity or an unsuccessful route index build."""


@dataclass(frozen=True, slots=True)
class ToolIdentity:
    """Bind an exact native tool name to a trusted, locally configured server ID."""

    server_id: str
    native_name: str

    def __post_init__(self) -> None:
        """Validate both exact spellings and the resulting virtual name length."""
        if type(self.server_id) is not str or _SERVER_ID.fullmatch(self.server_id) is None:
            raise ToolIdentityError(
                "server_id must be 1–32 ASCII characters, starting with a lowercase letter "
                "and containing only lowercase letters, digits or hyphens"
            )
        if type(self.native_name) is not str or _TOOL_NAME.fullmatch(self.native_name) is None:
            raise ToolIdentityError(
                "native_name must be 1–128 ASCII letters, digits, underscores, dots or hyphens"
            )
        if len(self.virtual_name) > _MAX_TOOL_NAME_LENGTH:
            raise ToolIdentityError("virtual_name exceeds 128 characters including server_id and separator")

    @property
    def virtual_name(self) -> str:
        """Return the exact client-visible name derived from the identity."""
        return f"{self.server_id}{_SEPARATOR}{self.native_name}"


@dataclass(frozen=True, slots=True, eq=False)
class ToolRouteIndex:
    """An immutable snapshot of candidate destinations, ordered by exact virtual name."""

    _by_virtual: Mapping[str, ToolIdentity] = field(repr=False)
    _by_native: Mapping[tuple[str, str], ToolIdentity] = field(repr=False)
    _ordered: tuple[ToolIdentity, ...] = field(repr=False)

    def __init__(
        self,
        identities: Iterable[ToolIdentity],
        *,
        reserved_names: Iterable[str] = (),
        capacity: int = DEFAULT_MAX_REGISTRY_ENTRIES,
    ) -> None:
        """Build atomically, rejecting collisions and input beyond either bound.

        The tool limit is configurable. The separate reservation limit is 1,024
        input names. Reserved names use the tool grammar and need no server prefix.
        """
        if type(capacity) is not int or capacity <= 0:
            raise ToolIdentityError("route index capacity must be a positive integer")

        reserved_keys: set[str] = set()
        for position, name in enumerate(reserved_names, start=1):
            if position > _MAX_RESERVED_NAMES:
                raise ToolIdentityError("reserved name capacity exceeded")
            if type(name) is not str or _TOOL_NAME.fullmatch(name) is None:
                raise ToolIdentityError(f"invalid reserved tool name at position {position}")
            key = tool_name_key(name)
            if key in reserved_keys:
                raise ToolIdentityError(f"reserved tool name collision at position {position}")
            reserved_keys.add(key)

        by_virtual: dict[str, ToolIdentity] = {}
        by_native: dict[tuple[str, str], ToolIdentity] = {}
        virtual_keys: set[str] = set()
        for position, identity in enumerate(identities, start=1):
            if position > capacity:
                raise ToolIdentityError("route index capacity exceeded")
            if type(identity) is not ToolIdentity:
                raise ToolIdentityError(f"expected a ToolIdentity at position {position}")
            name = identity.virtual_name
            key = tool_name_key(name)
            if name in by_virtual:
                raise ToolIdentityError(f"duplicate tool identity at position {position}")
            if key in reserved_keys:
                raise ToolIdentityError(f"virtual name collides with a reserved tool name at position {position}")
            if key in virtual_keys:
                raise ToolIdentityError(f"normalized virtual name collision at position {position}")
            virtual_keys.add(key)
            by_virtual[name] = identity
            by_native[identity.server_id, identity.native_name] = identity

        ordered = tuple(by_virtual[name] for name in sorted(by_virtual))
        object.__setattr__(self, "_by_virtual", MappingProxyType(by_virtual))
        object.__setattr__(self, "_by_native", MappingProxyType(by_native))
        object.__setattr__(self, "_ordered", ordered)

    def lookup_virtual(self, virtual_name: str) -> ToolIdentity | None:
        """Return the exact virtual match, or None if the name is absent."""
        if type(virtual_name) is not str:
            return None
        return self._by_virtual.get(virtual_name)

    def lookup_native(self, server_id: str, native_name: str) -> ToolIdentity | None:
        """Return the exact configured server and native name match, or None."""
        if type(server_id) is not str or type(native_name) is not str:
            return None
        return self._by_native.get((server_id, native_name))

    def __iter__(self) -> Iterator[ToolIdentity]:
        """Iterate over identities in lexicographic, case-sensitive virtual name order."""
        return iter(self._ordered)

    def __len__(self) -> int:
        """Return the number of indexed routes."""
        return len(self._ordered)
