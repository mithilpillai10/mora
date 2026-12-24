"""Offline regression coverage for aggregate catalog publication and dispatch bindings."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from copy import deepcopy
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import pytest
from mcp.types import ListToolsResult, Tool

import tripwire.aggregated_catalog as catalog
from tripwire.aggregated_catalog import (
    AggregatedCatalog,
    CatalogError,
    CatalogSnapshot,
    UpstreamBinding,
    UpstreamPage,
)
from tripwire.aggregator_config import AggregatorConfig, HttpUpstreamConfig, StdioUpstreamConfig
from tripwire.tool_identity import ToolIdentityError
from tripwire.tool_integrity import compute_tool_fingerprint

AUTH = UUID(int=1)
OTHER_AUTH = UUID(int=2)
CONFIG = AggregatorConfig(
    1, (HttpUpstreamConfig("remote", "https://example.invalid/mcp"), StdioUpstreamConfig("local", ("example",)))
)
BINDINGS = {
    "remote": UpstreamBinding(UUID(int=3), UUID(int=4)),
    "local": UpstreamBinding(UUID(int=5), UUID(int=6)),
}


@dataclass
class Clock:
    now_ns: int = 1_000_000_000

    def __call__(self) -> int:
        return self.now_ns

    def advance(self, ms: int) -> None:
        self.now_ns += ms * 1_000_000


def tool(name: str = "read", **fields: Any) -> dict[str, Any]:
    return {"name": name, "inputSchema": {"type": "object"}, **fields}


def page(
    server: str, *tools: dict[str, Any], cursor: str | None = None,
    binding: UpstreamBinding | None = None, **fields: Any,
) -> UpstreamPage:
    return UpstreamPage(server, binding or BINDINGS[server], {"tools": list(tools), **fields}, cursor)


def names(manager: AggregatedCatalog, snapshot: CatalogSnapshot, auth: UUID = AUTH) -> list[str]:
    result = manager.page(snapshot, auth)
    collected = [item["name"] for item in result["tools"]]
    while "nextCursor" in result:
        result = manager.page(snapshot, auth, result["nextCursor"])
        collected.extend(item["name"] for item in result["tools"])
    return collected


def test_mixed_servers_same_names_and_order_independent_output() -> None:
    manager = AggregatedCatalog(CONFIG, AUTH, BINDINGS)
    local = [tool("write"), tool()]
    remote = [tool("write"), tool()]
    first = manager.refresh(AUTH, [page("remote", *remote, serverInfo={"name": "local"}), page("local", *local)])
    expected = ["local__read", "local__write", "remote__read", "remote__write"]
    assert names(manager, first) == expected
    assert manager.lookup(first, AUTH, "remote__read").binding == BINDINGS["remote"]
    reverse = AggregatorConfig(1, CONFIG.servers[::-1])
    other = AggregatedCatalog(reverse, AUTH, BINDINGS)
    second = other.refresh(AUTH, [page("local", *reversed(local)), page("remote", *reversed(remote))])
    assert names(other, second) == expected
    assert other.lookup(second, AUTH, "REMOTE__read") is None
    assert other.lookup(second, AUTH, "read") is None


def test_native_fingerprint_metadata_sdk_and_mutation_isolation() -> None:
    manager = AggregatedCatalog(CONFIG, AUTH, BINDINGS)
    definition = tool(
        title="Read", description="Read records", annotations={"readOnlyHint": True, "x-hint": "label"},
        inputSchema={"type": "object", "properties": {"key": {"type": "string", "x-mcp-header": "X-Key"}}},
        outputSchema={"type": "object", "additionalProperties": False},
        icons=[{"src": "https://example.invalid/icon.png", "sizes": ["24x24"]}],
        execution={"taskSupport": "optional"}, _meta={"demo/source": {"tags": ["original"]}},
        **{"x-provider": {"types": ["row", None]}},
    )
    expected = deepcopy(definition)
    sdk_tool = Tool(name="sdk", inputSchema={"type": "object"}, annotations={"readOnlyHint": True})
    sdk_result = ListToolsResult(tools=[sdk_tool], ttl_ms=90, cache_scope="public")
    build = manager.begin_refresh(AUTH)
    manager.stage_page(build, page("local", definition))
    definition["inputSchema"]["properties"]["key"]["type"] = "number"
    assert definition["description"] == expected["description"]
    manager.stage_page(build, UpstreamPage("remote", BINDINGS["remote"], sdk_result))
    snapshot = manager.publish(build)
    sdk_tool.input_schema["type"] = "array"
    assert manager.lookup(snapshot, AUTH, "remote__sdk").native_definition == {
        "name": "sdk", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True},
    }
    route = manager.lookup(snapshot, AUTH, "local__read")
    assert route.identity.native_name == "read"
    assert route.fingerprint == compute_tool_fingerprint(expected)
    route.native_definition["_meta"]["demo/source"]["tags"].append("changed copy")
    wire_page = manager.page(snapshot, AUTH)
    assert wire_page["tools"][0] == {**expected, "name": "local__read"}
    wire_page["tools"][0]["annotations"]["readOnlyHint"] = False
    assert manager.page(snapshot, AUTH)["tools"][0]["annotations"]["readOnlyHint"] is True
    assert route.native_definition == expected


def test_mutating_only_a_wire_extension_quarantines_the_native_tool() -> None:
    manager = AggregatedCatalog(CONFIG, AUTH, BINDINGS)
    original = tool(**{"x-extension": {"version": 1}})
    mutated = tool(**{"x-extension": {"version": 2}})
    manager.refresh(AUTH, [page("local", original), page("remote", original)])
    snapshot = manager.refresh(AUTH, [page("local", mutated), page("remote", original)])
    assert names(manager, snapshot) == ["remote__read"]
    evidence = manager.quarantine_evidence("local", BINDINGS["local"], "read")
    assert "mutated" in evidence.reason and evidence.fingerprint == compute_tool_fingerprint(mutated)


def test_quarantine_survives_failed_refresh_and_later_clean_definitions() -> None:
    manager = AggregatedCatalog(CONFIG, AUTH, BINDINGS)
    original = manager.refresh(AUTH, [page("local", tool()), page("remote", tool())])
    poisoned = tool("poisoned", description="Read\u200b records")
    mutated = tool(description="A different description")
    with pytest.raises(CatalogError, match="missing or incomplete"):
        manager.refresh(AUTH, [page("local", poisoned, mutated, tool("new"))])
    assert poisoned["description"] == "Read\u200b records"
    assert manager.lookup(original, AUTH, "local__read") is None
    poisoned_evidence = manager.quarantine_evidence("local", BINDINGS["local"], "poisoned")
    mutated_evidence = manager.quarantine_evidence("local", BINDINGS["local"], "read")
    assert "poisoning" in poisoned_evidence.reason and poisoned_evidence.findings
    assert "mutated" in mutated_evidence.reason and mutated_evidence.fingerprint == compute_tool_fingerprint(mutated)
    with pytest.raises(CatalogError, match="shadows"):
        manager.refresh(AUTH, [page("local", tool("POISONED")), page("remote")])
    current = manager.refresh(AUTH, [
        page("local", tool("poisoned"), tool(), tool("new", description="First committed definition")),
        page("remote", tool()),
    ])
    assert names(manager, current) == ["local__new", "remote__read"]
    assert manager.lookup(current, AUTH, "local__poisoned") is None
    assert manager.lookup(current, AUTH, "local__read") is None
    assert manager.quarantine_evidence("local", BINDINGS["local"], "read") == mutated_evidence


@pytest.mark.parametrize(
    ("tools", "reservations", "message"),
    [
        ([tool(), tool("READ")], (), "normalized native"),
        ([tool(), tool(" ｒead ")], (), "normalized native"),
        ([tool()], ("LOCAL__READ",), "reserved"),
        ([tool("x" * 128)], (), "virtual_name exceeds"),
        ([tool("not a name")], (), "native_name"),
    ],
)
def test_reject_identity_errors(
    tools: list[dict[str, Any]], reservations: tuple[str, ...], message: str,
) -> None:
    manager = AggregatedCatalog(CONFIG, AUTH, BINDINGS, reserved_names=reservations)
    with pytest.raises(CatalogError, match=message):
        manager.refresh(AUTH, [page("local", *tools), page("remote")])
    assert manager.cached_snapshot(AUTH) is None


@pytest.mark.parametrize(
    "invalid",
    [
        {}, {"tools": None}, {"tools": [None]}, {"tools": [{"name": "no_schema"}]},
        {"tools": [tool(inputSchema="schema")]}, {"tools": [tool(annotations={"readOnlyHint": "true"})]},
        {"tools": [], "nextCursor": False}, {"tools": [], "nextCursor": "\ud800"},
        {"tools": [], "nextCursor": "é" * 513}, {"tools": [], "next_cursor": "legacy"},
        {"tools": [], "resultType": "input_required"}, {"tools": [], "cacheScope": "shared"},
        {"tools": [], "ttlMs": True}, {"tools": [], "_meta": []},
    ],
)
def test_invalid_page_aborts_refresh(invalid: dict[str, Any]) -> None:
    manager = AggregatedCatalog(CONFIG, AUTH, BINDINGS)
    with pytest.raises(CatalogError):
        manager.refresh(AUTH, [page("local", tool(), ttlMs=1000), UpstreamPage("remote", BINDINGS["remote"], invalid)])
    assert manager.cached_snapshot(AUTH) is None


def test_incomplete_extra_unconfigured_and_wrong_cursor_pages() -> None:
    manager = AggregatedCatalog(CONFIG, AUTH, BINDINGS)
    local_next = page("local", nextCursor="next")
    for pages, message in [
        ([local_next, page("remote")], "incomplete"),
        ([page("local"), page("local"), page("remote")], "after completion"),
        ([page("remote"), UpstreamPage("unconfigured", BINDINGS["local"], {"tools": []})], "unconfigured"),
        ([local_next, page("local", cursor="other"), page("remote")], "unexpected"),
        ([page("local", cursor="next"), page("remote")], "unexpected"),
    ]:
        with pytest.raises(CatalogError, match=message):
            manager.refresh(AUTH, pages)


def test_opaque_empty_cursor_and_repeated_or_cyclic_cursors() -> None:
    manager = AggregatedCatalog(CONFIG, AUTH, BINDINGS)
    first = page("local", tool("before"), nextCursor="")
    last = page("local", tool("after"), cursor="")
    assert names(manager, manager.refresh(AUTH, [first, page("remote"), last])) == ["local__after", "local__before"]
    for continuation in [
        [page("local", cursor="", nextCursor="")],
        [page("local", cursor="", nextCursor="next"), page("local", cursor="next", nextCursor="")],
    ]:
        with pytest.raises(CatalogError, match="repeated"):
            manager.refresh(AUTH, [first, *continuation])
    with pytest.raises(CatalogError, match="duplicate"):
        manager.refresh(AUTH, [first, page("local", tool("before"), cursor=""), page("remote")])
    assert manager.quarantine_evidence("local", BINDINGS["local"], "before") is not None


def test_authorization_context_and_cursor_separation() -> None:
    manager = AggregatedCatalog(CONFIG, AUTH, BINDINGS, allow_public_cache=True)
    other_binding = UpstreamBinding(BINDINGS["local"].runtime_id, UUID(int=7))
    foreign = AggregatedCatalog(CONFIG, OTHER_AUTH, {**BINDINGS, "local": other_binding}, allow_public_cache=True)
    tools = [tool(f"read_{i:03}") for i in range(65)]
    local = page("local", *tools, ttlMs=1000, cacheScope="public")
    remote = page("remote", ttlMs=1000, cacheScope="public")
    snapshot = manager.refresh(AUTH, [local, remote])
    with pytest.raises(CatalogError, match="mismatched"):
        foreign.refresh(OTHER_AUTH, [local, remote])
    other = foreign.refresh(OTHER_AUTH, [page("local", *tools, binding=other_binding), remote])
    assert snapshot.cache_scope == "private"  # Context-bound continuations are never shared.
    assert manager.cached_snapshot(OTHER_AUTH) is None
    assert manager.cached_snapshot(AUTH) is snapshot
    assert manager.lookup(snapshot, OTHER_AUTH, "local__read_000") is None
    assert foreign.lookup(snapshot, OTHER_AUTH, "local__read_000") is None
    cursor = manager.page(snapshot, AUTH)["nextCursor"]
    with pytest.raises(CatalogError, match="foreign catalog snapshot"):
        manager.page(snapshot, OTHER_AUTH, cursor)
    with pytest.raises(CatalogError, match="foreign catalog cursor"):
        foreign.page(other, OTHER_AUTH, cursor)
    with pytest.raises(CatalogError, match="authorization context"):
        manager.begin_refresh(OTHER_AUTH)
    assert manager.cached_snapshot(AUTH) is snapshot


def test_targeted_invalidation_and_replacement_preserve_unrelated_pins() -> None:
    manager = AggregatedCatalog(CONFIG, AUTH, BINDINGS)
    original = manager.refresh(AUTH, [page("local", tool()), page("remote", tool())])
    old_binding = BINDINGS["local"]
    replacement = UpstreamBinding(UUID(int=8), old_binding.authorization_context)
    stale = manager.begin_refresh(AUTH)
    manager.stage_page(stale, page("local", tool(description="mutation")))
    assert manager.quarantine_evidence("local", old_binding, "read") is not None
    manager.replace_upstream("local", old_binding, replacement)
    assert manager.quarantine_evidence("local", old_binding, "read") is None
    assert manager.lookup(original, AUTH, "local__read") is None
    assert not manager.invalidate_upstream("local", old_binding)
    with pytest.raises(CatalogError, match="stale"):
        manager.publish(stale)
    with pytest.raises(CatalogError, match="mismatched"):
        manager.refresh(AUTH, [page("local", tool()), page("remote")])
    fresh = manager.refresh(AUTH, [
        page("local", tool(description="replacement"), binding=replacement),
        page("remote", tool(description="mutation")),
    ])
    assert manager.lookup(fresh, AUTH, "local__read").binding == replacement
    assert manager.lookup(fresh, AUTH, "remote__read") is None
    assert manager.invalidate_upstream("local", replacement)
    assert manager.lookup(fresh, AUTH, "local__read") is None
    with pytest.raises(CatalogError, match="stale"):
        manager.page(fresh, AUTH)


def test_atomic_cancel_and_stale_build_with_later_winner() -> None:
    manager = AggregatedCatalog(CONFIG, AUTH, BINDINGS)
    local = page("local", tool(), ttlMs=1000)
    remote = page("remote", tool(), ttlMs=1000)
    old = manager.refresh(AUTH, [local, remote])
    stale = manager.begin_refresh(AUTH)
    manager.stage_page(stale, local)
    assert manager.cached_snapshot(AUTH) is None
    assert manager.lookup(old, AUTH, "local__read") is None
    winner = manager.begin_refresh(AUTH)
    manager.stage_page(winner, remote)
    manager.stage_page(winner, local)
    published = manager.publish(winner)
    assert published.generation > stale.generation > old.generation
    with pytest.raises(CatalogError, match="stale"):
        manager.stage_page(stale, remote)
    with pytest.raises(CatalogError, match="stale"):
        manager.publish(stale)
    manager.cancel(stale)
    assert manager.cached_snapshot(AUTH) is published

    def cancelled() -> Iterator[UpstreamPage]:
        yield page("local", tool("cancelled"))
        yield remote
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        manager.refresh(AUTH, cancelled())
    current = manager.refresh(AUTH, [page("local", tool("cancelled", description="new")), remote])
    assert names(manager, current) == ["local__cancelled", "remote__read"]


@pytest.mark.parametrize("ttl", [{}, {"ttlMs": 0}, {"ttlMs": -1}])
def test_nonpositive_and_absent_ttl_are_immediate_only(ttl: dict[str, Any]) -> None:
    clock = Clock()
    manager = AggregatedCatalog(CONFIG, AUTH, BINDINGS, clock_ns=clock)
    snapshot = manager.refresh(AUTH, [page("local", tool(), **ttl), page("remote", ttlMs=500)])
    assert manager.page(snapshot, AUTH)["ttlMs"] == 0
    assert manager.cached_snapshot(AUTH) is None
    assert manager.lookup(snapshot, AUTH, "local__read") is not None
    clock.advance(500)
    assert manager.lookup(snapshot, AUTH, "local__read") is None


def test_remaining_ttl_uses_individual_arrival_times_and_clamps() -> None:
    clock = Clock()
    manager = AggregatedCatalog(CONFIG, AUTH, BINDINGS, clock_ns=clock)
    refresh = manager.begin_refresh(AUTH)
    manager.stage_page(refresh, page("local", tool(), ttlMs=100, nextCursor="next"))
    clock.advance(70)
    manager.stage_page(refresh, page("local", cursor="next", ttlMs=50))
    clock.advance(10)
    manager.stage_page(refresh, page("remote", ttlMs=400_000))
    snapshot = manager.publish(refresh)
    assert manager.page(snapshot, AUTH)["ttlMs"] == 20
    clock.advance(19)
    assert manager.cached_snapshot(AUTH) is snapshot
    assert manager.page(snapshot, AUTH)["ttlMs"] == 1
    clock.advance(1)
    assert manager.cached_snapshot(AUTH) is None
    assert manager.lookup(snapshot, AUTH, "local__read") is None
    clamped = manager.refresh(AUTH, [page("local", ttlMs=400_000), page("remote", ttlMs=400_001)])
    assert manager.page(clamped, AUTH)["ttlMs"] == 300_000


def test_buffered_pages_keep_original_receipt_and_can_be_listed_immediately() -> None:
    clock = Clock()
    manager = AggregatedCatalog(CONFIG, AUTH, BINDINGS, clock_ns=clock)
    result = {"tools": [tool()], "ttlMs": 20}
    buffered = UpstreamPage("local", BINDINGS["local"], result, received_ns=clock())
    clock.advance(30)
    snapshot = manager.refresh(AUTH, [buffered, page("remote", ttlMs=60)])
    assert manager.page(snapshot, AUTH)["ttlMs"] == 0
    assert names(manager, snapshot) == ["local__read"]
    assert manager.cached_snapshot(AUTH) is None
    assert manager.lookup(snapshot, AUTH, "local__read") is None


def test_public_scope_requires_every_page_and_effective_policy() -> None:
    public = page("local", cacheScope="public", ttlMs=500)
    private = page("remote", cacheScope="private", ttlMs=500)
    remote_public = page("remote", cacheScope="public", ttlMs=500)
    permitted = AggregatedCatalog(CONFIG, AUTH, BINDINGS, allow_public_cache=True)
    assert permitted.refresh(AUTH, [public, private]).cache_scope == "private"
    assert permitted.refresh(AUTH, [public, remote_public]).cache_scope == "public"
    default = AggregatedCatalog(CONFIG, AUTH, BINDINGS)
    assert default.refresh(AUTH, [public, remote_public]).cache_scope == "private"
    with pytest.raises(CatalogError, match="inconsistent"):
        permitted.refresh(AUTH, [
            page("local", cacheScope="public", nextCursor="next"), page("local", cursor="next"), remote_public,
        ])


@pytest.mark.parametrize("count", [62, 620, 1024])
def test_catalog_size_and_continuation(count: int) -> None:
    manager = AggregatedCatalog(CONFIG, AUTH, BINDINGS)
    all_tools = [tool(f"read_{i:04}") for i in range(count)]
    initial = page("local", *reversed(all_tools), nextCursor="secret-upstream-cursor")
    final = page("local", cursor="secret-upstream-cursor")
    snapshot = manager.refresh(AUTH, [initial, page("remote"), final])
    assert snapshot.tool_count == count
    assert names(manager, snapshot) == [f"local__{item['name']}" for item in all_tools]
    first = manager.page(snapshot, AUTH)
    assert len(first["tools"]) == min(count, catalog.DOWNSTREAM_PAGE_SIZE)
    if count > catalog.DOWNSTREAM_PAGE_SIZE:
        cursor = first["nextCursor"]
        assert cursor == manager.page(snapshot, AUTH)["nextCursor"]
        assert len(cursor) == 64
        with pytest.raises(CatalogError, match="cursor"):
            manager.page(snapshot, AUTH, "secret-upstream-cursor")
        with pytest.raises(CatalogError, match="cursor"):
            manager.page(snapshot, AUTH, "0" * 2000)
        newer = manager.refresh(AUTH, [page("remote"), initial, final])
        with pytest.raises(CatalogError, match="cursor"):
            manager.page(newer, AUTH, cursor)
        assert manager.lookup(snapshot, AUTH, "local__read_0000") is None


def test_capacity_and_bounded_page_and_reservation_iterators() -> None:
    manager = AggregatedCatalog(CONFIG, AUTH, BINDINGS)
    all_tools = [tool(f"t{i:04}") for i in range(1024)]

    def overflow() -> Iterator[UpstreamPage]:
        yield page("local", *all_tools)
        yield page("remote", tool())
        pytest.fail("consumed beyond first excess route")

    with pytest.raises(CatalogError, match="route capacity"):
        manager.refresh(AUTH, overflow())

    def paginated(count: int) -> Iterator[UpstreamPage]:
        for i in range(count):
            yield page("local", cursor=str(i) if i else None, nextCursor=str(i + 1) if i < count - 1 else None)

    assert manager.refresh(AUTH, [*paginated(64), page("remote")]).tool_count == 0

    def excess_pages() -> Iterator[UpstreamPage]:
        yield from paginated(65)
        pytest.fail("consumed beyond first excess page")

    with pytest.raises(CatalogError, match="page capacity"):
        manager.refresh(AUTH, excess_pages())

    def excess_names() -> Iterator[str]:
        for index in range(1025):
            yield f"reserved{index}"
        pytest.fail("consumed beyond first excess reservation")

    with pytest.raises(ToolIdentityError, match="reserved name capacity"):
        AggregatedCatalog(CONFIG, AUTH, BINDINGS, reserved_names=excess_names())


def test_page_and_aggregate_byte_limits_and_bounded_nested_json() -> None:
    manager = AggregatedCatalog(CONFIG, AUTH, BINDINGS)
    oversized = "é" * (catalog.MAX_PAGE_BYTES // 3)
    with pytest.raises(CatalogError, match="byte budget"):
        manager.refresh(AUTH, [page("local", tool(description=oversized))])
    large = "a" * (catalog.MAX_PAGE_BYTES - 512)
    upstream_pages = [
        page("local", tool(f"t{i}", description=large), cursor=str(i) if i else None, nextCursor=str(i + 1))
        for i in range(5)
    ]
    with pytest.raises(CatalogError, match="byte budget"):
        manager.refresh(AUTH, upstream_pages)
    cycle: list[Any] = []
    cycle.append(cycle)
    with pytest.raises(CatalogError, match="nesting limit"):
        manager.refresh(AUTH, [page("local", tool(**{"x-cycle": cycle}))])


def test_failed_quarantine_evidence_counts_toward_registry_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(catalog, "DEFAULT_MAX_REGISTRY_ENTRIES", 2)
    manager = AggregatedCatalog(CONFIG, AUTH, BINDINGS)
    manager.refresh(AUTH, [page("local", tool()), page("remote", tool())])
    with pytest.raises(CatalogError, match="incomplete"):
        manager.refresh(AUTH, [page("local", tool("quarantine", description="Read\u200b records"))])
    with pytest.raises(CatalogError, match="retained entry capacity"):
        manager.refresh(AUTH, [page("local", tool("overflow")), page("remote")])
    snapshot = manager.refresh(AUTH, [page("local", tool()), page("remote", tool("allowed"))])
    assert names(manager, snapshot) == ["local__read", "remote__allowed"]
