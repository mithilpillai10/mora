"""Offline regression tests for Mora's virtual tool identity boundary."""

from copy import deepcopy
from dataclasses import FrozenInstanceError
from itertools import count, product
from random import Random

import pytest

from tripwire.tool_identity import ToolIdentity, ToolIdentityError, ToolRouteIndex
from tripwire.tool_integrity import (
    DEFAULT_MAX_REGISTRY_ENTRIES,
    ToolManifestRegistry,
    compute_tool_fingerprint,
    tool_name_key,
)
from tripwire.trifecta_audit import analyze_tool_manifest


@pytest.mark.parametrize("server_id", ["a", "fs", "local-files", "server-01", "slack2", "s" * 32])
def test_valid_server_id(server_id: str) -> None:
    identity = ToolIdentity(server_id, "lookup")
    assert identity.server_id == server_id
    assert identity.virtual_name == f"{server_id}__lookup"


@pytest.mark.parametrize("server_id", [
    "s" * 33, "", "GitHub", "01server", "_server", "my_server", "server__name",
    "server.name", " server", "server ", "ser ver", "server\n", "s\x00",
    "sérver", "ｆｓ", None, True, 1, b"fs", [],
])
def test_invalid_server_id(server_id: object) -> None:
    with pytest.raises(ToolIdentityError, match="server_id"):
        ToolIdentity(server_id, "lookup")


@pytest.mark.parametrize("name", [
    "admin.tools.list", "getUser", "DATA_EXPORT_v2", "lookup-item",
    "internal__lookup", "_private", "read_file", "search_code", "n" * 124,
])
def test_valid_native_name_agrees_with_manifest_registry(name: str) -> None:
    definition = {"name": name, "inputSchema": {"type": "object"}}
    registry = ToolManifestRegistry()
    registry.register_or_verify([definition])
    identity = ToolIdentity("gh", name)
    assert not registry.is_quarantined(name)[0]
    assert identity.native_name == name
    assert identity.virtual_name == f"gh__{name}"


@pytest.mark.parametrize("name", ["", "a/b", "a,b", " a", "a ", "a b", "a\t", "a\n", "a\x00", "café", "ａ"])
def test_invalid_native_name_agrees_with_manifest_registry(name: str) -> None:
    registry = ToolManifestRegistry()
    registry.register_or_verify([{"name": name, "inputSchema": {"type": "object"}}])
    assert registry.is_quarantined(name)[0]
    with pytest.raises(ToolIdentityError, match="native_name"):
        ToolIdentity("gh", name)


@pytest.mark.parametrize("name", [None, False, 3, b"lookup", {}, []])
def test_native_name_requires_a_string(name: object) -> None:
    with pytest.raises(ToolIdentityError, match="native_name"):
        ToolIdentity("gh", name)


@pytest.mark.parametrize("server_id", ["g", "gh", "g" * 32])
def test_virtual_name_length_boundary(server_id: str) -> None:
    native_name = "n" * (128 - len(server_id) - 2)
    assert len(ToolIdentity(server_id, native_name).virtual_name) == 128
    with pytest.raises(ToolIdentityError, match="virtual_name exceeds 128"):
        ToolIdentity(server_id, native_name + "n")


def test_native_name_length_boundary() -> None:
    native_name = "n" * 128
    registry = ToolManifestRegistry()
    registry.register_or_verify([{"name": native_name, "inputSchema": {"type": "object"}}])
    assert native_name in registry.pinned_fingerprints
    with pytest.raises(ToolIdentityError, match="virtual_name"):
        ToolIdentity("gh", native_name)
    with pytest.raises(ToolIdentityError, match="native_name"):
        ToolIdentity("gh", native_name + "n")


def test_identity_is_an_immutable_exact_value() -> None:
    identity = ToolIdentity("gh", "Get__User")
    equivalent = ToolIdentity("gh", "Get__User")
    other_server = ToolIdentity("git", "Get__User")
    other_case = ToolIdentity("gh", "get__User")
    assert identity == equivalent
    assert len({identity, equivalent, other_server, other_case}) == 3
    assert {identity: identity.virtual_name}[equivalent] == "gh__Get__User"
    with pytest.raises(FrozenInstanceError):
        identity.native_name = "new"
    with pytest.raises(FrozenInstanceError):
        del identity.server_id
    with pytest.raises(TypeError):
        ToolIdentity("gh", "Get__User", virtual_name="git__different")


def test_lookup_uses_only_exact_indexed_names() -> None:
    gh = ToolIdentity("gh", "Get__User")
    git = ToolIdentity("git", "Get__User")
    index = ToolRouteIndex([git, gh], reserved_names=["gateway_decoy"])
    for identity in (gh, git):
        assert index.lookup_virtual(identity.virtual_name) is identity
        assert index.lookup_native(identity.server_id, identity.native_name) is identity
    for unknown in ("gh__get__user", "gh__Unknown", "other__Get__User", "Get__User", "gateway_decoy"):
        assert index.lookup_virtual(unknown) is None
    assert index.lookup_native("gh", "get__user") is None
    assert index.lookup_native("GH", "Get__User") is None
    assert index.lookup_native("gh", "Unknown") is None


def test_duplicate_identity_is_rejected() -> None:
    with pytest.raises(ToolIdentityError, match="duplicate tool identity"):
        ToolRouteIndex([ToolIdentity("gh", "lookup"), ToolIdentity("gh", "lookup")])


@pytest.mark.parametrize("native_names", [("Lookup", "LOOKUP"), ("Foo._-Bar", "foo._-bar")])
def test_normalized_collision_agrees_with_integrity_key(native_names: tuple[str, str]) -> None:
    first, second = (ToolIdentity("gh", name) for name in native_names)
    assert first.virtual_name != second.virtual_name
    assert tool_name_key(first.virtual_name) == tool_name_key(second.virtual_name)
    with pytest.raises(ToolIdentityError, match="normalized virtual name collision"):
        ToolRouteIndex([first, second])


@pytest.mark.parametrize("reserved", ["gh__GetUser", "GH__getuser"])
def test_exact_and_normalized_reserved_collision(reserved: str) -> None:
    with pytest.raises(ToolIdentityError, match="collides with a reserved tool name"):
        ToolRouteIndex([ToolIdentity("gh", "GetUser")], reserved_names=[reserved])


@pytest.mark.parametrize("name", ["", "bad name", "decoy\n", "d" * 129, "ｄ", None])
def test_invalid_reserved_names(name: object) -> None:
    with pytest.raises(ToolIdentityError, match="invalid reserved tool name"):
        ToolRouteIndex([], reserved_names=[name])


@pytest.mark.parametrize("duplicate", ["decoy", "DECOY"])
def test_colliding_reservations_are_rejected(duplicate: str) -> None:
    with pytest.raises(ToolIdentityError, match="reserved tool name collision"):
        ToolRouteIndex([], reserved_names=["decoy", duplicate])


def test_empty_index_is_valid() -> None:
    index = ToolRouteIndex([], reserved_names=["decoy"])
    assert len(index) == 0
    assert tuple(index) == ()
    assert index.lookup_virtual("decoy") is None
    assert index.lookup_native("gh", "GetUser") is None


def test_order_is_lexicographic_by_exact_virtual_name() -> None:
    identities = [ToolIdentity("gh", "apple"), ToolIdentity("gh-local", "apple"), ToolIdentity("gh", "Zebra")]
    expected = ["gh-local__apple", "gh__Zebra", "gh__apple"]
    assert [identity.virtual_name for identity in ToolRouteIndex(identities)] == expected
    assert [identity.virtual_name for identity in ToolRouteIndex(reversed(identities))] == expected


@pytest.mark.parametrize("capacity", [True, False, 0, -1, None, 1.5, "1"])
def test_invalid_capacity(capacity: object) -> None:
    with pytest.raises(ToolIdentityError, match="positive integer"):
        ToolRouteIndex([], capacity=capacity)


def test_capacity_consumes_only_one_extra_identity() -> None:
    sequence = count()
    identities = (ToolIdentity("gh", f"tool_{item}") for item in sequence)
    assert len(ToolRouteIndex([next(identities), next(identities)], capacity=2)) == 2
    with pytest.raises(ToolIdentityError, match="route index capacity exceeded"):
        ToolRouteIndex(identities, capacity=2)
    assert next(sequence) == 5


def test_reservations_have_their_own_bounded_capacity() -> None:
    limit = 1024
    assert len(ToolRouteIndex([], reserved_names=(f"decoy_{item}" for item in range(limit)), capacity=1)) == 0
    sequence = count()
    with pytest.raises(ToolIdentityError, match="reserved name capacity exceeded"):
        ToolRouteIndex([], reserved_names=(f"decoy_{item}" for item in sequence), capacity=1)
    assert next(sequence) == limit + 1


def test_failed_build_keeps_existing_snapshot() -> None:
    identity = ToolIdentity("gh", "lookup")
    previous = index = ToolRouteIndex([identity])
    with pytest.raises(ToolIdentityError, match="duplicate"):
        index = ToolRouteIndex(iter([ToolIdentity("fs", "read"), identity, identity]))
    assert index is previous
    assert tuple(index) == (identity,)
    assert index.lookup_virtual("fs__read") is None


def test_build_requires_validated_identities_and_bounds_error_text() -> None:
    invalid_value = "invalid value " * 100
    with pytest.raises(ToolIdentityError, match=r"^expected a ToolIdentity at position 2$"):
        ToolRouteIndex([ToolIdentity("gh", "lookup"), {"native_name": invalid_value}])
    with pytest.raises(ToolIdentityError, match=r"^invalid reserved tool name at position 1$"):
        ToolRouteIndex([], reserved_names=[invalid_value])


def test_snapshot_is_isolated_from_input_and_has_read_only_storage() -> None:
    identity = ToolIdentity("gh", "lookup")
    source = [identity]
    reserved = ["decoy"]
    index = ToolRouteIndex(source, reserved_names=reserved)
    source.clear()
    reserved.append(identity.virtual_name)

    assert tuple(index) == (identity,)
    assert index.lookup_virtual(identity.virtual_name) is identity
    assert index.lookup_native("gh", "lookup") is identity
    with pytest.raises(TypeError):
        index._by_virtual[identity.virtual_name] = ToolIdentity("fs", "lookup")
    with pytest.raises(TypeError):
        del index._by_native["gh", "lookup"]
    with pytest.raises(FrozenInstanceError):
        index._ordered = ()
    resolved = index.lookup_virtual(identity.virtual_name)
    assert resolved is not None
    with pytest.raises(FrozenInstanceError):
        resolved.native_name = "different"


def test_native_identity_survives_lookup_for_classification() -> None:
    index = ToolRouteIndex([ToolIdentity("git", "search_code")])
    route = index.lookup_virtual("git__search_code")
    assert route is not None
    definition = {"name": route.native_name, "inputSchema": {"type": "object"}}
    report = analyze_tool_manifest([definition])
    assert report["sensitive_read_tools"] == ["search_code"]
    assert report["untrusted_ingress_tools"] == ["search_code"]


def test_native_definition_remains_intact_for_fingerprinting() -> None:
    definition = {
        "name": "Get__User",
        "title": "User directory lookup",
        "description": "Look up a directory entry by user ID.",
        "inputSchema": {"type": "object", "properties": {"user_id": {"type": "string"}}},
        "outputSchema": {"type": "object", "properties": {"name": {"type": "string"}}},
        "annotations": {"readOnlyHint": True},
        "_meta": {"example.test/revision": {"value": 1}},
    }
    original = deepcopy(definition)
    fingerprint = compute_tool_fingerprint(original)
    index = ToolRouteIndex([ToolIdentity("gh", definition["name"])])
    route = index.lookup_virtual("gh__Get__User")
    assert route is not None
    native_definitions = {original["name"]: definition}
    virtual_definition = {**definition, "name": route.virtual_name}
    registry = ToolManifestRegistry()
    registry.register_or_verify([native_definitions[route.native_name]])

    assert definition == original
    assert registry.pinned_fingerprints == {original["name"]: fingerprint}
    assert compute_tool_fingerprint(virtual_definition) != fingerprint


@pytest.mark.parametrize(("servers", "tools_per_server", "expected_count"), [
    (2, 31, 62), (20, 31, 620), (32, 32, 1024),
])
def test_scale_fixtures(servers: int, tools_per_server: int, expected_count: int) -> None:
    original = tuple(
        ToolIdentity(f"server-{server}", f"get__Item_{tool}")
        for server, tool in product(range(servers), range(tools_per_server))
    )
    ordered = tuple(sorted(original, key=lambda identity: identity.virtual_name))
    for seed in (5, 17):
        source = list(original)
        Random(seed).shuffle(source)
        snapshot = tuple(source)
        index = ToolRouteIndex(source)
        assert len(index) == expected_count
        assert len({identity.virtual_name for identity in index}) == expected_count
        assert tuple(index) == ordered
        assert tuple(source) == snapshot
        for identity in source:
            assert index.lookup_virtual(identity.virtual_name) is identity
            assert index.lookup_native(identity.server_id, identity.native_name) is identity

    if expected_count == DEFAULT_MAX_REGISTRY_ENTRIES:
        with pytest.raises(ToolIdentityError, match="route index capacity exceeded"):
            ToolRouteIndex((*original, ToolIdentity("extra", "GetItem")))
