"""Regression coverage for ledger durability, ACLs, and local skill audits."""

from __future__ import annotations

import ctypes
import errno
import json
import os
from pathlib import Path, PurePosixPath
import stat
import struct
from unittest.mock import Mock, call

import pytest

from tripwire import audit_chain, downstream_env, skills_integrity
from tripwire.policy import SkillsPolicy
from tripwire.skills_integrity import SkillIntegrityError, audit_skill_directory


def _emit(writer: audit_chain.AuditChainWriter, event: dict[str, str]) -> None:
    writer.emit_event(event, (json.dumps(event) + "\n").encode("ascii"))


def test_near_limit_event_recovers_from_journal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    writer = audit_chain.AuditChainWriter(tmp_path / "events.jsonl")
    event = {"id": "large", "data": "x" * (audit_chain._MAX_JSONL_RECORD_BYTES - 64)}
    append = audit_chain._append_fsync

    def interrupt_sidecar(path: Path, data: bytes) -> None:
        if path == writer.chain_path:
            raise OSError("test interruption")
        append(path, data)

    with monkeypatch.context() as patch:
        patch.setattr(audit_chain, "_append_fsync", interrupt_sidecar)
        with pytest.raises(OSError, match="test interruption"):
            _emit(writer, event)

    assert audit_chain._MAX_JSONL_RECORD_BYTES < writer._journal_path.stat().st_size <= audit_chain._MAX_JOURNAL_BYTES
    recovered = audit_chain.AuditChainWriter(writer.audit_path)
    assert not recovered._journal_path.exists()
    verified, result = audit_chain.verify_audit_chain(writer.audit_path)
    assert verified and result["verified_events"] == 1


def test_journal_directory_sync_brackets_durable_append(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    writer = audit_chain.AuditChainWriter(tmp_path / "events.jsonl")
    calls = []
    sync = audit_chain._fsync_dir

    def record_sync(directory: Path) -> None:
        calls.append((directory, writer._journal_path.exists(), writer.audit_path.exists(), writer.chain_path.exists()))
        sync(directory)

    monkeypatch.setattr(audit_chain, "_fsync_dir", record_sync)
    _emit(writer, {"id": "record"})
    assert calls == [
        (tmp_path, True, False, False),
        (tmp_path, True, True, True),
        (tmp_path, False, True, True),
    ]


@pytest.mark.parametrize("use_sidecar", [False, True])
@pytest.mark.parametrize("has_verified_suffix", [False, True])
def test_writer_checks_trusted_prefix_before_appending(
    tmp_path: Path, use_sidecar: bool, has_verified_suffix: bool,
) -> None:
    writer = audit_chain.AuditChainWriter(tmp_path / "events.jsonl")
    _emit(writer, {"id": "one"})
    if has_verified_suffix:
        second_writer = audit_chain.AuditChainWriter(writer.audit_path)
        _emit(second_writer, {"id": "two"})
    path = writer.chain_path if use_sidecar else writer.audit_path
    original = path.stat()
    with path.open("r+b") as stream:
        stream.seek(0 if use_sidecar else len(b'{"id": "'))
        stream.write(b"[" if use_sidecar else b"d")
    os.utime(path, ns=(original.st_atime_ns, original.st_mtime_ns))
    sizes = [item.stat().st_size for item in (writer.audit_path, writer.chain_path)]
    with pytest.raises(ValueError, match="prefix changed"):
        _emit(writer, {"id": "next"})
    assert [item.stat().st_size for item in (writer.audit_path, writer.chain_path)] == sizes
    assert not writer._journal_path.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows ACL validation")
@pytest.mark.parametrize(("ace_type", "sid_type", "permitted"), [
    (0, 22, True), (0, 18, False), (1, 18, True), (2, 18, True),
    (4, 22, False), (5, 22, False), (9, 22, False), (255, 22, False),
])
def test_private_key_acl_uses_system_sid_and_rejects_unsupported_aces(
    monkeypatch: pytest.MonkeyPatch, ace_type: int, sid_type: int, permitted: bool,
) -> None:
    from ctypes import wintypes
    import msvcrt

    def fixture_sid(value: int) -> bytes:
        return struct.pack("<BB6sI", 1, 1, bytes(6), value)

    owner = ctypes.create_string_buffer(fixture_sid(1000))
    sid = fixture_sid(sid_type)
    ace = ctypes.create_string_buffer(struct.pack("<BBHI", ace_type, 0, 8 + len(sid), 1) + sid)
    advapi, kernel = Mock(), Mock()

    def get_security(_handle, _kind, _flags, owner_ptr, _group, dacl_ptr, _sacl, _descriptor):
        owner_ptr._obj.value = ctypes.addressof(owner)
        dacl_ptr._obj.value = 1
        return 0

    def get_acl(_dacl, acl_info, _size, _kind):
        ctypes.cast(acl_info, ctypes.POINTER(wintypes.DWORD))[0] = 1
        return 1

    def get_ace(_dacl, _index, output):
        output._obj.value = ctypes.addressof(ace)
        return 1

    advapi.GetSecurityInfo.side_effect = get_security
    advapi.GetAclInformation.side_effect = get_acl
    advapi.GetAce.side_effect = get_ace
    advapi.IsValidSid.return_value = 1
    advapi.GetLengthSid.return_value = len(sid)
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **_: advapi if name == "advapi32" else kernel)
    monkeypatch.setattr(msvcrt, "get_osfhandle", lambda _fd: 1)
    monkeypatch.setattr(downstream_env, "_win_open_token", lambda: 1)
    monkeypatch.setattr(downstream_env, "_win_token_sid_bytes", lambda *_: fixture_sid(1000))
    well_known = Mock(side_effect=fixture_sid)
    monkeypatch.setattr(downstream_env, "_win_well_known_sid_bytes", well_known)

    assert downstream_env.is_windows_private_key_fd_secure(0) is permitted
    assert well_known.call_args_list == [call(22), call(26)]


def _skill_with_companion(tmp_path: Path) -> Path:
    skill = tmp_path / "review"
    skill.mkdir()
    (skill / "SKILL.md").write_text(
        "---\nname: review\ndescription: Review notes\nfiles: [notes/summary.txt]\n---\nReview the summary.\n",
        encoding="utf-8",
    )
    return skill


@pytest.mark.skipif(os.name != "posix", reason="POSIX descriptor and FIFO semantics")
def test_posix_skill_reads_use_relative_descriptors_and_reject_fifo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    skill = _skill_with_companion(tmp_path)
    notes = skill / "notes"
    notes.mkdir()
    os.mkfifo(notes / "summary.txt")
    real_open = os.open
    observed = []

    def capture_open(path, flags, *args, **kwargs):
        observed.append((path, flags, kwargs.get("dir_fd")))
        return real_open(path, flags, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(os, "open", capture_open)
        result = audit_skill_directory(skill, SkillsPolicy())[0]
    assert "regular file" in " ".join(result["findings"])
    root_walk_len = len(skill.parts)
    assert observed[0] == ("/", os.O_RDONLY | os.O_DIRECTORY, None)
    assert [item[0] for item in observed[1:root_walk_len]] == list(skill.parts[1:])
    assert all(
        item[1] == (os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW) and item[2] is not None
        for item in observed[1:root_walk_len]
    )
    assert [item[0] for item in observed[root_walk_len:]] == ["SKILL.md", "notes", "summary.txt"]
    assert all(item[2] is not None for item in observed[root_walk_len:])
    assert observed[-1][1] & os.O_NONBLOCK


def test_posix_component_walk_rejects_ancestor_symlink_and_closes_fds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    o_directory = getattr(os, "O_DIRECTORY", 0x10000)
    o_nofollow = getattr(os, "O_NOFOLLOW", 0x20000)
    o_nonblock = getattr(os, "O_NONBLOCK", 0x800)
    monkeypatch.setattr(os, "O_DIRECTORY", o_directory, raising=False)
    monkeypatch.setattr(os, "O_NOFOLLOW", o_nofollow, raising=False)
    monkeypatch.setattr(os, "O_NONBLOCK", o_nonblock, raising=False)

    opened: list[tuple[object, int, int | None, int]] = []
    closed: list[int] = []
    next_fd = 100

    def fake_open(path: object, flags: int, *args: object, dir_fd: int | None = None) -> int:
        nonlocal next_fd
        if path == "writable":
            raise OSError(errno.ELOOP, "Too many levels of symbolic links")
        fd = next_fd
        next_fd += 1
        opened.append((path, flags, dir_fd, fd))
        return fd

    def fake_close(fd: int) -> None:
        closed.append(fd)

    monkeypatch.setattr(os, "open", fake_open)
    monkeypatch.setattr(os, "close", fake_close)

    target = PurePosixPath("/srv/writable/skills/review")
    with pytest.raises(OSError) as exc_info:
        with skills_integrity._pin_posix_skill_directory(target):
            pytest.fail("Component walk should fail on symlinked ancestor")
    assert exc_info.value.errno == errno.ELOOP
    assert opened == [
        ("/", os.O_RDONLY | o_directory, None, 100),
        ("srv", os.O_RDONLY | o_directory | o_nofollow, 100, 101),
    ]
    assert closed == [100, 101]


def test_read_regular_skill_fd_rejects_directory_without_fdopen_or_fd_leak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    closed: list[int] = []

    def fake_fstat(_fd: int) -> os.stat_result:
        return os.stat_result((stat.S_IFDIR | 0o755, 0, 0, 0, 0, 0, 0, 0, 0, 0))

    def forbid_fdopen(*args: object, **kwargs: object) -> object:
        pytest.fail("os.fdopen must not be called before verifying S_ISREG")

    monkeypatch.setattr(os, "fstat", fake_fstat)
    monkeypatch.setattr(os, "fdopen", forbid_fdopen)
    monkeypatch.setattr(os, "close", closed.append)

    with pytest.raises(SkillIntegrityError, match="regular file"):
        skills_integrity._read_regular_skill_fd(42, 1024)
    assert closed == [42]

    closed.clear()
    monkeypatch.setattr(
        os,
        "fstat",
        lambda _fd: os.stat_result((stat.S_IFREG | 0o644, 0, 0, 0, 0, 0, 0, 0, 0, 0)),
    )

    def failing_fdopen(*args: object, **kwargs: object) -> object:
        raise OSError("fdopen failed")

    monkeypatch.setattr(os, "fdopen", failing_fdopen)
    with pytest.raises(OSError, match="fdopen failed"):
        skills_integrity._read_regular_skill_fd(43, 1024)
    assert closed == [43]


def test_skill_directory_rejects_linked_companion_directory(tmp_path: Path) -> None:
    skill = _skill_with_companion(tmp_path)
    ordinary = tmp_path / "ordinary"
    ordinary.mkdir()
    (ordinary / "summary.txt").write_text("Review complete.", encoding="utf-8")
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(ordinary), str(skill / "notes"))
    else:
        (skill / "notes").symlink_to(ordinary, target_is_directory=True)
    result = audit_skill_directory(skill, SkillsPolicy())[0]
    assert result["reason"] == "Declared skill files failed inspection"
    assert "notes/summary.txt" in " ".join(result["findings"])
    if os.name == "nt":
        assert "Reparse points" in " ".join(result["findings"])
