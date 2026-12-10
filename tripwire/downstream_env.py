"""Read the downstream environment allowlist and redact credentials at output boundaries."""

from __future__ import annotations

from collections.abc import Collection
import ctypes
import json
import math
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from threading import Lock
from typing import Any
import urllib.parse

import config


_FILE_PEM_SECRETS: set[str] = set()
_RESERVED_CHECKPOINT_ENV_NAMES: set[str] = set()
_FILE_PEM_LOCK = Lock()

_URL_RE = re.compile(r"(?i)\b(?:https?|wss?|ftp)://[^\s\"'<>]+")
_SENSITIVE_QUERY_KEYS = frozenset({
    "access_token",
    "api_key",
    "apikey",
    "auth",
    "authorization",
    "bearer",
    "client_secret",
    "credential",
    "credentials",
    "id_token",
    "key",
    "passwd",
    "password",
    "private_key",
    "pwd",
    "refresh_token",
    "secret",
    "sig",
    "signature",
    "token",
})


def _pem_secrets(pem: str) -> set[str]:
    if not pem:
        return set()
    lines = [line.strip() for line in pem.splitlines() if line.strip()]
    body_lines = [line for line in lines if not line.startswith("-----")]
    secrets = {pem}
    if stripped := pem.strip():
        secrets.add(stripped)
    if lines:
        secrets.add("\n".join(lines))
    secrets.update(body_lines)
    if body_lines:
        secrets.add("".join(body_lines))
    return {item for item in secrets if item}


def register_checkpoint_pem(pem: str) -> None:
    """Protect a loaded file-backed key for gateway logs and shutdown diagnostics."""
    secrets = _pem_secrets(pem)
    if not secrets:
        return
    with _FILE_PEM_LOCK:
        _FILE_PEM_SECRETS.update(secrets)


def register_checkpoint_env_var(name: str) -> None:
    """Reserve a custom environment variable name used to load a checkpoint signing key."""
    if not isinstance(name, str) or not name.strip():
        return
    normalized = name.strip().upper() if os.name == "nt" else name.strip()
    with _FILE_PEM_LOCK:
        _RESERVED_CHECKPOINT_ENV_NAMES.add(normalized)


def checkpoint_secret_env_names(token_env: str | None = None) -> frozenset[str]:
    """Identify names reserved for checkpoint secrets in the current process."""
    names = {config.CHECKPOINT_PRIVATE_KEY_PEM_ENV, config.CHECKPOINT_WEBHOOK_TOKEN_ENV}
    custom_name = token_env or os.getenv(config.CHECKPOINT_WEBHOOK_TOKEN_NAME_ENV)
    if custom_name:
        names.add(custom_name)
    with _FILE_PEM_LOCK:
        names.update(_RESERVED_CHECKPOINT_ENV_NAMES)
    return frozenset(name.upper() if os.name == "nt" else name for name in names)


def _checkpoint_environment_credentials(token_env: str | None = None) -> set[str]:
    values: set[str] = set()
    for name in checkpoint_secret_env_names(token_env):
        if value := os.getenv(name):
            values.add(value)
            if "-----BEGIN " in value:
                values.update(_pem_secrets(value))
    return values


def checkpoint_credentials(token_env: str | None = None) -> frozenset[str]:
    """Protect checkpoint tokens and both whole and line-wrapped PEM values."""
    values = _checkpoint_environment_credentials(token_env)
    with _FILE_PEM_LOCK:
        values.update(_FILE_PEM_SECRETS)
    return frozenset(values)


def opted_in_environment() -> dict[str, str]:
    """Read only existing variables named in the comma-separated allowlist."""
    names = (item.strip() for item in os.getenv(config.PASSTHROUGH_ENV_VAR, "").split(","))
    reserved = checkpoint_secret_env_names()
    return {
        (name.upper() if os.name == "nt" else name): os.environ[name]
        for name in names
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) and name in os.environ
        and (name.upper() if os.name == "nt" else name) not in reserved
    }


def passthrough_credentials(overrides: dict[str, str]) -> frozenset[str]:
    """Protect every explicitly injected value and reserved checkpoint environment secret."""
    if os.name == "nt":
        overrides = {name.upper(): value for name, value in overrides.items()}
    injected = opted_in_environment() | overrides
    return frozenset({value for value in injected.values() if value} | _checkpoint_environment_credentials())


def _mask_decoded(raw_text: str, pattern: re.Pattern[str]) -> str | None:
    """Return a masked string if raw_text or its percent-decoded forms match pattern."""
    dec = urllib.parse.unquote(raw_text)
    if pattern.search(dec):
        return pattern.sub("[MASKED]", dec)
    dec_plus = urllib.parse.unquote_plus(raw_text)
    if pattern.search(dec_plus):
        return pattern.sub("[MASKED]", dec_plus)
    return None


def _redact_url_match(url: str, pattern: re.Pattern[str]) -> str:
    """Redact credentials in URL userinfo, path, fragment, and decoded query params."""
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return url

    netloc = parsed.netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
        if ":" in userinfo:
            raw_user, raw_pass = userinfo.split(":", 1)
            masked_user = _mask_decoded(raw_user, pattern)
            out_user = masked_user if masked_user is not None else raw_user
            out_pass = "[MASKED]" if raw_pass else ""
            netloc = f"{out_user}:{out_pass}@{hostport}"
        else:
            masked_user = _mask_decoded(userinfo, pattern)
            if masked_user is not None:
                netloc = f"{masked_user}@{hostport}"

    path = parsed.path
    if "%" in path:
        masked_path = _mask_decoded(path, pattern)
        if masked_path is not None:
            path = masked_path

    query = parsed.query
    if query:
        rebuilt_parts: list[str] = []
        for part in query.split("&"):
            if "=" in part:
                raw_k, raw_v = part.split("=", 1)
                masked_k = _mask_decoded(raw_k, pattern)
                out_k = masked_k if masked_k is not None else raw_k
                masked_v = _mask_decoded(raw_v, pattern)
                if masked_v is not None:
                    out_v = masked_v
                else:
                    dec_k = urllib.parse.unquote_plus(raw_k).strip().lower()
                    out_v = "[MASKED]" if (dec_k in _SENSITIVE_QUERY_KEYS and raw_v) else raw_v
                rebuilt_parts.append(f"{out_k}={out_v}")
            else:
                masked_k = _mask_decoded(part, pattern)
                rebuilt_parts.append(masked_k if masked_k is not None else part)
        query = "&".join(rebuilt_parts)

    fragment = parsed.fragment
    if fragment and "%" in fragment:
        masked_frag = _mask_decoded(fragment, pattern)
        if masked_frag is not None:
            fragment = masked_frag

    return urllib.parse.urlunsplit((parsed.scheme, netloc, path, query, fragment))


def redact_credentials(data: Any, credentials: Collection[str]) -> Any:
    """Remove credential values from JSON-compatible keys and values without mutating input."""
    clean_creds = frozenset(value for value in credentials if isinstance(value, str) and value)
    if not clean_creds:
        return data
    pattern = re.compile("|".join(re.escape(value) for value in sorted(clean_creds, key=len, reverse=True)))

    def redact_string(text: str) -> str:
        if "://" in text:
            text = _URL_RE.sub(lambda m: _redact_url_match(m.group(0), pattern), text)
        return pattern.sub("[MASKED]", text)

    def redact(value: Any) -> Any:
        if isinstance(value, str):
            return redact_string(value)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if isinstance(value, int) or math.isfinite(value):
                if str(value) in clean_creds:
                    return "[MASKED]"
                if isinstance(value, float) and value.is_integer() and str(int(value)) in clean_creds:
                    return "[MASKED]"
            return value
        if isinstance(value, dict):
            return {redact(key): redact(item) for key, item in value.items()}
        if isinstance(value, list):
            return [redact(item) for item in value]
        return value

    return redact(data)


def redact_diagnostics(text: str, credentials: Collection[str]) -> str:
    """Mask raw and escaped forms of credentials rendered in logs or tracebacks."""
    variants = {value for value in credentials if isinstance(value, str) and value}
    for value in list(variants):
        variants.update((repr(value)[1:-1], json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1]))
    return redact_credentials(text, variants)


# ---------------------------------------------------------------------------
# Cross-platform private-key handle ACL validation & restricted file writing
# ---------------------------------------------------------------------------

_WIN_SE_FILE_OBJECT = 1
_WIN_OWNER_SECURITY_INFORMATION = 0x00000001
_WIN_DACL_SECURITY_INFORMATION = 0x00000004
_WIN_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
_WIN_TOKEN_QUERY = 0x0008
_WIN_TOKEN_USER = 1
_WIN_TOKEN_OWNER = 4
_WIN_ACL_SIZE_INFORMATION = 2
_WIN_ACCESS_ALLOWED_ACE_TYPE = 0
_WIN_ACCESS_ALLOWED_OBJECT_ACE_TYPE = 5
_WIN_INHERIT_ONLY_ACE = 0x08
_WIN_LOCAL_SYSTEM_SID = 18
_WIN_BUILTIN_ADMINISTRATORS_SID = 26
_WIN_FILE_ALL_ACCESS = 0x001F01FF
_WIN_SENSITIVE_ACCESS_MASK = (
    0x0001  # FILE_READ_DATA
    | 0x0002  # FILE_WRITE_DATA
    | 0x0004  # FILE_APPEND_DATA
    | 0x0008  # FILE_READ_EA
    | 0x0010  # FILE_WRITE_EA
    | 0x0020  # FILE_EXECUTE
    | 0x00010000  # DELETE
    | 0x00040000  # WRITE_DAC
    | 0x00080000  # WRITE_OWNER
    | 0x02000000  # MAXIMUM_ALLOWED
    | 0x10000000  # GENERIC_ALL
    | 0x20000000  # GENERIC_EXECUTE
    | 0x40000000  # GENERIC_WRITE
    | 0x80000000  # GENERIC_READ
)


def _win_open_token():
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.GetCurrentThread.restype = wintypes.HANDLE
    advapi32.OpenThreadToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenThreadToken.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL

    token = wintypes.HANDLE()
    if advapi32.OpenThreadToken(kernel32.GetCurrentThread(), _WIN_TOKEN_QUERY, True, ctypes.byref(token)):
        return token
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), _WIN_TOKEN_QUERY, ctypes.byref(token)):
        raise OSError(ctypes.get_last_error(), "OpenProcessToken failed")
    return token


def _win_token_sid_bytes(token, info_class: int) -> bytes:
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.GetLengthSid.argtypes = [ctypes.c_void_p]
    advapi32.GetLengthSid.restype = wintypes.DWORD

    needed = wintypes.DWORD()
    advapi32.GetTokenInformation(token, info_class, None, 0, ctypes.byref(needed))
    if needed.value == 0:
        raise OSError(ctypes.get_last_error(), "GetTokenInformation size query failed")
    buf = ctypes.create_string_buffer(needed.value)
    if not advapi32.GetTokenInformation(token, info_class, buf, needed, ctypes.byref(needed)):
        raise OSError(ctypes.get_last_error(), "GetTokenInformation failed")
    sid_ptr = ctypes.c_void_p.from_buffer(buf).value
    sid_len = advapi32.GetLengthSid(sid_ptr)
    return ctypes.string_at(sid_ptr, sid_len)


def _win_well_known_sid_bytes(well_known_type: int) -> bytes:
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi32.CreateWellKnownSid.argtypes = [
        ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.CreateWellKnownSid.restype = wintypes.BOOL
    size = wintypes.DWORD(68)
    buf = ctypes.create_string_buffer(size.value)
    if not advapi32.CreateWellKnownSid(well_known_type, None, buf, ctypes.byref(size)):
        raise OSError(ctypes.get_last_error(), "CreateWellKnownSid failed")
    return buf.raw[:size.value]


def _win_set_owner_only_dacl(handle: int) -> None:
    from ctypes import wintypes

    class TRUSTEE_W(ctypes.Structure):
        _fields_ = [
            ("pMultipleTrustee", ctypes.c_void_p),
            ("MultipleTrusteeOperation", ctypes.c_int),
            ("TrusteeForm", ctypes.c_int),
            ("TrusteeType", ctypes.c_int),
            ("ptstrName", ctypes.c_void_p),
        ]

    class EXPLICIT_ACCESS_W(ctypes.Structure):
        _fields_ = [
            ("grfAccessPermissions", wintypes.DWORD),
            ("grfAccessMode", ctypes.c_int),
            ("grfInheritance", wintypes.DWORD),
            ("Trustee", TRUSTEE_W),
        ]

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32.SetEntriesInAclW.argtypes = [
        wintypes.ULONG, ctypes.POINTER(EXPLICIT_ACCESS_W), ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.SetEntriesInAclW.restype = wintypes.DWORD
    advapi32.SetSecurityInfo.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.DWORD,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
    ]
    advapi32.SetSecurityInfo.restype = wintypes.DWORD
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    token = _win_open_token()
    try:
        user_sid_bytes = _win_token_sid_bytes(token, _WIN_TOKEN_USER)
    finally:
        kernel32.CloseHandle(token)

    sid_buf = ctypes.create_string_buffer(user_sid_bytes, len(user_sid_bytes))
    ea = EXPLICIT_ACCESS_W()
    ea.grfAccessPermissions = _WIN_FILE_ALL_ACCESS
    ea.grfAccessMode = 2  # SET_ACCESS
    ea.grfInheritance = 0  # NO_INHERITANCE
    ea.Trustee.pMultipleTrustee = None
    ea.Trustee.MultipleTrusteeOperation = 0
    ea.Trustee.TrusteeForm = 0  # TRUSTEE_IS_SID
    ea.Trustee.TrusteeType = 1  # TRUSTEE_IS_USER
    ea.Trustee.ptstrName = ctypes.addressof(sid_buf)

    new_dacl = ctypes.c_void_p()
    rc = advapi32.SetEntriesInAclW(1, ctypes.byref(ea), None, ctypes.byref(new_dacl))
    if rc != 0:
        raise OSError(rc, "SetEntriesInAclW failed")
    try:
        rc2 = advapi32.SetSecurityInfo(
            wintypes.HANDLE(handle),
            _WIN_SE_FILE_OBJECT,
            _WIN_DACL_SECURITY_INFORMATION | _WIN_PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            new_dacl,
            None,
        )
        if rc2 != 0:
            raise OSError(rc2, "SetSecurityInfo failed")
    finally:
        kernel32.LocalFree(new_dacl)


def is_windows_private_key_fd_secure(fd: int) -> bool:
    """Validate owner and effective DACL on an opened Windows file descriptor."""
    from ctypes import wintypes
    import msvcrt

    class ACL_SIZE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("AceCount", wintypes.DWORD),
            ("AclBytesInUse", wintypes.DWORD),
            ("AclBytesFree", wintypes.DWORD),
        ]

    class ACE_HEADER(ctypes.Structure):
        _fields_ = [
            ("AceType", wintypes.BYTE),
            ("AceFlags", wintypes.BYTE),
            ("AceSize", wintypes.WORD),
        ]

    class ACCESS_ALLOWED_ACE(ctypes.Structure):
        _fields_ = [
            ("Header", ACE_HEADER),
            ("Mask", wintypes.DWORD),
            ("SidStart", wintypes.DWORD),
        ]

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32.GetSecurityInfo.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetSecurityInfo.restype = wintypes.DWORD
    advapi32.GetAclInformation.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.c_int]
    advapi32.GetAclInformation.restype = wintypes.BOOL
    advapi32.GetAce.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.GetAce.restype = wintypes.BOOL
    advapi32.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    advapi32.EqualSid.restype = wintypes.BOOL
    advapi32.IsValidSid.argtypes = [ctypes.c_void_p]
    advapi32.IsValidSid.restype = wintypes.BOOL
    advapi32.GetLengthSid.argtypes = [ctypes.c_void_p]
    advapi32.GetLengthSid.restype = wintypes.DWORD
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    try:
        handle = msvcrt.get_osfhandle(fd)
        token = _win_open_token()
    except OSError:
        return False

    try:
        current_user_sid = _win_token_sid_bytes(token, _WIN_TOKEN_USER)
        token_owner_sid = _win_token_sid_bytes(token, _WIN_TOKEN_OWNER)
    except OSError:
        return False
    finally:
        kernel32.CloseHandle(token)

    allowed_sids = {
        current_user_sid,
        token_owner_sid,
        _win_well_known_sid_bytes(_WIN_LOCAL_SYSTEM_SID),
        _win_well_known_sid_bytes(_WIN_BUILTIN_ADMINISTRATORS_SID),
    }

    owner_ptr = ctypes.c_void_p()
    dacl_ptr = ctypes.c_void_p()
    sd_ptr = ctypes.c_void_p()
    rc = advapi32.GetSecurityInfo(
        wintypes.HANDLE(handle),
        _WIN_SE_FILE_OBJECT,
        _WIN_OWNER_SECURITY_INFORMATION | _WIN_DACL_SECURITY_INFORMATION,
        ctypes.byref(owner_ptr),
        None,
        ctypes.byref(dacl_ptr),
        None,
        ctypes.byref(sd_ptr),
    )
    if rc != 0:
        return False
    try:
        if not owner_ptr.value or not advapi32.IsValidSid(owner_ptr):
            return False
        owner_len = advapi32.GetLengthSid(owner_ptr)
        owner_bytes = ctypes.string_at(owner_ptr, owner_len)
        if owner_bytes not in {current_user_sid, token_owner_sid}:
            return False
        allowed_sids.add(owner_bytes)

        # A NULL DACL grants Everyone full access.
        if not dacl_ptr.value:
            return False

        acl_info = ACL_SIZE_INFORMATION()
        if not advapi32.GetAclInformation(
            dacl_ptr, ctypes.byref(acl_info), ctypes.sizeof(acl_info), _WIN_ACL_SIZE_INFORMATION
        ):
            return False

        sid_offset = ACCESS_ALLOWED_ACE.SidStart.offset
        for idx in range(acl_info.AceCount):
            ace_ptr = ctypes.c_void_p()
            if not advapi32.GetAce(dacl_ptr, idx, ctypes.byref(ace_ptr)):
                return False
            header = ACE_HEADER.from_address(ace_ptr.value)
            if header.AceFlags & _WIN_INHERIT_ONLY_ACE:
                continue
            if header.AceType == _WIN_ACCESS_ALLOWED_ACE_TYPE:
                ace = ACCESS_ALLOWED_ACE.from_address(ace_ptr.value)
                if not (ace.Mask & _WIN_SENSITIVE_ACCESS_MASK):
                    continue
                ace_sid_ptr = ace_ptr.value + sid_offset
                if not advapi32.IsValidSid(ace_sid_ptr):
                    return False
                ace_sid_bytes = ctypes.string_at(ace_sid_ptr, advapi32.GetLengthSid(ace_sid_ptr))
                if ace_sid_bytes not in allowed_sids:
                    return False
            elif header.AceType == _WIN_ACCESS_ALLOWED_OBJECT_ACE_TYPE:
                return False
        return True
    finally:
        if sd_ptr.value:
            kernel32.LocalFree(sd_ptr)


def restrict_private_key_permissions(path: Path) -> None:
    """Restrict an existing private key file to owner-only access on POSIX and Windows."""
    target = Path(path)
    if os.name == "posix":
        os.chmod(target, 0o600)
        return
    if os.name == "nt":
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

        # WRITE_DAC (0x00040000) | READ_CONTROL (0x00020000), OPEN_EXISTING (3), FILE_FLAG_OPEN_REPARSE_POINT (0x00200000)
        handle = kernel32.CreateFileW(
            str(target), 0x00040000 | 0x00020000, 0, None, 3, 0x02000000 | 0x00200000, None
        )
        if handle == wintypes.HANDLE(-1).value:
            raise OSError(ctypes.get_last_error(), f"cannot open {target} to restrict permissions")
        try:
            _win_set_owner_only_dacl(handle)
        finally:
            kernel32.CloseHandle(handle)


def _write_windows_restricted_file(path: Path, data: bytes) -> None:
    from ctypes import wintypes
    import msvcrt

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

    # GENERIC_WRITE | WRITE_DAC | READ_CONTROL, exclusive share, CREATE_NEW (1), FILE_FLAG_OPEN_REPARSE_POINT
    handle = kernel32.CreateFileW(
        str(path), 0x40000000 | 0x00040000 | 0x00020000, 0, None, 1, 0x00000080 | 0x00200000, None
    )
    if handle == wintypes.HANDLE(-1).value:
        err = ctypes.get_last_error()
        if err in (80, 183):  # ERROR_FILE_EXISTS, ERROR_ALREADY_EXISTS
            raise FileExistsError(err, "file already exists", str(path))
        raise OSError(err, f"CreateFileW failed for {path}")

    transferred_to_fd = False
    try:
        _win_set_owner_only_dacl(handle)
        fd = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
        transferred_to_fd = True
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        if not transferred_to_fd:
            kernel32.CloseHandle(handle)
        path.unlink(missing_ok=True)
        raise


def write_key_file(path: Path, pem: bytes, mode: int, *, overwrite: bool, private: bool = False) -> None:
    """Persist a key PEM safely, restricting private keys to owner-only on POSIX and Windows."""
    target = Path(path)
    if not overwrite:
        if private and os.name == "nt":
            _write_windows_restricted_file(target, pem)
            return
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(target, flags, mode)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(pem)
        except OSError:
            target.unlink(missing_ok=True)
            raise
        return

    temporary: Path | None = None
    try:
        if private and os.name == "nt":
            import secrets

            temporary = target.parent / f".{target.name}.{secrets.token_hex(8)}.tmp"
            _write_windows_restricted_file(temporary, pem)
            os.replace(temporary, target)
            return
        with NamedTemporaryFile(dir=target.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(pem)
        if os.name == "posix":
            temporary.chmod(mode)
        os.replace(temporary, target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
