"""Cryptographically verifiable, delegator-bound Ed25519 delegation chains (MCP02:2025).

Aligned with IETF WIMSE (draft-asor-wimse-agent-delegation-chain-04,
draft-nandakumar-wimse-delegator-bound-chains-00) and RFC 8707 canonical
resource audiences.
"""

from __future__ import annotations

import asyncio
import base64
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping, Sequence
import copy
from dataclasses import dataclass, field
import hashlib
import heapq
import hmac
import ipaddress
import json
import math
import os
from os import name as _OS_NAME
from pathlib import Path
import re
import secrets
import stat
import threading
import time
from typing import Any
import urllib.parse

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from tripwire.audit_chain import (
    MAX_JSON_NESTING_DEPTH,
    _bounded_jsonl_lines,
    _check_json_nesting_depth,
    _finite_json_float,
    _reject_json_constant,
    _unique_json_object,
    interprocess_file_lock,
)
from tripwire.downstream_env import (
    is_windows_private_key_fd_secure,
    register_checkpoint_pem,
    write_key_file,
)

MAX_DELEGATION_DEPTH = 5
MAX_CHAIN_BYTES = 64 * 1024
MAX_ENVELOPE_CHARS = 128 * 1024
MAX_PROOF_BYTES = 16 * 1024
MAX_PROOF_CHARS = 32 * 1024
PROOF_MAX_SKEW_S = 60.0
_MAX_ID_LEN = 256
_MAX_AUD_LEN = 2048
MIN_EPOCH_S = 0
MAX_EPOCH_S = 4_102_444_800  # 2100-01-01T00:00:00Z

_DELEGATION_DOMAIN = b"mora-mcp02-delegation-v1\n"
_PROOF_DOMAIN = b"mora-mcp02-holder-proof-v1\n"

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_PRINTABLE_ASCII_RE = re.compile(r"^[\x21-\x7e]+$")
_DOMAIN_WHITESPACE_RE = re.compile(r"[\s@/:*?\\]")

# RFC 8032 Ed25519 field & subgroup parameters
_ED25519_P = (1 << 255) - 19
_ED25519_L = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, -1, _ED25519_P)) % _ED25519_P
_ED25519_SQRT_M1 = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)

_ROOT_REQUIRED_CLAIMS = frozenset({
    "v",
    "del_bind",
    "sub",
    "iss",
    "client_id",
    "aud",
    "jti",
    "exp",
    "cnf",
    "scope",
    "taint",
})
_CHILD_REQUIRED_CLAIMS = _ROOT_REQUIRED_CLAIMS | frozenset({"par_hash"})
_OPTIONAL_CLAIMS = frozenset({"nbf"})
_ALLOWED_SCOPE_KEYS = frozenset({"allowed_tools", "allowed_domains", "allowed_path_prefixes", "max_calls"})
_TAINT_KEYS = frozenset({"ingress_tainted", "sensitive_read_seen"})
_CNF_KEYS = frozenset({"kty", "crv", "x"})
_PROOF_KEYS = frozenset({"jti", "htm", "aud", "dt_jti", "dt_hash", "iat", "body_sha256", "sig"})

_MAX_VALIDATED_PUBKEY_CACHE = 4096
_VALIDATED_PUBKEY_CACHE_LOCK = threading.Lock()
_VALIDATED_PUBKEY_CACHE: OrderedDict[bytes, None] = OrderedDict()


class DelegationError(ValueError):
    """Base error raised when a delegation chain, key, proof, or revocation fails validation."""


class DelegationMissingError(DelegationError):
    """Raised when required delegation credentials are absent."""


class DelegationExpiredError(DelegationError):
    """Raised when a delegation token or proof is expired or not yet valid."""


class DelegationRevokedError(DelegationError):
    """Raised when any hop in a delegation chain has been revoked."""


class DelegationScopeError(DelegationError):
    """Raised when delegation scope, depth, or audience validation fails."""


class DelegationProofError(DelegationError):
    """Raised when holder proof-of-possession fails validation or replay detection."""


def _canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _strict_json_loads(raw_bytes: bytes, *, max_bytes: int = MAX_CHAIN_BYTES) -> Any:
    if len(raw_bytes) > max_bytes:
        raise DelegationError("delegation payload exceeds maximum byte limit")
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DelegationError("delegation payload is not valid UTF-8") from exc
    try:
        _check_json_nesting_depth(raw_text, MAX_JSON_NESTING_DEPTH)
        return json.loads(
            raw_text,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
            parse_float=_finite_json_float,
        )
    except (ValueError, RecursionError) as exc:
        raise DelegationError(f"invalid delegation JSON: {exc}") from None


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str, *, max_bytes: int, label: str) -> bytes:
    if not isinstance(encoded, str) or not encoded or not _B64URL_RE.fullmatch(encoded):
        raise DelegationError(f"invalid base64url encoding for {label}")
    if (len(encoded) * 3) // 4 > max_bytes + 4:
        raise DelegationError(f"{label} exceeds maximum byte limit")
    padded = encoded + ("=" * ((4 - len(encoded) % 4) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, TypeError) as exc:
        raise DelegationError(f"invalid base64url encoding for {label}: {exc}") from None
    if len(raw) > max_bytes:
        raise DelegationError(f"{label} exceeds maximum byte limit")
    if _b64url_encode(raw) != encoded:
        raise DelegationError(f"non-canonical base64url encoding for {label}")
    return raw


def _validate_nonempty_id(value: Any, field: str, *, max_len: int = _MAX_ID_LEN) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_len:
        raise DelegationError(f"{field} must be a non-empty string")
    if _CONTROL_CHARS_RE.search(value):
        raise DelegationError(f"{field} contains control characters")
    return value


def _validate_jti(value: Any, field: str, *, max_len: int = _MAX_ID_LEN) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise DelegationError(f"{field} must be a non-empty printable ASCII string")
    if not _PRINTABLE_ASCII_RE.fullmatch(value):
        raise DelegationError(f"{field} must contain only printable ASCII characters")
    return value


def _validate_int_epoch(value: Any, field: str) -> int:
    if type(value) is not int:
        raise DelegationError(f"{field} must be an integer epoch timestamp")
    if value < MIN_EPOCH_S or value > MAX_EPOCH_S:
        raise DelegationError(f"{field} epoch timestamp out of allowed bounds")
    return value


def _validate_now_epoch(value: Any, field: str = "now") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise DelegationError(f"{field} must be a finite epoch number")
    if isinstance(value, int):
        if value < MIN_EPOCH_S or value > MAX_EPOCH_S:
            raise DelegationError(f"{field} epoch timestamp out of allowed bounds")
        return float(value)
    if not math.isfinite(value) or value < MIN_EPOCH_S or value > MAX_EPOCH_S:
        raise DelegationError(f"{field} epoch timestamp out of allowed bounds")
    return float(value)


def _validate_ttl(value: Any, field: str = "ttl_s") -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise DelegationError(f"{field} must be a positive finite integer")
    if isinstance(value, int):
        if value <= 0 or value > MAX_EPOCH_S:
            raise DelegationError(f"{field} out of allowed bounds")
        return value
    if not math.isfinite(value) or value <= 0 or value > MAX_EPOCH_S:
        raise DelegationError(f"{field} out of allowed bounds")
    return int(math.ceil(value))


def _normalize_host(host: str) -> str:
    cleaned = host.rstrip(".").lower()
    if not cleaned:
        raise DelegationScopeError("empty host")
    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        pass
    try:
        return cleaned.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise DelegationScopeError(f"invalid host encoding: {exc}") from None


def canonicalize_audience(aud: str) -> str:
    """Validate and canonicalize an RFC 8707 resource server URI."""
    if not isinstance(aud, str) or not aud or len(aud) > _MAX_AUD_LEN:
        raise DelegationScopeError("audience must be a non-empty URI string")
    if _CONTROL_CHARS_RE.search(aud) or any(ch.isspace() for ch in aud):
        raise DelegationScopeError("audience contains invalid whitespace or control characters")
    try:
        parsed = urllib.parse.urlsplit(aud)
    except ValueError as exc:
        raise DelegationScopeError(f"malformed audience URI: {exc}") from None
    scheme = parsed.scheme.lower()
    if not scheme:
        raise DelegationScopeError("audience must be an absolute URI with a scheme")
    if parsed.fragment:
        raise DelegationScopeError("RFC 8707 audience URI must not contain a fragment")
    if parsed.username is not None or parsed.password is not None:
        raise DelegationScopeError("audience URI must not contain userinfo")
    if scheme in ("http", "https"):
        if not parsed.hostname:
            raise DelegationScopeError("audience URI must include a valid host")
        try:
            port = parsed.port
        except ValueError as exc:
            raise DelegationScopeError(f"invalid audience port: {exc}") from None
        if port == 0:
            raise DelegationScopeError("audience port must be non-zero")
        host = _normalize_host(parsed.hostname)
        if ":" in host:
            host_netloc = f"[{host}]"
        else:
            host_netloc = host
        default_port = 443 if scheme == "https" else 80
        netloc = host_netloc if (port is None or port == default_port) else f"{host_netloc}:{port}"
        path = parsed.path
        if ".." in path.split("/"):
            raise DelegationScopeError("audience URI path must not contain '..'")
        return urllib.parse.urlunsplit((scheme, netloc, path, parsed.query, ""))
    if not parsed.netloc and not parsed.path:
        raise DelegationScopeError("audience URI is incomplete")
    return urllib.parse.urlunsplit((scheme, parsed.netloc.lower(), parsed.path, parsed.query, ""))


def _parse_audience_claim(raw_aud: Any) -> tuple[frozenset[str], str | list[str]]:
    if isinstance(raw_aud, str):
        canon = canonicalize_audience(raw_aud)
        return frozenset({canon}), canon
    if isinstance(raw_aud, list) and raw_aud:
        canon_list: list[str] = []
        seen: set[str] = set()
        for item in raw_aud:
            canon = canonicalize_audience(item)
            if canon in seen:
                raise DelegationScopeError("duplicate audience URI in aud list")
            seen.add(canon)
            canon_list.append(canon)
        return frozenset(seen), canon_list
    raise DelegationScopeError("aud must be a non-empty canonical URI string or list of URIs")


def normalize_domain(domain: str) -> str:
    """Normalize and validate an allowed domain entry (no wildcards, schemes, or paths)."""
    if not isinstance(domain, str) or not domain.strip():
        raise DelegationScopeError("allowed_domains entries must be non-empty strings")
    if _CONTROL_CHARS_RE.search(domain) or _DOMAIN_WHITESPACE_RE.search(domain):
        raise DelegationScopeError(f"invalid domain entry: {domain!r}")
    return _normalize_host(domain.strip())


def normalize_path_prefix(prefix: str) -> str:
    """Normalize a relative sandbox path prefix, rejecting traversal and wildcards."""
    if not isinstance(prefix, str) or not prefix or _CONTROL_CHARS_RE.search(prefix):
        raise DelegationScopeError("allowed_path_prefixes entries must be non-empty strings")
    if ":" in prefix or "~" in prefix or "*" in prefix or "?" in prefix:
        raise DelegationScopeError(f"unsafe path prefix rejected: {prefix!r}")
    norm = prefix.replace("\\", "/").rstrip("/")
    if not norm or norm.startswith("/"):
        raise DelegationScopeError(f"path prefix must be relative: {prefix!r}")
    segments = norm.split("/")
    if any(seg in ("", ".", "..") for seg in segments):
        raise DelegationScopeError(f"path prefix contains invalid segment: {prefix!r}")
    return "/".join(segments)


def _is_prefix_within(child_prefix: str, parent_prefix: str) -> bool:
    return child_prefix == parent_prefix or child_prefix.startswith(parent_prefix + "/")


def _ed25519_point_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    """Add two extended twisted Edwards points on Ed25519 (RFC 8032 Section 5.1.4)."""
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    p = _ED25519_P
    a = ((y1 - x1) * (y2 - x2)) % p
    b = ((y1 + x1) * (y2 + x2)) % p
    c = (t1 * 2 * _ED25519_D * t2) % p
    d = (z1 * 2 * z2) % p
    e = (b - a) % p
    f = (d - c) % p
    g = (d + c) % p
    h = (b + a) % p
    return (e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p


def _ed25519_point_double(pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    """Double an extended twisted Edwards point on Ed25519 (RFC 8032 Section 5.1.4)."""
    x1, y1, z1, _ = pt
    p = _ED25519_P
    a = (x1 * x1) % p
    b = (y1 * y1) % p
    c = (2 * z1 * z1) % p
    d = (-a) % p
    e = ((x1 + y1) * (x1 + y1) - a - b) % p
    g = (d + b) % p
    f = (g - c) % p
    h = (d - b) % p
    return (e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p


def _ed25519_scalar_mult(scalar: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    acc = (0, 1, 1, 0)
    cur = pt
    k = scalar
    while k > 0:
        if k & 1:
            acc = _ed25519_point_add(acc, cur)
        cur = _ed25519_point_double(cur)
        k >>= 1
    return acc


def _ed25519_is_identity(pt: tuple[int, int, int, int]) -> bool:
    x, y, z, _ = pt
    p = _ED25519_P
    return (x % p) == 0 and ((y - z) % p) == 0


def clear_validated_pubkey_cache() -> None:
    """Clear the bounded cache of verified Ed25519 public key bytes."""
    with _VALIDATED_PUBKEY_CACHE_LOCK:
        _VALIDATED_PUBKEY_CACHE.clear()


def validated_pubkey_cache_size() -> int:
    """Return the current number of cached validated Ed25519 public keys."""
    with _VALIDATED_PUBKEY_CACHE_LOCK:
        return len(_VALIDATED_PUBKEY_CACHE)


def validate_ed25519_public_key_bytes(raw: bytes) -> None:
    """Strictly validate an Ed25519 public key per RFC 8032 (canonical, prime-order, non-torsion)."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 32:
        raise DelegationError("Ed25519 public key must be 32 bytes")
    raw_bytes = bytes(raw)
    with _VALIDATED_PUBKEY_CACHE_LOCK:
        if raw_bytes in _VALIDATED_PUBKEY_CACHE:
            _VALIDATED_PUBKEY_CACHE.move_to_end(raw_bytes)
            return
    p = _ED25519_P
    y = int.from_bytes(raw_bytes, "little") & ((1 << 255) - 1)
    if y >= p:
        raise DelegationError("non-canonical Ed25519 y coordinate (y >= p)")
    x_sign = (raw_bytes[31] >> 7) & 1

    y2 = (y * y) % p
    u = (y2 - 1) % p
    v = (_ED25519_D * y2 + 1) % p
    v3 = (v * v * v) % p
    v7 = (v3 * v3 * v) % p
    x = (u * v3 * pow((u * v7) % p, (p - 5) // 8, p)) % p
    vx2 = (v * x * x) % p
    if vx2 == u:
        pass
    elif vx2 == (-u) % p:
        x = (x * _ED25519_SQRT_M1) % p
    else:
        raise DelegationError("Ed25519 point decompression failed (not on curve)")

    if x == 0 and x_sign == 1:
        raise DelegationError("non-canonical Ed25519 point (negative zero x)")
    if (x & 1) != x_sign:
        x = (p - x) % p

    if ((-x * x + y2) % p) != ((1 + _ED25519_D * x * x * y2) % p):
        raise DelegationError("Ed25519 point fails curve equation")

    ext_pt = (x, y, 1, (x * y) % p)
    p8 = _ed25519_point_double(_ed25519_point_double(_ed25519_point_double(ext_pt)))
    if _ed25519_is_identity(p8):
        raise DelegationError("Ed25519 small-order torsion public key rejected")
    if not _ed25519_is_identity(_ed25519_scalar_mult(_ED25519_L, ext_pt)):
        raise DelegationError("Ed25519 non-prime-order public key rejected")

    with _VALIDATED_PUBKEY_CACHE_LOCK:
        _VALIDATED_PUBKEY_CACHE[raw_bytes] = None
        _VALIDATED_PUBKEY_CACHE.move_to_end(raw_bytes)
        while len(_VALIDATED_PUBKEY_CACHE) > _MAX_VALIDATED_PUBKEY_CACHE:
            _VALIDATED_PUBKEY_CACHE.popitem(last=False)


def ed25519_key_id(public_key: Ed25519PublicKey) -> str:
    """Return a short non-secret identifier for an Ed25519 public key."""
    if not isinstance(public_key, Ed25519PublicKey):
        raise DelegationError("public key must be Ed25519")
    return hashlib.sha256(public_key.public_bytes_raw()).hexdigest()[:16]


def public_key_to_cnf(public_key: Ed25519PublicKey) -> dict[str, str]:
    """Serialize an Ed25519 public key into a JWK cnf confirmation map."""
    if not isinstance(public_key, Ed25519PublicKey):
        raise DelegationError("holder public key must be Ed25519")
    raw = public_key.public_bytes_raw()
    validate_ed25519_public_key_bytes(raw)
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": _b64url_encode(raw),
    }


def cnf_to_public_key(cnf: Any, *, validate_point: bool = True) -> Ed25519PublicKey:
    """Validate and decode an Ed25519 JWK cnf confirmation map."""
    if not isinstance(cnf, dict) or set(cnf.keys()) != _CNF_KEYS:
        raise DelegationError("cnf must be an OKP Ed25519 JWK with keys kty, crv, x")
    if cnf.get("kty") != "OKP" or cnf.get("crv") != "Ed25519":
        raise DelegationError("cnf must specify kty='OKP' and crv='Ed25519'")
    raw_x = _b64url_decode(cnf["x"], max_bytes=32, label="cnf.x")
    if validate_point:
        validate_ed25519_public_key_bytes(raw_x)
    try:
        return Ed25519PublicKey.from_public_bytes(raw_x)
    except ValueError as exc:
        raise DelegationError(f"invalid Ed25519 cnf key: {exc}") from None


def _coerce_holder_cnf(holder_public_key: Ed25519PublicKey | Mapping[str, Any]) -> dict[str, str]:
    if isinstance(holder_public_key, Ed25519PublicKey):
        return public_key_to_cnf(holder_public_key)
    if isinstance(holder_public_key, Mapping):
        pub = cnf_to_public_key(dict(holder_public_key))
        return public_key_to_cnf(pub)
    raise DelegationError("holder_public_key must be Ed25519PublicKey or JWK cnf dict")


def _write_key(path: Path, pem: bytes, mode: int, *, overwrite: bool) -> None:
    write_key_file(path, pem, mode, overwrite=overwrite, private=(mode == 0o600))


def generate_ed25519_keypair(
    private_key_path: Path | str | None = None,
    public_key_path: Path | str | None = None,
    *,
    force: bool = False,
) -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate an Ed25519 keypair, optionally persisting PKCS#8 (0o600) and SPKI PEM files."""
    if (private_key_path is None) != (public_key_path is None):
        raise DelegationError("private_key_path and public_key_path must both be provided or both omitted")

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    if private_key_path is not None and public_key_path is not None:
        priv_path = Path(private_key_path)
        pub_path = Path(public_key_path)
        try:
            if priv_path.resolve() == pub_path.resolve() or (
                priv_path.exists() and pub_path.exists() and priv_path.samefile(pub_path)
            ):
                raise DelegationError("private and public key paths must differ")
            priv_path.parent.mkdir(parents=True, exist_ok=True)
            pub_path.parent.mkdir(parents=True, exist_ok=True)
            private_pem = private_key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
            public_pem = public_key.public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            previous_pub = pub_path.read_bytes() if force and pub_path.exists() else None
            _write_key(pub_path, public_pem, 0o644, overwrite=force)
            try:
                _write_key(priv_path, private_pem, 0o600, overwrite=force)
            except OSError:
                if previous_pub is None:
                    pub_path.unlink(missing_ok=True)
                else:
                    _write_key(pub_path, previous_pub, 0o644, overwrite=True)
                raise
        except FileExistsError:
            raise DelegationError("key file already exists; pass force=True to overwrite") from None
        except OSError as exc:
            raise DelegationError(f"cannot write Ed25519 key pair: {exc}") from None

    return private_key, public_key


def load_private_key(path: Path | str) -> Ed25519PrivateKey:
    """Load an unencrypted Ed25519 PEM private key with POSIX and Windows permission hygiene."""
    try:
        key_path = Path(path)
        if _OS_NAME == "posix":
            fd = os.open(key_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            opener = os.fdopen(fd, "rb")
        else:
            opener = key_path.open("rb")
        with opener as stream:
            if _OS_NAME == "posix":
                attrs = os.fstat(stream.fileno())
                if not stat.S_ISREG(attrs.st_mode) or attrs.st_mode & 0o077 or attrs.st_uid != os.geteuid():
                    raise DelegationError(
                        "delegation private key must be owned by current user with 0o600 permissions"
                    )
            elif _OS_NAME == "nt":
                if not is_windows_private_key_fd_secure(stream.fileno()):
                    raise DelegationError(
                        "delegation private key must be owned by current user and inaccessible to other local users"
                    )
            pem = stream.read(65536)
        key = serialization.load_pem_private_key(pem, password=None)
    except DelegationError:
        raise
    except (OSError, TypeError, ValueError, UnsupportedAlgorithm):
        raise DelegationError("cannot load delegation private key as unencrypted Ed25519 PEM") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise DelegationError("delegation private key must be Ed25519")
    register_checkpoint_pem(pem.decode("utf-8", errors="replace"))
    return key


def load_public_key(path: Path | str) -> Ed25519PublicKey:
    """Load an Ed25519 SPKI PEM public key."""
    try:
        with Path(path).open("rb") as stream:
            pem = stream.read(65536)
        key = serialization.load_pem_public_key(pem)
    except (OSError, ValueError, UnsupportedAlgorithm):
        raise DelegationError("cannot load delegation public key as Ed25519 PEM") from None
    if not isinstance(key, Ed25519PublicKey):
        raise DelegationError("delegation public key must be Ed25519")
    validate_ed25519_public_key_bytes(key.public_bytes_raw())
    return key


@dataclass(frozen=True)
class DelegationTaint:
    """Monotonic taint flags carried by a delegation chain."""

    ingress_tainted: bool = False
    sensitive_read_seen: bool = False


@dataclass(frozen=True)
class DelegationScope:
    """Attenuated capability scope at a hop or verified leaf."""

    allowed_tools: frozenset[str]
    allowed_domains: frozenset[str] | None = None
    allowed_path_prefixes: tuple[str, ...] | None = None
    max_calls: int | None = None


@dataclass(frozen=True)
class VerifiedDelegation:
    """Cryptographically verified delegation context for a call/session."""

    sub: str
    acting_agent: str
    chain: tuple[str, ...]
    jtis: tuple[str, ...]
    depth: int
    root_jti: str
    leaf_jti: str
    audience: frozenset[str]
    leaf_cnf: Ed25519PublicKey
    leaf_cnf_jwk: dict[str, str]
    allowed_tools: frozenset[str]
    allowed_domains: frozenset[str] | None
    allowed_path_prefixes: tuple[str, ...] | None
    max_calls: int | None
    expires_at: int
    taint: DelegationTaint
    root_exp: int = 0
    leaf_digest: str = ""
    hop_limits: tuple[tuple[str, int | None, int], ...] = ()

    def assert_active(
        self,
        *,
        revocation_store: "RevocationStore | None" = None,
        now: float | None = None,
    ) -> None:
        """Re-check expiry and cascading revocation immediately before upstream dispatch."""
        if now is None:
            current_now, allowed = _SHARED_WALL_CLOCK.observe(time.time())
            if not allowed:
                raise DelegationExpiredError("system clock regression detected after state pruning; failing closed")
        else:
            current_now = _validate_now_epoch(now, "now")
        if current_now >= self.expires_at:
            raise DelegationExpiredError("delegation token is expired")
        if revocation_store is not None:
            rev = revocation_store.first_revoked_jti(self.jtis)
            if rev is not None:
                raise DelegationRevokedError(f"delegation chain revoked at jti {rev}")

    def audit_metadata(self, *, inherited_taint: bool | None = None) -> dict[str, Any]:
        """Return non-secret MCP08 attribution metadata for audit events."""
        taint_flag = (
            bool(inherited_taint)
            if inherited_taint is not None
            else (self.taint.ingress_tainted or self.taint.sensitive_read_seen)
        )
        return {
            "sub": self.sub,
            "acting_agent": self.acting_agent,
            "chain": list(self.chain),
            "depth": self.depth,
            "root_jti": self.root_jti,
            "leaf_jti": self.leaf_jti,
            "inherited_taint": taint_flag,
        }


def _validate_scope(raw_scope: Any) -> DelegationScope:
    if not isinstance(raw_scope, dict):
        raise DelegationScopeError("scope must be an object")
    unknown = set(raw_scope.keys()) - _ALLOWED_SCOPE_KEYS
    if unknown:
        raise DelegationScopeError(f"unexpected fields in scope: {', '.join(sorted(unknown))}")
    if "allowed_tools" not in raw_scope:
        raise DelegationScopeError("scope.allowed_tools is required")
    raw_tools = raw_scope["allowed_tools"]
    if not isinstance(raw_tools, list) or not raw_tools:
        raise DelegationScopeError("scope.allowed_tools must be a non-empty list")
    tools: set[str] = set()
    for tool in raw_tools:
        if not isinstance(tool, str) or not tool or _CONTROL_CHARS_RE.search(tool) or any(ch.isspace() for ch in tool):
            raise DelegationScopeError("scope.allowed_tools entries must be non-empty tool names")
        if "*" in tool or "?" in tool:
            raise DelegationScopeError("wildcard tool names are forbidden in scope.allowed_tools")
        tools.add(tool)

    allowed_domains: frozenset[str] | None = None
    if "allowed_domains" in raw_scope:
        raw_domains = raw_scope["allowed_domains"]
        if not isinstance(raw_domains, list):
            raise DelegationScopeError("scope.allowed_domains must be a list")
        allowed_domains = frozenset(normalize_domain(d) for d in raw_domains)

    allowed_prefixes: tuple[str, ...] | None = None
    if "allowed_path_prefixes" in raw_scope:
        raw_prefixes = raw_scope["allowed_path_prefixes"]
        if not isinstance(raw_prefixes, list):
            raise DelegationScopeError("scope.allowed_path_prefixes must be a list")
        normed: list[str] = []
        seen_p: set[str] = set()
        for item in raw_prefixes:
            np = normalize_path_prefix(item)
            if np not in seen_p:
                seen_p.add(np)
                normed.append(np)
        allowed_prefixes = tuple(normed)

    max_calls: int | None = None
    if "max_calls" in raw_scope:
        raw_mc = raw_scope["max_calls"]
        if type(raw_mc) is not int or raw_mc < 1:
            raise DelegationScopeError("scope.max_calls must be a positive integer")
        max_calls = raw_mc

    return DelegationScope(
        allowed_tools=frozenset(tools),
        allowed_domains=allowed_domains,
        allowed_path_prefixes=allowed_prefixes,
        max_calls=max_calls,
    )


def _validate_taint(raw_taint: Any) -> DelegationTaint:
    if not isinstance(raw_taint, dict) or set(raw_taint.keys()) != _TAINT_KEYS:
        raise DelegationError("taint must contain exact boolean keys ingress_tainted and sensitive_read_seen")
    ing = raw_taint["ingress_tainted"]
    sens = raw_taint["sensitive_read_seen"]
    if type(ing) is not bool or type(sens) is not bool:
        raise DelegationError("taint flags must be booleans")
    return DelegationTaint(ingress_tainted=ing, sensitive_read_seen=sens)


def _signing_input(claims: Mapping[str, Any]) -> bytes:
    return _DELEGATION_DOMAIN + _canonical_json(dict(claims))


def compute_parent_hash(parent_claims: Mapping[str, Any], parent_sig: bytes) -> str:
    """Compute canonical SHA-256 over parent signing input concatenated with parent signature bytes."""
    h = hashlib.sha256()
    h.update(_signing_input(parent_claims))
    h.update(parent_sig)
    return h.hexdigest()


def compute_token_digest(token: Mapping[str, Any]) -> str:
    """Compute the canonical SHA-256 signed digest for a serialized delegation hop dict."""
    if not isinstance(token, Mapping) or "sig" not in token:
        raise DelegationError("delegation token must be an object containing sig")
    sig_bytes = _b64url_decode(token["sig"], max_bytes=64, label="sig")
    if len(sig_bytes) != 64:
        raise DelegationError("Ed25519 signature must be 64 bytes")
    claims = {k: v for k, v in token.items() if k != "sig"}
    return compute_parent_hash(claims, sig_bytes)


def _split_token(token: Mapping[str, Any], *, is_root: bool) -> tuple[dict[str, Any], bytes]:
    if not isinstance(token, Mapping):
        raise DelegationError("delegation hop must be an object")
    if "sig" not in token:
        raise DelegationError("delegation hop missing sig")
    sig_b64 = token["sig"]
    sig_bytes = _b64url_decode(sig_b64, max_bytes=64, label="sig")
    if len(sig_bytes) != 64:
        raise DelegationError("Ed25519 signature must be 64 bytes")

    claims = {k: v for k, v in token.items() if k != "sig"}
    if is_root and "par_hash" in claims:
        raise DelegationError("root delegation token DT_0 must omit par_hash")

    required = _ROOT_REQUIRED_CLAIMS if is_root else _CHILD_REQUIRED_CLAIMS
    allowed = required | _OPTIONAL_CLAIMS
    claim_keys = set(claims.keys())
    missing = required - claim_keys
    if missing:
        raise DelegationError(f"delegation hop missing required claims: {', '.join(sorted(missing))}")
    extra = claim_keys - allowed
    if extra:
        raise DelegationError(f"delegation hop contains unexpected claims: {', '.join(sorted(extra))}")
    return claims, sig_bytes


def _build_scope_dict(
    *,
    allowed_tools: Sequence[str],
    allowed_domains: Sequence[str] | None,
    allowed_path_prefixes: Sequence[str] | None,
    max_calls: int | None,
) -> dict[str, Any]:
    scope_dict: dict[str, Any] = {"allowed_tools": list(dict.fromkeys(allowed_tools))}
    if allowed_domains is not None:
        scope_dict["allowed_domains"] = [normalize_domain(d) for d in dict.fromkeys(allowed_domains)]
    if allowed_path_prefixes is not None:
        scope_dict["allowed_path_prefixes"] = [normalize_path_prefix(p) for p in dict.fromkeys(allowed_path_prefixes)]
    if max_calls is not None:
        if type(max_calls) is not int or max_calls < 1:
            raise DelegationScopeError("max_calls must be a positive integer")
        scope_dict["max_calls"] = max_calls
    _validate_scope(scope_dict)
    return scope_dict


def mint_root_token(
    *,
    signing_key: Ed25519PrivateKey,
    sub: str,
    iss: str,
    client_id: str,
    aud: str | Sequence[str],
    holder_public_key: Ed25519PublicKey | Mapping[str, Any],
    allowed_tools: Sequence[str],
    exp: int | None = None,
    ttl_s: float | int | None = 300,
    nbf: int | None = None,
    jti: str | None = None,
    allowed_domains: Sequence[str] | None = None,
    allowed_path_prefixes: Sequence[str] | None = None,
    max_calls: int | None = None,
    ingress_tainted: bool = False,
    sensitive_read_seen: bool = False,
    now: float | None = None,
) -> dict[str, Any]:
    """Mint and sign a root delegation token DT_0 under the operator root signing key."""
    if not isinstance(signing_key, Ed25519PrivateKey):
        raise DelegationError("signing_key must be Ed25519PrivateKey")
    validate_ed25519_public_key_bytes(signing_key.public_key().public_bytes_raw())
    current_now = time.time() if now is None else _validate_now_epoch(now, "now")
    sub_val = _validate_nonempty_id(sub, "sub")
    iss_val = _validate_nonempty_id(iss, "iss")
    client_val = _validate_nonempty_id(client_id, "client_id")
    jti_val = _validate_jti(jti or secrets.token_urlsafe(16), "jti")
    _, aud_claim = _parse_audience_claim(list(aud) if isinstance(aud, (list, tuple)) else aud)
    cnf_dict = _coerce_holder_cnf(holder_public_key)

    if exp is not None:
        exp_val = _validate_int_epoch(exp, "exp")
    else:
        ttl_val = _validate_ttl(ttl_s if ttl_s is not None else 300, "ttl_s")
        exp_val = _validate_int_epoch(int(current_now) + ttl_val, "exp")

    scope_dict = _build_scope_dict(
        allowed_tools=allowed_tools,
        allowed_domains=allowed_domains,
        allowed_path_prefixes=allowed_path_prefixes,
        max_calls=max_calls,
    )
    if type(ingress_tainted) is not bool or type(sensitive_read_seen) is not bool:
        raise DelegationError("taint flags must be booleans")

    claims: dict[str, Any] = {
        "v": 1,
        "del_bind": "delegator",
        "sub": sub_val,
        "iss": iss_val,
        "client_id": client_val,
        "aud": aud_claim,
        "jti": jti_val,
        "exp": exp_val,
        "cnf": cnf_dict,
        "scope": scope_dict,
        "taint": {
            "ingress_tainted": ingress_tainted,
            "sensitive_read_seen": sensitive_read_seen,
        },
    }
    if nbf is not None:
        nbf_val = _validate_int_epoch(nbf, "nbf")
        claims["nbf"] = nbf_val

    sig = signing_key.sign(_signing_input(claims))
    return {**claims, "sig": _b64url_encode(sig)}


def _validate_attenuation(
    parent_claims: Mapping[str, Any],
    parent_scope: DelegationScope,
    parent_aud: frozenset[str],
    parent_taint: DelegationTaint,
    child_claims: Mapping[str, Any],
    child_scope: DelegationScope,
    child_aud: frozenset[str],
    child_taint: DelegationTaint,
) -> None:
    if child_claims["sub"] != parent_claims["sub"]:
        raise DelegationScopeError("delegation sub must remain identical across hops")
    if child_claims["iss"] != parent_claims["client_id"]:
        raise DelegationError("child iss must equal parent client_id")
    if child_claims["exp"] > parent_claims["exp"]:
        raise DelegationExpiredError("child exp cannot exceed parent exp")
    if not child_aud.issubset(parent_aud):
        raise DelegationScopeError("child aud must be a subset of parent aud")

    if not child_scope.allowed_tools.issubset(parent_scope.allowed_tools):
        raise DelegationScopeError("child allowed_tools cannot broaden parent scope")
    if parent_scope.allowed_domains is not None:
        if child_scope.allowed_domains is None or not child_scope.allowed_domains.issubset(parent_scope.allowed_domains):
            raise DelegationScopeError("child allowed_domains cannot broaden parent scope")
    if parent_scope.allowed_path_prefixes is not None:
        if child_scope.allowed_path_prefixes is None:
            raise DelegationScopeError("child cannot drop parent allowed_path_prefixes")
        for cp in child_scope.allowed_path_prefixes:
            if not any(_is_prefix_within(cp, pp) for pp in parent_scope.allowed_path_prefixes):
                raise DelegationScopeError(f"child path prefix {cp!r} escapes parent prefixes")
    if parent_scope.max_calls is not None:
        if child_scope.max_calls is None or child_scope.max_calls > parent_scope.max_calls:
            raise DelegationScopeError("child max_calls cannot exceed parent max_calls")

    if parent_taint.ingress_tainted and not child_taint.ingress_tainted:
        raise DelegationError("delegation taint.ingress_tainted cannot transition True -> False")
    if parent_taint.sensitive_read_seen and not child_taint.sensitive_read_seen:
        raise DelegationError("delegation taint.sensitive_read_seen cannot transition True -> False")


def attenuate_token(
    parent_chain: str | Mapping[str, Any] | Sequence[Mapping[str, Any]],
    *,
    delegator_signing_key: Ed25519PrivateKey,
    client_id: str,
    holder_public_key: Ed25519PublicKey | Mapping[str, Any],
    allowed_tools: Sequence[str] | None = None,
    aud: str | Sequence[str] | None = None,
    exp: int | None = None,
    ttl_s: float | int | None = None,
    nbf: int | None = None,
    jti: str | None = None,
    allowed_domains: Sequence[str] | None = None,
    allowed_path_prefixes: Sequence[str] | None = None,
    max_calls: int | None = None,
    ingress_tainted: bool = False,
    sensitive_read_seen: bool = False,
    now: float | None = None,
) -> list[dict[str, Any]]:
    """Attenuate a parent chain into a child hop DT_i signed by the parent's cnf private key."""
    if not isinstance(delegator_signing_key, Ed25519PrivateKey):
        raise DelegationError("delegator_signing_key must be Ed25519PrivateKey")
    if isinstance(parent_chain, str):
        tokens = decode_chain(parent_chain)
    elif isinstance(parent_chain, Mapping):
        tokens = [dict(parent_chain)]
    elif isinstance(parent_chain, Sequence):
        tokens = [dict(item) for item in parent_chain]
    else:
        raise DelegationError("parent_chain must be a chain string, token dict, or sequence of tokens")

    if not tokens:
        raise DelegationError("parent_chain cannot be empty")
    if len(tokens) >= MAX_DELEGATION_DEPTH:
        raise DelegationScopeError(f"cannot exceed MAX_DELEGATION_DEPTH ({MAX_DELEGATION_DEPTH})")

    parent = tokens[-1]
    parent_claims, parent_sig_bytes = _split_token(parent, is_root=(len(tokens) == 1))
    parent_cnf_pub = cnf_to_public_key(parent_claims["cnf"])
    if delegator_signing_key.public_key().public_bytes_raw() != parent_cnf_pub.public_bytes_raw():
        raise DelegationError("delegator_signing_key does not match parent token's cnf public key")

    parent_scope = _validate_scope(parent_claims["scope"])
    parent_aud, _ = _parse_audience_claim(parent_claims["aud"])
    parent_taint = _validate_taint(parent_claims["taint"])
    parent_exp = _validate_int_epoch(parent_claims["exp"], "parent.exp")
    par_hash = compute_parent_hash(parent_claims, parent_sig_bytes)

    current_now = time.time() if now is None else _validate_now_epoch(now, "now")
    client_val = _validate_nonempty_id(client_id, "client_id")
    if client_val in {tok.get("client_id") for tok in tokens}:
        raise DelegationScopeError("duplicate client_id / delegation cycle detected")
    jti_val = _validate_jti(jti or secrets.token_urlsafe(16), "jti")
    cnf_dict = _coerce_holder_cnf(holder_public_key)

    eff_aud_raw = parent_claims["aud"] if aud is None else (list(aud) if isinstance(aud, (list, tuple)) else aud)
    child_aud_set, child_aud_claim = _parse_audience_claim(eff_aud_raw)

    eff_tools = list(allowed_tools) if allowed_tools is not None else list(parent_claims["scope"]["allowed_tools"])
    eff_domains = (
        list(allowed_domains)
        if allowed_domains is not None
        else (
            list(parent_claims["scope"]["allowed_domains"])
            if "allowed_domains" in parent_claims["scope"]
            else None
        )
    )
    eff_prefixes = (
        list(allowed_path_prefixes)
        if allowed_path_prefixes is not None
        else (
            list(parent_claims["scope"]["allowed_path_prefixes"])
            if "allowed_path_prefixes" in parent_claims["scope"]
            else None
        )
    )
    eff_max_calls = (
        max_calls
        if max_calls is not None
        else parent_claims["scope"].get("max_calls")
    )

    if exp is not None:
        exp_val = _validate_int_epoch(exp, "exp")
    elif ttl_s is not None:
        ttl_val = _validate_ttl(ttl_s, "ttl_s")
        exp_val = _validate_int_epoch(min(int(current_now) + ttl_val, parent_exp), "exp")
    else:
        exp_val = parent_exp

    scope_dict = _build_scope_dict(
        allowed_tools=eff_tools,
        allowed_domains=eff_domains,
        allowed_path_prefixes=eff_prefixes,
        max_calls=eff_max_calls,
    )
    child_scope = _validate_scope(scope_dict)

    if type(ingress_tainted) is not bool or type(sensitive_read_seen) is not bool:
        raise DelegationError("taint flags must be booleans")
    child_taint = DelegationTaint(
        ingress_tainted=parent_taint.ingress_tainted or ingress_tainted,
        sensitive_read_seen=parent_taint.sensitive_read_seen or sensitive_read_seen,
    )

    claims: dict[str, Any] = {
        "v": 1,
        "del_bind": "delegator",
        "sub": parent_claims["sub"],
        "iss": parent_claims["client_id"],
        "client_id": client_val,
        "aud": child_aud_claim,
        "jti": jti_val,
        "exp": exp_val,
        "par_hash": par_hash,
        "cnf": cnf_dict,
        "scope": scope_dict,
        "taint": {
            "ingress_tainted": child_taint.ingress_tainted,
            "sensitive_read_seen": child_taint.sensitive_read_seen,
        },
    }
    if nbf is not None:
        nbf_val = _validate_int_epoch(nbf, "nbf")
        claims["nbf"] = nbf_val

    _validate_attenuation(
        parent_claims,
        parent_scope,
        parent_aud,
        parent_taint,
        claims,
        child_scope,
        child_aud_set,
        child_taint,
    )
    sig = delegator_signing_key.sign(_signing_input(claims))
    return [*tokens, {**claims, "sig": _b64url_encode(sig)}]


def encode_chain(chain: Sequence[Mapping[str, Any]]) -> str:
    """Encode a delegation token chain into a compact canonical base64url envelope."""
    if not isinstance(chain, Sequence) or isinstance(chain, (str, bytes)) or not chain:
        raise DelegationError("chain must be a non-empty sequence of delegation tokens")
    if len(chain) > MAX_DELEGATION_DEPTH:
        raise DelegationScopeError(f"delegation depth {len(chain)} exceeds MAX_DELEGATION_DEPTH ({MAX_DELEGATION_DEPTH})")
    envelope = {"v": 1, "chain": [dict(tok) for tok in chain]}
    raw = _canonical_json(envelope)
    if len(raw) > MAX_CHAIN_BYTES:
        raise DelegationError("encoded delegation chain exceeds maximum byte cap")
    encoded = _b64url_encode(raw)
    if len(encoded) > MAX_ENVELOPE_CHARS:
        raise DelegationError("encoded delegation envelope exceeds maximum size")
    return encoded


def decode_chain(envelope: str) -> list[dict[str, Any]]:
    """Decode and strictly parse a compact base64url delegation chain envelope."""
    if not isinstance(envelope, str) or not envelope or len(envelope) > MAX_ENVELOPE_CHARS:
        raise DelegationError("delegation envelope missing or exceeds size cap")
    raw = _b64url_decode(envelope, max_bytes=MAX_CHAIN_BYTES, label="delegation envelope")
    parsed = _strict_json_loads(raw, max_bytes=MAX_CHAIN_BYTES)
    if not isinstance(parsed, dict) or set(parsed.keys()) != {"v", "chain"}:
        raise DelegationError("delegation envelope must contain exact keys v and chain")
    if type(parsed["v"]) is not int or parsed["v"] != 1:
        raise DelegationError("unsupported delegation envelope version")
    chain = parsed["chain"]
    if not isinstance(chain, list) or not chain:
        raise DelegationError("delegation envelope chain must be a non-empty list")
    if len(chain) > MAX_DELEGATION_DEPTH:
        raise DelegationScopeError(f"delegation depth {len(chain)} exceeds MAX_DELEGATION_DEPTH ({MAX_DELEGATION_DEPTH})")
    for item in chain:
        if not isinstance(item, dict):
            raise DelegationError("delegation hop must be a JSON object")
    return chain


def encoded_delegation_material(text: str) -> set[str]:
    """Recognize encoded delegation envelopes in tool data for credential filtering."""
    material: set[str] = set()
    # The existing encoders produce base64url JSON objects without padding.
    for match in re.finditer(r"eyJ[A-Za-z0-9_-]{127,}", text):
        if match.end() - match.start() > MAX_ENVELOPE_CHARS:
            continue
        candidate = match.group()
        try:
            raw = _b64url_decode(candidate, max_bytes=MAX_CHAIN_BYTES, label="delegation material")
            parsed = _strict_json_loads(raw, max_bytes=MAX_CHAIN_BYTES)
        except DelegationError:
            continue
        if isinstance(parsed, dict) and (
            parsed.keys() == _PROOF_KEYS
            or (parsed.keys() == {"v", "chain"} and parsed["v"] == 1 and isinstance(parsed["chain"], list))
        ):
            material.add(candidate)
    return material


class RevocationStore:
    """Thread-safe bounded revocation registry with fail-closed snapshot reload and no live eviction."""

    _MAX_FILE_BYTES = 16 * 1024 * 1024
    _MAX_RECORD_BYTES = 4096

    def __init__(
        self,
        path: Path | str | None = None,
        *,
        max_entries: int = 100_000,
        on_revoke: Callable[[str], None] | None = None,
    ) -> None:
        if type(max_entries) is not int or max_entries < 1:
            raise ValueError("max_entries must be a positive integer")
        self.path: Path | None = Path(path) if path is not None else None
        self._lock_path: Path | None = Path(f"{self.path}.lock") if self.path is not None else None
        self._max_entries = max_entries
        self._lock = threading.RLock()
        self._revoked: dict[str, dict[str, Any]] = {}
        self._memory_only: dict[str, dict[str, Any]] = {}
        self._last_stat: tuple[int, int, int] | None = None
        self._had_file: bool = False
        self._saturated: bool = False
        self._callbacks: list[Callable[[str], None]] = []
        if on_revoke is not None:
            self._callbacks.append(on_revoke)
        if self.path is not None and self.path.exists():
            self.reload()

    def register_callback(self, callback: Callable[[str], None]) -> None:
        with self._lock:
            self._callbacks.append(callback)

    @staticmethod
    def _dispatch_callbacks(jtis: list[str], callbacks: list[Callable[[str], None]]) -> None:
        for jti in jtis:
            for cb in callbacks:
                cb(jti)

    def _reload_if_changed_locked(self) -> list[str]:
        if self.path is None:
            return []
        try:
            exists = self.path.exists()
        except OSError as exc:
            raise DelegationError(f"cannot stat revocation store: {exc}") from None
        if not exists:
            if self._had_file:
                raise DelegationError("revocation store file is missing; failing closed")
            return []
        try:
            st = os.stat(self.path)
        except OSError as exc:
            raise DelegationError(f"cannot stat revocation store: {exc}") from None
        sig = (st.st_ino, st.st_size, st.st_mtime_ns)
        if self._last_stat == sig:
            return []
        return self._load_file_locked()

    def _read_snapshot_bytes_locked(self) -> tuple[bytes, tuple[int, int, int]]:
        assert self.path is not None
        for attempt in range(2):
            try:
                with self.path.open("rb") as stream:
                    fd_stat = os.fstat(stream.fileno())
                    if fd_stat.st_size > self._MAX_FILE_BYTES:
                        raise DelegationError("revocation store exceeds maximum allowed file size")
                    raw = stream.read(self._MAX_FILE_BYTES + 1)
                    if len(raw) > self._MAX_FILE_BYTES:
                        raise DelegationError("revocation store exceeds maximum allowed file size")
                path_stat = os.stat(self.path)
            except DelegationError:
                raise
            except OSError as exc:
                raise DelegationError(f"cannot read revocation store: {exc}") from None
            fd_sig = (fd_stat.st_ino, fd_stat.st_size, fd_stat.st_mtime_ns)
            path_sig = (path_stat.st_ino, path_stat.st_size, path_stat.st_mtime_ns)
            if fd_sig == path_sig and len(raw) == fd_stat.st_size:
                return raw, fd_sig
            if attempt == 0:
                continue
        raise DelegationError("concurrent modification during revocation store reload; failing closed")

    def _load_file_locked(self) -> list[str]:
        assert self.path is not None
        assert self._lock_path is not None
        with interprocess_file_lock(self._lock_path):
            raw, fd_sig = self._read_snapshot_bytes_locked()
        parsed_file: dict[str, dict[str, Any]] = {}
        for line_no, line in enumerate(raw.splitlines(keepends=True), 1):
            if not line.strip():
                continue
            obj = _strict_json_loads(line, max_bytes=self._MAX_RECORD_BYTES)
            if isinstance(obj, str):
                jti = _validate_jti(obj, "revocation.jti")
                rec = {"jti": jti}
            elif isinstance(obj, dict) and "jti" in obj:
                jti = _validate_jti(obj["jti"], "revocation.jti")
                rec = dict(obj)
            else:
                raise DelegationError(f"invalid revocation record at line {line_no}")
            parsed_file[jti] = rec

        merged = dict(self._revoked)
        merged.update(self._memory_only)
        merged.update(parsed_file)
        if len(merged) > self._max_entries:
            self._saturated = True
            raise DelegationRevokedError("revocation store capacity exceeded; failing closed")

        newly_revoked = [jti for jti in merged if jti not in self._revoked]
        self._revoked = merged
        self._last_stat = fd_sig
        self._had_file = True
        return newly_revoked

    def _reload_and_snapshot_locked(self, *, force: bool = False) -> tuple[list[str], list[Callable[[str], None]]]:
        if self._saturated:
            raise DelegationRevokedError("revocation store saturated; failing closed")
        if force and self.path is not None:
            if not self.path.exists():
                if self._had_file:
                    raise DelegationError("revocation store file is missing; failing closed")
                return [], list(self._callbacks)
            newly_revoked = self._load_file_locked()
        else:
            newly_revoked = self._reload_if_changed_locked()
        return newly_revoked, list(self._callbacks)

    def reload(self) -> list[str]:
        """Reload revocations from the backing JSONL file if configured."""
        with self._lock:
            if self.path is None:
                return []
            newly_revoked, callbacks = self._reload_and_snapshot_locked(force=True)
        self._dispatch_callbacks(newly_revoked, callbacks)
        return newly_revoked

    def revoke(
        self,
        jti: str,
        *,
        reason: str = "revoked",
        revoked_at: int | None = None,
    ) -> dict[str, Any]:
        """Record a token jti revocation in memory (and JSONL store if configured)."""
        clean_jti = _validate_jti(jti, "jti")
        ts = int(time.time()) if revoked_at is None else _validate_int_epoch(revoked_at, "revoked_at")
        record = {"jti": clean_jti, "revoked_at": ts, "reason": str(reason)}
        line = _canonical_json(record) + b"\n"
        if len(line) > self._MAX_RECORD_BYTES:
            raise DelegationError(f"revocation record exceeds {self._MAX_RECORD_BYTES} byte limit")
        callbacks: list[Callable[[str], None]]
        extra_revoked: list[str]
        with self._lock:
            if self._saturated:
                raise DelegationRevokedError("revocation store saturated; failing closed")
            if self.path is not None:
                assert self._lock_path is not None
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with interprocess_file_lock(self._lock_path):
                    pre_revoked = self._reload_if_changed_locked()
                    if clean_jti not in self._revoked and len(self._revoked) >= self._max_entries:
                        self._saturated = True
                        raise DelegationRevokedError("revocation store capacity exceeded; failing closed")
                    current_size = self.path.stat().st_size if self.path.exists() else 0
                    if current_size + len(line) > self._MAX_FILE_BYTES:
                        raise DelegationError("revocation store exceeds maximum allowed file size")
                    with self.path.open("ab") as stream:
                        stream.write(line)
                        stream.flush()
                        os.fsync(stream.fileno())
                    self._last_stat = None
                    post_revoked = self._load_file_locked()
                extra_revoked = list(dict.fromkeys([*pre_revoked, *post_revoked]))
            else:
                if clean_jti not in self._revoked and len(self._revoked) >= self._max_entries:
                    self._saturated = True
                    raise DelegationRevokedError("revocation store capacity exceeded; failing closed")
                self._memory_only[clean_jti] = record
                extra_revoked = [clean_jti] if clean_jti not in self._revoked else []
            self._revoked[clean_jti] = record
            if clean_jti not in extra_revoked:
                extra_revoked.append(clean_jti)
            callbacks = list(self._callbacks)
        self._dispatch_callbacks(extra_revoked, callbacks)
        return record

    def is_revoked(self, jti: str) -> bool:
        """Return True if jti has been revoked."""
        return self.first_revoked_jti((jti,)) is not None

    def first_revoked_jti(self, jtis: Iterable[str]) -> str | None:
        """Return the first revoked jti from jtis (cascading parent -> descendant check)."""
        jti_list = list(jtis)
        found: str | None = None
        with self._lock:
            newly_revoked, callbacks = self._reload_and_snapshot_locked()
            for jti in jti_list:
                if jti in self._revoked:
                    found = jti
                    break
        self._dispatch_callbacks(newly_revoked, callbacks)
        return found

    def _check_revocation_snapshot(self, jtis: tuple[str, ...]) -> None:
        """Check the loaded records without file I/O or callback dispatch."""
        with self._lock:
            if self._saturated or any(jti in self._revoked for jti in jtis):
                raise DelegationRevokedError("delegation revocation snapshot denied admission")

    def revoked_jtis(self) -> frozenset[str]:
        with self._lock:
            newly_revoked, callbacks = self._reload_and_snapshot_locked()
            result = frozenset(self._revoked.keys())
        self._dispatch_callbacks(newly_revoked, callbacks)
        return result


class MonotonicEpochClock:
    """Thread-safe nondecreasing effective epoch tracker with regression suspension."""

    def __init__(self, *, max_regression_s: float = 5.0) -> None:
        self._lock = threading.Lock()
        self._high_water: float | None = None
        self._pruned_high_water: float | None = None
        self._suspended: bool = False
        self._max_regression_s = float(max_regression_s)

    def observe(self, observed_now: float) -> tuple[float, bool]:
        """Advance high-water mark and return (effective_now, admission_allowed)."""
        with self._lock:
            if self._high_water is None or observed_now > self._high_water:
                self._high_water = observed_now
            elif (
                self._pruned_high_water is not None
                and (self._high_water - observed_now) > self._max_regression_s
            ):
                self._suspended = True
            return self._high_water, not self._suspended

    def mark_pruned(self, effective_now: float) -> None:
        with self._lock:
            if self._pruned_high_water is None or effective_now > self._pruned_high_water:
                self._pruned_high_water = effective_now

    def is_suspended(self) -> bool:
        with self._lock:
            return self._suspended

    def reset(self) -> None:
        with self._lock:
            self._high_water = None
            self._pruned_high_water = None
            self._suspended = False


_SHARED_WALL_CLOCK = MonotonicEpochClock()


def _resolve_epoch(
    raw_now: float | None,
    *,
    instance_clock: MonotonicEpochClock,
    shared_clock: MonotonicEpochClock | None = None,
) -> tuple[float, bool, MonotonicEpochClock]:
    if shared_clock is not None:
        clock = shared_clock
        observed = time.time() if raw_now is None else _validate_now_epoch(raw_now, "now")
    elif raw_now is None:
        clock = _SHARED_WALL_CLOCK
        observed = time.time()
    else:
        clock = instance_clock
        observed = _validate_now_epoch(raw_now, "now")
    effective_now, allowed = clock.observe(observed)
    return effective_now, allowed, clock


class ProofReplayCache:
    """Thread-safe heap-indexed replay cache partitioned per holder with fail-closed capacity."""

    def __init__(
        self,
        *,
        max_entries: int = 65_536,
        max_entries_per_holder: int | None = None,
        epoch_clock: MonotonicEpochClock | None = None,
    ) -> None:
        if type(max_entries) is not int or max_entries < 1:
            raise ValueError("max_entries must be a positive integer")
        if max_entries_per_holder is not None and (
            type(max_entries_per_holder) is not int or max_entries_per_holder < 1
        ):
            raise ValueError("max_entries_per_holder must be a positive integer")
        self._max_entries = max_entries
        if max_entries_per_holder is not None:
            self._max_per_holder = min(max_entries_per_holder, max_entries)
        elif max_entries >= 4:
            self._max_per_holder = min(1024, max(1, max_entries // 2))
        else:
            self._max_per_holder = max_entries
        self._lock = threading.Lock()
        self._buckets: dict[str, set[str]] = {}
        self._heap: list[tuple[float, str, str]] = []
        self._total: int = 0
        self._epoch_clock = epoch_clock
        self._instance_clock = MonotonicEpochClock()

    def _prune_expired_locked(self, now: float) -> bool:
        pruned = False
        while self._heap and self._heap[0][0] <= now:
            _, holder_key, nonce_key = heapq.heappop(self._heap)
            bucket = self._buckets.get(holder_key)
            if bucket is not None and nonce_key in bucket:
                bucket.remove(nonce_key)
                self._total -= 1
                pruned = True
                if not bucket:
                    del self._buckets[holder_key]
        return pruned

    def check_and_record(
        self,
        key: str,
        expires_at: float,
        *,
        now: float | None = None,
        holder_key: str | None = None,
    ) -> bool:
        """Return True if key is fresh and recorded; False if replayed, suspended, or saturated."""
        if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
            raise DelegationError("expires_at must be a finite epoch number")
        if isinstance(expires_at, int):
            if expires_at < MIN_EPOCH_S or expires_at > MAX_EPOCH_S * 2:
                raise DelegationError("expires_at epoch timestamp out of allowed bounds")
            exp_val = float(expires_at)
        else:
            if not math.isfinite(expires_at) or expires_at < MIN_EPOCH_S or expires_at > MAX_EPOCH_S * 2:
                raise DelegationError("expires_at epoch timestamp out of allowed bounds")
            exp_val = float(expires_at)

        eff_now, allowed, clock = _resolve_epoch(
            now, instance_clock=self._instance_clock, shared_clock=self._epoch_clock
        )
        eff_holder = holder_key if holder_key is not None else (key.split(":", 1)[0] if ":" in key else "_default")
        with self._lock:
            if self._prune_expired_locked(eff_now):
                clock.mark_pruned(eff_now)
                _, allowed = clock.observe(eff_now)
            if not allowed:
                return False
            bucket = self._buckets.get(eff_holder)
            if bucket is not None and key in bucket:
                return False
            if bucket is not None and len(bucket) >= self._max_per_holder:
                return False
            if self._total >= self._max_entries:
                return False
            if bucket is None:
                bucket = set()
                self._buckets[eff_holder] = bucket
            bucket.add(key)
            heapq.heappush(self._heap, (exp_val, eff_holder, key))
            self._total += 1
            return True


def verify_delegation_chain(
    chain_or_header: str | Sequence[Mapping[str, Any]],
    *,
    root_public_key: Ed25519PublicKey,
    audience: str,
    revocation_store: RevocationStore | None = None,
    now: float | None = None,
    max_depth: int = MAX_DELEGATION_DEPTH,
    root_key_validated: bool = False,
) -> VerifiedDelegation:
    """Verify an ordered delegator-bound Ed25519 delegation chain fail-closed."""
    if not isinstance(root_public_key, Ed25519PublicKey):
        raise DelegationError("root_public_key must be Ed25519PublicKey")
    if not root_key_validated:
        validate_ed25519_public_key_bytes(root_public_key.public_bytes_raw())
    expected_aud = canonicalize_audience(audience)
    if type(max_depth) is not int or max_depth < 1 or max_depth > MAX_DELEGATION_DEPTH:
        raise DelegationScopeError(f"max_depth must be between 1 and {MAX_DELEGATION_DEPTH}")
    if now is None:
        current_now, allowed = _SHARED_WALL_CLOCK.observe(time.time())
        if not allowed:
            raise DelegationExpiredError("system clock regression detected after state pruning; failing closed")
    else:
        current_now = _validate_now_epoch(now, "now")

    if isinstance(chain_or_header, str):
        chain = decode_chain(chain_or_header)
    elif isinstance(chain_or_header, Sequence) and not isinstance(chain_or_header, (bytes, bytearray)):
        if not chain_or_header:
            raise DelegationError("delegation chain cannot be empty")
        chain = [dict(tok) if isinstance(tok, Mapping) else tok for tok in chain_or_header]  # type: ignore[misc]
        if len(_canonical_json({"v": 1, "chain": chain})) > MAX_CHAIN_BYTES:
            raise DelegationError("delegation chain exceeds maximum byte cap")
    else:
        raise DelegationError("delegation chain must be a base64url envelope or sequence of tokens")

    if len(chain) > max_depth:
        raise DelegationScopeError(f"delegation depth {len(chain)} exceeds maximum depth {max_depth}")

    seen_jtis: set[str] = set()
    seen_client_ids: set[str] = set()
    client_ids: list[str] = []
    jtis: list[str] = []
    hop_limits: list[tuple[str, int | None, int]] = []
    root_exp: int | None = None

    prev_claims: dict[str, Any] | None = None
    prev_pub: Ed25519PublicKey = root_public_key
    prev_par_hash: str | None = None
    prev_scope: DelegationScope | None = None
    prev_aud: frozenset[str] | None = None
    prev_taint: DelegationTaint | None = None

    leaf_claims: dict[str, Any] | None = None
    leaf_scope: DelegationScope | None = None
    leaf_aud: frozenset[str] | None = None
    leaf_taint: DelegationTaint | None = None
    leaf_pub: Ed25519PublicKey | None = None

    for idx, token in enumerate(chain):
        is_root = idx == 0
        claims, sig_bytes = _split_token(token, is_root=is_root)

        if type(claims["v"]) is not int or claims["v"] != 1:
            raise DelegationError("unsupported delegation token version")
        if claims["del_bind"] != "delegator":
            raise DelegationError("del_bind must equal 'delegator' on every hop")

        _validate_nonempty_id(claims["sub"], "sub")
        _validate_nonempty_id(claims["iss"], "iss")
        client_id = _validate_nonempty_id(claims["client_id"], "client_id")
        if client_id in seen_client_ids:
            raise DelegationScopeError("duplicate client_id / delegation cycle detected")
        seen_client_ids.add(client_id)

        jti = _validate_jti(claims["jti"], "jti")
        if jti in seen_jtis:
            raise DelegationError("duplicate jti within delegation chain")
        seen_jtis.add(jti)

        exp_val = _validate_int_epoch(claims["exp"], "exp")
        if "nbf" in claims:
            nbf_val = _validate_int_epoch(claims["nbf"], "nbf")
            if current_now < nbf_val:
                raise DelegationExpiredError("delegation token is not yet valid (nbf)")
        if current_now >= exp_val:
            raise DelegationExpiredError("delegation token is expired")

        aud_set, _ = _parse_audience_claim(claims["aud"])
        hop_pub = cnf_to_public_key(claims["cnf"], validate_point=False)
        scope = _validate_scope(claims["scope"])
        taint = _validate_taint(claims["taint"])

        signing_input = _signing_input(claims)
        try:
            prev_pub.verify(sig_bytes, signing_input)
        except InvalidSignature:
            raise DelegationError(f"delegation signature verification failed at hop {idx}") from None

        validate_ed25519_public_key_bytes(hop_pub.public_bytes_raw())

        if not is_root:
            assert prev_claims is not None
            assert prev_par_hash is not None
            assert prev_scope is not None
            assert prev_aud is not None
            assert prev_taint is not None
            par_hash = claims["par_hash"]
            if not isinstance(par_hash, str) or not _HEX64_RE.fullmatch(par_hash):
                raise DelegationError("invalid par_hash format")
            if not hmac.compare_digest(par_hash.encode("utf-8"), prev_par_hash.encode("utf-8")):
                raise DelegationError(f"par_hash mismatch at hop {idx}")
            _validate_attenuation(
                prev_claims,
                prev_scope,
                prev_aud,
                prev_taint,
                claims,
                scope,
                aud_set,
                taint,
            )

        if root_exp is None:
            root_exp = exp_val
        hop_digest = compute_parent_hash(claims, sig_bytes)
        client_ids.append(client_id)
        jtis.append(jti)
        hop_limits.append((hop_digest, scope.max_calls, exp_val))
        prev_claims = claims
        prev_pub = hop_pub
        prev_par_hash = hop_digest
        prev_scope = scope
        prev_aud = aud_set
        prev_taint = taint

        leaf_claims = claims
        leaf_scope = scope
        leaf_aud = aud_set
        leaf_taint = taint
        leaf_pub = hop_pub

    assert leaf_claims is not None and leaf_scope is not None and leaf_aud is not None
    assert leaf_taint is not None and leaf_pub is not None and root_exp is not None
    assert prev_par_hash is not None

    if expected_aud not in leaf_aud:
        raise DelegationScopeError("delegation audience does not match gateway canonical audience")

    if revocation_store is not None:
        revoked_jti = revocation_store.first_revoked_jti(jtis)
        if revoked_jti is not None:
            raise DelegationRevokedError(f"delegation chain revoked at jti {revoked_jti}")

    return VerifiedDelegation(
        sub=leaf_claims["sub"],
        acting_agent=leaf_claims["client_id"],
        chain=tuple(client_ids),
        jtis=tuple(jtis),
        depth=len(chain),
        root_jti=jtis[0],
        leaf_jti=jtis[-1],
        audience=leaf_aud,
        leaf_cnf=leaf_pub,
        leaf_cnf_jwk=dict(leaf_claims["cnf"]),
        allowed_tools=leaf_scope.allowed_tools,
        allowed_domains=leaf_scope.allowed_domains,
        allowed_path_prefixes=leaf_scope.allowed_path_prefixes,
        max_calls=leaf_scope.max_calls,
        expires_at=int(leaf_claims["exp"]),
        taint=leaf_taint,
        root_exp=root_exp,
        leaf_digest=prev_par_hash,
        hop_limits=tuple(hop_limits),
    )


def sign_holder_proof(
    private_key: Ed25519PrivateKey,
    *,
    method: str,
    aud: str,
    leaf_jti: str,
    leaf_digest: str,
    body_sha256: str,
    jti: str | None = None,
    iat: int | None = None,
) -> str:
    """Create a compact DPoP-style holder proof-of-possession header signed by DT_n.cnf."""
    if not isinstance(private_key, Ed25519PrivateKey):
        raise DelegationProofError("holder private key must be Ed25519PrivateKey")
    htm = _validate_nonempty_id(method, "method", max_len=32).upper()
    canon_aud = canonicalize_audience(aud)
    dt_jti = _validate_jti(leaf_jti, "leaf_jti")
    dt_hash = leaf_digest.lower() if isinstance(leaf_digest, str) else ""
    if not _HEX64_RE.fullmatch(dt_hash):
        raise DelegationProofError("leaf_digest must be a 64-char hex SHA-256 digest")
    digest = body_sha256.lower() if isinstance(body_sha256, str) else ""
    if not _HEX64_RE.fullmatch(digest):
        raise DelegationProofError("body_sha256 must be a 64-char hex SHA-256 digest")
    proof_jti = _validate_jti(jti or secrets.token_urlsafe(16), "jti")
    iat_val = int(time.time()) if iat is None else _validate_int_epoch(iat, "iat")

    claims = {
        "jti": proof_jti,
        "htm": htm,
        "aud": canon_aud,
        "dt_jti": dt_jti,
        "dt_hash": dt_hash,
        "iat": iat_val,
        "body_sha256": digest,
    }
    sig = private_key.sign(_PROOF_DOMAIN + _canonical_json(claims))
    raw = _canonical_json({**claims, "sig": _b64url_encode(sig)})
    return _b64url_encode(raw)


def verify_holder_proof(
    proof_header: str,
    leaf_cnf: Ed25519PublicKey | Mapping[str, Any],
    *,
    method: str,
    aud: str,
    leaf_jti: str,
    leaf_digest: str,
    body_sha256: str,
    now: float | None = None,
    max_skew_s: float = PROOF_MAX_SKEW_S,
    replay_cache: ProofReplayCache | None = None,
    cnf_validated: bool = False,
) -> dict[str, Any]:
    """Verify a DPoP-style holder proof-of-possession header bound to DT_n.cnf and signed leaf digest."""
    if not isinstance(proof_header, str) or not proof_header or len(proof_header) > MAX_PROOF_CHARS:
        raise DelegationProofError("holder proof header missing or exceeds size limit")
    if isinstance(leaf_cnf, Ed25519PublicKey):
        pub_key = leaf_cnf
    else:
        pub_key = cnf_to_public_key(leaf_cnf, validate_point=False)

    if isinstance(max_skew_s, bool) or not isinstance(max_skew_s, (int, float)):
        raise DelegationProofError("max_skew_s must be finite and non-negative")
    if isinstance(max_skew_s, int):
        if max_skew_s < 0 or max_skew_s > MAX_EPOCH_S:
            raise DelegationProofError("max_skew_s must be finite and non-negative")
        skew_val = float(max_skew_s)
    else:
        if not math.isfinite(max_skew_s) or max_skew_s < 0 or max_skew_s > MAX_EPOCH_S:
            raise DelegationProofError("max_skew_s must be finite and non-negative")
        skew_val = float(max_skew_s)

    if now is None:
        current_now, allowed = _SHARED_WALL_CLOCK.observe(time.time())
        if not allowed:
            raise DelegationExpiredError("system clock regression detected after state pruning; failing closed")
    else:
        current_now = _validate_now_epoch(now, "now")
    expected_htm = _validate_nonempty_id(method, "method", max_len=32).upper()
    expected_aud = canonicalize_audience(aud)
    expected_dt_jti = _validate_jti(leaf_jti, "leaf_jti")
    expected_dt_hash = leaf_digest.lower() if isinstance(leaf_digest, str) else ""
    if not _HEX64_RE.fullmatch(expected_dt_hash):
        raise DelegationProofError("expected leaf_digest must be 64-char hex")
    expected_digest = body_sha256.lower() if isinstance(body_sha256, str) else ""
    if not _HEX64_RE.fullmatch(expected_digest):
        raise DelegationProofError("expected body_sha256 must be 64-char hex")

    raw = _b64url_decode(proof_header, max_bytes=MAX_PROOF_BYTES, label="holder proof")
    parsed = _strict_json_loads(raw, max_bytes=MAX_PROOF_BYTES)
    if not isinstance(parsed, dict) or set(parsed.keys()) != _PROOF_KEYS:
        raise DelegationProofError("holder proof missing required fields or contains unexpected keys")

    sig_bytes = _b64url_decode(parsed["sig"], max_bytes=64, label="proof.sig")
    if len(sig_bytes) != 64:
        raise DelegationProofError("holder proof signature must be 64 bytes")

    proof_jti = _validate_jti(parsed["jti"], "proof.jti")
    htm = _validate_nonempty_id(parsed["htm"], "proof.htm", max_len=32).upper()
    proof_aud = canonicalize_audience(parsed["aud"])
    dt_jti = _validate_jti(parsed["dt_jti"], "proof.dt_jti")
    dt_hash = parsed["dt_hash"].lower() if isinstance(parsed["dt_hash"], str) else ""
    if not _HEX64_RE.fullmatch(dt_hash):
        raise DelegationProofError("proof.dt_hash must be 64-char hex")
    iat_val = _validate_int_epoch(parsed["iat"], "proof.iat")
    digest = parsed["body_sha256"].lower() if isinstance(parsed["body_sha256"], str) else ""
    if not _HEX64_RE.fullmatch(digest):
        raise DelegationProofError("proof.body_sha256 must be 64-char hex")

    if htm != expected_htm:
        raise DelegationProofError("holder proof HTTP method mismatch")
    if proof_aud != expected_aud:
        raise DelegationProofError("holder proof audience mismatch")
    if not hmac.compare_digest(dt_jti.encode("utf-8"), expected_dt_jti.encode("utf-8")):
        raise DelegationProofError("holder proof dt_jti mismatch")
    if not hmac.compare_digest(dt_hash.encode("utf-8"), expected_dt_hash.encode("utf-8")):
        raise DelegationProofError("holder proof dt_hash mismatch")
    if not hmac.compare_digest(digest.encode("utf-8"), expected_digest.encode("utf-8")):
        raise DelegationProofError("holder proof body_sha256 mismatch")
    if abs(current_now - iat_val) > skew_val:
        raise DelegationExpiredError("holder proof iat outside allowed clock skew")

    claims = {k: v for k, v in parsed.items() if k != "sig"}
    try:
        pub_key.verify(sig_bytes, _PROOF_DOMAIN + _canonical_json(claims))
    except InvalidSignature:
        raise DelegationProofError("holder proof signature verification failed") from None

    if not cnf_validated:
        validate_ed25519_public_key_bytes(pub_key.public_bytes_raw())

    if replay_cache is not None:
        holder_key = ed25519_key_id(pub_key)
        cache_key = f"{expected_dt_hash}:{proof_jti}"
        if not replay_cache.check_and_record(
            cache_key,
            iat_val + skew_val + 1.0,
            now=None if now is None else current_now,
            holder_key=holder_key,
        ):
            raise DelegationProofError("holder proof replay detected")

    return claims


@dataclass
class _RootTaintEntry:
    root_exp: int
    tainted: bool = False
    sensitive_read_seen: bool = False
    taint_tool_name: str | None = None
    fingerprints: set[str] = field(default_factory=set)


class RootChainTaintLedger:
    """Thread-safe bounded taint latch keyed by root_jti that prunes only expired roots."""

    def __init__(
        self,
        *,
        max_roots: int = 10_000,
        max_fingerprints_per_root: int = 4096,
        epoch_clock: MonotonicEpochClock | None = None,
    ) -> None:
        self._max_roots = max(1, int(max_roots))
        self._max_fps = max(1, int(max_fingerprints_per_root))
        self._lock = threading.Lock()
        self._entries: dict[str, _RootTaintEntry] = {}
        self._epoch_clock = epoch_clock
        self._instance_clock = MonotonicEpochClock()

    def _prune_expired_locked(self, now: float) -> bool:
        expired = [rj for rj, entry in self._entries.items() if entry.root_exp <= now]
        for rj in expired:
            del self._entries[rj]
        return bool(expired)

    def reserve_root(self, root_jti: str, root_exp: int, *, now: float | None = None) -> bool:
        """Atomically reserve a root slot after pruning expired entries; fail closed if full."""
        if not root_jti:
            return False
        eff_now, allowed, clock = _resolve_epoch(
            now, instance_clock=self._instance_clock, shared_clock=self._epoch_clock
        )
        eff_exp = int(root_exp)
        with self._lock:
            if self._prune_expired_locked(eff_now):
                clock.mark_pruned(eff_now)
                _, allowed = clock.observe(eff_now)
            if not allowed:
                return False
            entry = self._entries.get(root_jti)
            if entry is not None:
                if eff_exp > entry.root_exp:
                    entry.root_exp = eff_exp
                return True
            if len(self._entries) >= self._max_roots:
                return False
            self._entries[root_jti] = _RootTaintEntry(root_exp=eff_exp)
            return True

    def can_admit(self, root_jti: str, root_exp: int, *, now: float | None = None) -> bool:
        """Return True if root_jti is already tracked or ledger has room after pruning expired roots."""
        if not root_jti:
            return False
        eff_now, allowed, clock = _resolve_epoch(
            now, instance_clock=self._instance_clock, shared_clock=self._epoch_clock
        )
        with self._lock:
            if self._prune_expired_locked(eff_now):
                clock.mark_pruned(eff_now)
                _, allowed = clock.observe(eff_now)
            if not allowed:
                return False
            if root_jti in self._entries:
                return True
            return len(self._entries) < self._max_roots

    def record_taint(
        self,
        root_jti: str,
        *,
        root_exp: int | None = None,
        tainted: bool = False,
        sensitive_read_seen: bool = False,
        taint_tool_name: str | None = None,
        fingerprints: Iterable[str] = (),
        now: float | None = None,
    ) -> bool:
        """Record taint for root_jti; never evicts live entries and returns False at capacity."""
        if not root_jti:
            return False
        eff_now, allowed, clock = _resolve_epoch(
            now, instance_clock=self._instance_clock, shared_clock=self._epoch_clock
        )
        eff_exp = int(root_exp) if root_exp is not None else int(eff_now) + 3600
        with self._lock:
            if self._prune_expired_locked(eff_now):
                clock.mark_pruned(eff_now)
                _, allowed = clock.observe(eff_now)
            if not allowed:
                return False
            entry = self._entries.get(root_jti)
            if entry is None:
                if len(self._entries) >= self._max_roots:
                    return False
                entry = _RootTaintEntry(root_exp=eff_exp)
                self._entries[root_jti] = entry
            elif root_exp is not None and eff_exp > entry.root_exp:
                entry.root_exp = eff_exp

            if tainted:
                entry.tainted = True
            if sensitive_read_seen:
                entry.sensitive_read_seen = True
            if taint_tool_name and entry.taint_tool_name is None:
                entry.taint_tool_name = taint_tool_name
            for fp in fingerprints:
                if len(entry.fingerprints) >= self._max_fps:
                    break
                if fp:
                    entry.fingerprints.add(fp)
            return True

    def snapshot(self, root_jti: str, *, now: float | None = None) -> tuple[bool, bool, str | None, frozenset[str]]:
        if not root_jti:
            return False, False, None, frozenset()
        eff_now, _, clock = _resolve_epoch(
            now, instance_clock=self._instance_clock, shared_clock=self._epoch_clock
        )
        with self._lock:
            if self._prune_expired_locked(eff_now):
                clock.mark_pruned(eff_now)
            entry = self._entries.get(root_jti)
            if entry is None:
                return False, False, None, frozenset()
            return (
                entry.tainted,
                entry.sensitive_read_seen,
                entry.taint_tool_name,
                frozenset(entry.fingerprints),
            )


class DelegationBudgetTracker:
    """Thread-safe atomic chain call counter pruning only expired tokens and failing closed at capacity."""

    def __init__(
        self,
        *,
        max_tokens: int = 20_000,
        epoch_clock: MonotonicEpochClock | None = None,
    ) -> None:
        if type(max_tokens) is not int or max_tokens < 1:
            raise ValueError("max_tokens must be a positive integer")
        self._max_tokens = max_tokens
        self._lock = threading.Lock()
        self._counts: dict[str, tuple[int, int]] = {}
        self._epoch_clock = epoch_clock
        self._instance_clock = MonotonicEpochClock()

    def _prune_expired_locked(self, now: float) -> bool:
        expired = [jti for jti, (_, exp) in self._counts.items() if exp <= now]
        for jti in expired:
            del self._counts[jti]
        return bool(expired)

    def check_and_consume_chain(
        self,
        hop_limits: Sequence[tuple[str, int | None, int]],
        *,
        now: float | None = None,
        handoff: Callable[[], None] | None = None,
    ) -> bool:
        """Check every capped hop and debit after an optional synchronous handoff succeeds."""
        capped = [(jti, mc, exp) for jti, mc, exp in hop_limits if mc is not None]
        if not capped:
            if handoff is not None:
                handoff()
            return True
        eff_now, allowed, clock = _resolve_epoch(
            now, instance_clock=self._instance_clock, shared_clock=self._epoch_clock
        )
        with self._lock:
            if self._prune_expired_locked(eff_now):
                clock.mark_pruned(eff_now)
                _, allowed = clock.observe(eff_now)
            if not allowed:
                return False
            new_needed = 0
            for jti, max_calls, exp in capped:
                if exp <= eff_now:
                    return False
                entry = self._counts.get(jti)
                used = entry[0] if entry is not None else 0
                if used >= max_calls:
                    return False
                if entry is None:
                    new_needed += 1
            if len(self._counts) + new_needed > self._max_tokens:
                return False
            if handoff is not None:
                handoff()
            for key_digest, _, _exp in capped:
                entry = self._counts.get(key_digest)
                used, existing_exp = entry if entry is not None else (0, _exp)
                self._counts[key_digest] = (used + 1, existing_exp)
            return True

    def check_and_consume(
        self,
        leaf_jti: str,
        max_calls: int | None,
        *,
        exp: int | None = None,
        now: float | None = None,
    ) -> bool:
        """Single-token helper delegating to check_and_consume_chain."""
        if max_calls is None:
            return True
        eff_now, _, _ = _resolve_epoch(
            now, instance_clock=self._instance_clock, shared_clock=self._epoch_clock
        )
        eff_exp = exp if exp is not None else int(eff_now) + 3600
        return self.check_and_consume_chain([(leaf_jti, max_calls, eff_exp)], now=now)


@dataclass
class _BarrierWaiterEntry:
    loop: asyncio.AbstractEventLoop
    cond: asyncio.Condition
    waiters: int = 0


class RootIngressBarrier:
    """Async per-root_jti barrier synchronizing outbound calls behind in-flight ingress classification."""

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._in_flight: dict[str, int] = {}
        self._waiters: dict[tuple[int, str], _BarrierWaiterEntry] = {}

    def begin_ingress(self, root_jti: str) -> None:
        if not root_jti:
            return
        with self._guard:
            self._in_flight[root_jti] = self._in_flight.get(root_jti, 0) + 1

    @staticmethod
    def _schedule_notify(loop: asyncio.AbstractEventLoop, cond: asyncio.Condition) -> None:
        def _create_wake_task() -> None:
            async def _wake() -> None:
                async with cond:
                    cond.notify_all()

            if not loop.is_closed():
                loop.create_task(_wake())

        try:
            if not loop.is_closed():
                loop.call_soon_threadsafe(_create_wake_task)
        except RuntimeError:
            pass

    async def end_ingress(self, root_jti: str) -> None:
        if not root_jti:
            return
        current_loop = asyncio.get_running_loop()
        to_notify: list[tuple[asyncio.AbstractEventLoop, asyncio.Condition]] = []
        with self._guard:
            cur = self._in_flight.get(root_jti, 0)
            if cur <= 1:
                self._in_flight.pop(root_jti, None)
            else:
                self._in_flight[root_jti] = cur - 1
            for (_, rj), entry in list(self._waiters.items()):
                if rj == root_jti:
                    to_notify.append((entry.loop, entry.cond))
        for loop, cond in to_notify:
            if loop is current_loop:
                try:
                    async with cond:
                        cond.notify_all()
                except RuntimeError:
                    pass
            else:
                self._schedule_notify(loop, cond)

    def end_ingress_sync(self, root_jti: str) -> None:
        """Synchronously release an in-flight ingress count and wake any async waiters."""
        if not root_jti:
            return
        to_notify: list[tuple[asyncio.AbstractEventLoop, asyncio.Condition]] = []
        with self._guard:
            cur = self._in_flight.get(root_jti, 0)
            if cur <= 1:
                self._in_flight.pop(root_jti, None)
            else:
                self._in_flight[root_jti] = cur - 1
            for (_, rj), entry in list(self._waiters.items()):
                if rj == root_jti:
                    to_notify.append((entry.loop, entry.cond))
        for loop, cond in to_notify:
            self._schedule_notify(loop, cond)

    def active_count(self, root_jti: str) -> int:
        with self._guard:
            return self._in_flight.get(root_jti, 0)

    async def wait_for_ingress(self, root_jti: str, *, timeout: float | None = None) -> None:
        if not root_jti:
            return
        loop = asyncio.get_running_loop()
        key = (id(loop), root_jti)
        with self._guard:
            if self._in_flight.get(root_jti, 0) == 0:
                return
            entry = self._waiters.get(key)
            if entry is None or entry.loop is not loop:
                entry = _BarrierWaiterEntry(loop=loop, cond=asyncio.Condition(), waiters=0)
                self._waiters[key] = entry
            entry.waiters += 1
            cond = entry.cond

        deadline = None if timeout is None else (time.monotonic() + max(0.0, timeout))
        try:
            async with cond:
                while self.active_count(root_jti) > 0:
                    if deadline is None:
                        await cond.wait()
                    else:
                        rem = deadline - time.monotonic()
                        if rem <= 0:
                            raise TimeoutError("Timed out waiting for in-flight root ingress classification")
                        await asyncio.wait_for(cond.wait(), timeout=rem)
        finally:
            with self._guard:
                cur_entry = self._waiters.get(key)
                if cur_entry is entry:
                    entry.waiters -= 1
                    if entry.waiters <= 0:
                        self._waiters.pop(key, None)


def canonicalize_stdio_proof_payload(
    payload: Mapping[str, Any],
    *,
    method: str | None = None,
) -> dict[str, Any]:
    """Return a copy of ``payload`` with ``_meta['io.mora/delegationProof']`` stripped and ``method`` bound."""
    cleaned_params = copy.deepcopy(dict(payload))
    meta = cleaned_params.get("_meta")
    if isinstance(meta, Mapping):
        clean_meta = {k: v for k, v in meta.items() if k != "io.mora/delegationProof"}
        if clean_meta:
            cleaned_params["_meta"] = clean_meta
        else:
            cleaned_params.pop("_meta", None)
    if method is not None:
        if not isinstance(method, str) or not method:
            raise ValueError("stdio proof method must be a non-empty string")
        return {"method": method, "params": cleaned_params}
    return cleaned_params


def compute_stdio_body_sha256(
    payload: Mapping[str, Any],
    *,
    method: str | None = None,
) -> str:
    """Compute canonical SHA-256 hex digest over a proof-stripped stdio request envelope."""
    cleaned = canonicalize_stdio_proof_payload(payload, method=method)
    canonical = json.dumps(cleaned, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
