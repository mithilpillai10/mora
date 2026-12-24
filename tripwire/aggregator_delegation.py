"""Trust and bounded delegation state shared by internal aggregate workflows."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from threading import RLock
from time import time
from types import MappingProxyType
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from tripwire.aggregator_config import HttpUpstreamConfig, StdioUpstreamConfig, UpstreamServerConfig
from tripwire.aggregator_stdio import CatalogRouteError
from tripwire.aggregator_transport import _PreparedCall
from tripwire.delegation import (
    MAX_ENVELOPE_CHARS,
    MAX_PROOF_CHARS,
    PROOF_MAX_SKEW_S,
    DelegationBudgetTracker,
    DelegationError,
    DelegationExpiredError,
    DelegationRevokedError,
    MonotonicEpochClock,
    ProofReplayCache,
    RevocationStore,
    RootChainTaintLedger,
    RootIngressBarrier,
    VerifiedDelegation,
    _validate_now_epoch,
    canonicalize_audience,
    compute_stdio_body_sha256,
    verify_delegation_chain,
    verify_holder_proof,
)
from tripwire.engine import AggregateRootHistory
from tripwire.tool_identity import ToolIdentity


@dataclass(frozen=True, slots=True, repr=False)
class AggregateDelegation:
    """Untrusted encoded chain and holder proof received with an internal call."""

    chain: str
    proof: str

    def _check_envelope(self) -> None:
        if (
            type(self.chain) is not str or not 0 < len(self.chain) <= MAX_ENVELOPE_CHARS
            or type(self.proof) is not str or not 0 < len(self.proof) <= MAX_PROOF_CHARS
        ):
            raise AggregateDelegationDenied("aggregate delegation envelope rejected")


@dataclass(frozen=True, slots=True)
class AggregatePrincipal:
    """Subject and acting agent established by the trusted workflow owner."""

    subject: str
    acting_agent: str

    def __post_init__(self) -> None:
        if any(type(value) is not str or not 0 < len(value) <= 256 for value in (self.subject, self.acting_agent)):
            raise ValueError("invalid aggregate principal")


class AggregateDelegationDenied(CatalogRouteError):
    """A static, audit-safe aggregate admission or dispatch decision."""


@dataclass
class _RootState:
    expires_at: int
    history: AggregateRootHistory = field(default_factory=AggregateRootHistory)
    ingress_version: int = 0


@dataclass(frozen=True)
class _VerifiedCall:
    delegation: VerifiedDelegation
    proof_expires_at: float

    @property
    def root(self) -> str:
        # The signed root digest fixes ownership, limits and expiry even if an
        # issuer reuses a jti. The revocation store still checks all original jtis.
        return self.delegation.hop_limits[0][0]


def _request_digest(
    prepared: _PreparedCall, frozen: bytes, authorization_context: UUID,
    principal: AggregatePrincipal, destination: str,
) -> str:
    identity = prepared.route.identity
    return compute_stdio_body_sha256({
        "authorization_context": str(authorization_context),
        "subject": principal.subject,
        "acting_agent": principal.acting_agent,
        "destination": destination,
        "server_id": identity.server_id,
        "virtual_name": identity.virtual_name,
        "native_name": identity.native_name,
        "generation": prepared.snapshot.generation,
        "binding": str(prepared.route.binding.runtime_id),
        "connection": str(prepared.connection_id),
        "fingerprint": prepared.route.fingerprint,
        "arguments_json": frozen.decode("ascii"),
    }, method="tools/call")


class AggregateDelegationAuthority:
    """One trusted verifier and state owner per internal gateway trust domain.

    Pass the same instance to every authorized workflow. The destination map is
    keyed by complete operator-approved configurations and is independent of
    discovery metadata, connection incarnations and workflow lifetimes.
    """

    def __init__(
        self, *, gateway_audience: str, destinations: Mapping[UpstreamServerConfig, str],
        root_public_key: Ed25519PublicKey, revocations: RevocationStore,
        clock: Callable[[], float] = time, max_roots: int = 256,
    ) -> None:
        if not isinstance(root_public_key, Ed25519PublicKey) or not isinstance(revocations, RevocationStore):
            raise ValueError("aggregate delegation requires a trusted key and revocation store")
        if type(max_roots) is not int or not 1 <= max_roots <= 256:
            raise ValueError("invalid aggregate delegation root capacity")
        self._audience = canonicalize_audience(gateway_audience)
        canonical = {}
        for config, audience in destinations.items():
            if type(config) not in (HttpUpstreamConfig, StdioUpstreamConfig):
                raise ValueError("invalid aggregate delegation destination")
            canonical[config] = canonicalize_audience(audience)
        if not canonical or len(set(canonical.values()) | {self._audience}) != len(canonical) + 1:
            raise ValueError("aggregate delegation authorities must be distinct")
        self._destinations = MappingProxyType(canonical)
        self._root_key = root_public_key
        self._revocations = revocations
        self._clock = clock
        self._epoch = MonotonicEpochClock()
        self._lock = RLock()
        self._replay = ProofReplayCache(epoch_clock=self._epoch)
        self._budget = DelegationBudgetTracker(epoch_clock=self._epoch)
        self._taint = RootChainTaintLedger(max_roots=max_roots, epoch_clock=self._epoch)
        self._ingress = RootIngressBarrier()
        self._max_roots = max_roots
        self._roots: dict[str, _RootState] = {}
        self._gateway_credentials: frozenset[str] = frozenset()
        self._upstream_credentials: dict[UpstreamServerConfig, frozenset[str]] = {}

    @property
    def gateway_audience(self) -> str:
        return self._audience

    def _credentials(self) -> frozenset[str]:
        with self._lock:
            return self._gateway_credentials.union(*self._upstream_credentials.values())

    def _protect_credentials(
        self, credentials: frozenset[str], config: UpstreamServerConfig | None = None,
    ) -> None:
        with self._lock:
            if config is None:
                other = frozenset().union(*self._upstream_credentials.values())
            else:
                other = self._gateway_credentials.union(*(
                    values for owner, values in self._upstream_credentials.items() if owner != config
                ))
            if credentials & other:
                raise ValueError("aggregate credentials overlap another authority")
            known = self._credentials() | credentials
            if len(known) > 2048 or sum(map(len, known)) > 2 * 1024 * 1024:
                raise ValueError("aggregate delegation credential capacity exceeded")
            if config is None:
                self._gateway_credentials |= credentials
            elif credentials:
                self._upstream_credentials[config] = (
                    self._upstream_credentials.get(config, frozenset()) | credentials
                )

    def _destination(self, config: UpstreamServerConfig) -> str:
        destination = self._destinations.get(config)
        if destination is None:
            raise AggregateDelegationDenied("aggregate delegation identity or scope denied")
        return destination

    def _now(self) -> float:
        now, allowed = self._epoch.observe(_validate_now_epoch(self._clock()))
        if not allowed:
            raise AggregateDelegationDenied("aggregate delegation inactive")
        return now

    def _verify(self, envelope: AggregateDelegation, digest: str, max_depth: int) -> _VerifiedCall:
        now = self._now()
        try:
            delegation = verify_delegation_chain(
                envelope.chain, root_public_key=self._root_key, audience=self._audience,
                revocation_store=self._revocations, max_depth=max_depth, now=now,
            )
        except (DelegationExpiredError, DelegationRevokedError):
            raise AggregateDelegationDenied("aggregate delegation inactive") from None
        except DelegationError:
            raise AggregateDelegationDenied("aggregate delegation chain rejected") from None
        try:
            proof = verify_holder_proof(
                envelope.proof, delegation.leaf_cnf, method="POST", aud=self._audience,
                leaf_jti=delegation.leaf_jti, leaf_digest=delegation.leaf_digest,
                body_sha256=digest, now=now, replay_cache=self._replay, cnf_validated=True,
            )
        except DelegationError:
            raise AggregateDelegationDenied("aggregate delegation proof rejected") from None
        return _VerifiedCall(delegation, proof["iat"] + PROOF_MAX_SKEW_S)

    @staticmethod
    def _check_scope(
        verified: _VerifiedCall, principal: AggregatePrincipal, destination: str, identity: ToolIdentity,
    ) -> None:
        delegation = verified.delegation
        if (
            principal.subject != delegation.sub or principal.acting_agent != delegation.acting_agent
            or destination not in delegation.audience or identity.virtual_name not in delegation.allowed_tools
        ):
            raise AggregateDelegationDenied("aggregate delegation identity or scope denied")

    def _active(self, verified: _VerifiedCall) -> float:
        self._refresh_revocations(verified)
        return self._check_deadline(verified)

    def _refresh_revocations(self, verified: _VerifiedCall) -> None:
        try:
            if self._revocations.first_revoked_jti(verified.delegation.jtis) is not None:
                raise DelegationRevokedError("delegation chain revoked")
        except DelegationError:
            raise AggregateDelegationDenied("aggregate delegation inactive") from None

    def _check_deadline(self, verified: _VerifiedCall) -> float:
        now = self._now()
        try:
            verified.delegation.assert_active(now=now)
        except DelegationError:
            raise AggregateDelegationDenied("aggregate delegation inactive") from None
        if now > verified.proof_expires_at:
            raise AggregateDelegationDenied("aggregate delegation inactive")
        return now

    def _check_dispatch_activity(self, verified: _VerifiedCall) -> None:
        try:
            self._revocations._check_revocation_snapshot(verified.delegation.jtis)
        except DelegationError:
            raise AggregateDelegationDenied("aggregate delegation inactive") from None
        self._check_deadline(verified)

    def _admit_root(self, verified: _VerifiedCall, now: float) -> _RootState:
        for key, state in list(self._roots.items()):
            if state.expires_at <= now and not self._ingress.active_count(key):
                del self._roots[key]
                self._epoch.mark_pruned(now)
        root = verified.root
        state = self._roots.get(root)
        if state is None:
            if len(self._roots) >= self._max_roots or not self._taint.reserve_root(
                root, verified.delegation.root_exp, now=now,
            ):
                raise AggregateDelegationDenied("aggregate delegation state unavailable")
            state = self._roots[root] = _RootState(verified.delegation.root_exp)
        claims = verified.delegation.taint
        ingress, sensitive, _, _ = self._taint.snapshot(root, now=now)
        if (claims.ingress_tainted or claims.sensitive_read_seen) and not self._taint.record_taint(
            root, root_exp=state.expires_at, now=now, tainted=claims.ingress_tainted,
            sensitive_read_seen=claims.sensitive_read_seen,
        ):
            raise AggregateDelegationDenied("aggregate delegation state unavailable")
        if (claims.ingress_tainted and not ingress) or (claims.sensitive_read_seen and not sensitive):
            state.ingress_version += 1
        return state
