"""Role-based policy model and evaluator for ov-policy-proxy.

Mirrors ``docs/ov-proxy-acl-draft-initial.md``: default deny, roles
(worker/department_head/executive), scope classes (team_shared, peer_private,
management_shared, confidential), and a layer ceiling per grant.

Scope path classes (test account namespace, ``<user>`` = OV user):
  team_shared:<dept>     viking://user/<dept>/memories/events/**
  confidential:<dept>    viking://user/<dept>/memories/confidential/**
  peer_private:<dept>:<peer>  viking://user/<dept>/peers/<peer>/memories/**
  management_shared      viking://user/management/memories/events/**
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Dict, FrozenSet, List, Optional, Sequence

import yaml


class Layer(str, Enum):
    L0 = "L0"
    L1 = "L1"
    L2 = "L2"


class ScopeKind(str, Enum):
    TEAM_SHARED = "team_shared"
    PEER_PRIVATE = "peer_private"
    MANAGEMENT_SHARED = "management_shared"
    CONFIDENTIAL = "confidential"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Scope:
    kind: ScopeKind
    user: Optional[str] = None
    peer: Optional[str] = None

    def describe(self) -> str:
        if self.kind == ScopeKind.PEER_PRIVATE:
            return f"peer_private:{self.user}:{self.peer}"
        return f"{self.kind.value}:{self.user}"


@dataclass(frozen=True)
class Grant:
    scope: str  # e.g. "team_shared:home", "peer_private:self", "confidential:all"
    capabilities: FrozenSet[str]
    max_layer: Layer
    retrieval_mode: str = "auto"


@dataclass(frozen=True)
class Principal:
    name: str
    role: str
    department: str

    @property
    def peer(self) -> str:
        # The peer id for peer_private:self is the principal's own name.
        return self.name


@dataclass(frozen=True)
class Evaluation:
    allowed: bool
    max_layer: Optional[Layer] = None
    scope: Optional[Scope] = None
    reason: str = ""


_URI_RE = re.compile(r"^viking://user/(?P<user>[^/]+)/(?P<rest>.*)$")
_CONFIDENTIAL = "/memories/confidential/"


def classify_uri(uri: str) -> Scope:
    """Map a viking:// URI to its scope class. UNKNOWN scopes deny."""
    m = _URI_RE.match(uri)
    if not m:
        return Scope(ScopeKind.UNKNOWN)
    user, rest = m.group("user"), m.group("rest")

    # Peer-private: under <user>/peers/<peer>/...
    pm = re.match(r"^peers/(?P<peer>[^/]+)/", rest)
    if pm:
        return Scope(ScopeKind.PEER_PRIVATE, user, pm.group("peer"))
    if rest.startswith("peers") or "/peers/" in rest or rest == "peers":
        # Ancestor of a peers/ subtree — denied unless explicitly covered.
        return Scope(ScopeKind.PEER_PRIVATE, user, None)

    # Confidential first (it is a strict subtype of memories/).
    if _CONFIDENTIAL in uri or rest.startswith("memories/confidential"):
        return Scope(ScopeKind.CONFIDENTIAL, user)

    if rest.startswith("memories"):
        if user == "management":
            return Scope(ScopeKind.MANAGEMENT_SHARED, user)
        return Scope(ScopeKind.TEAM_SHARED, user)

    return Scope(ScopeKind.UNKNOWN)


class Policy:
    """Loads policy.yaml and resolves (principal, capability, uri) decisions."""

    def __init__(self, roles: Dict[str, List[Grant]], principals: Dict[str, Principal]):
        self.roles = roles
        self.principals = principals

    @classmethod
    def load(cls, path: Path) -> "Policy":
        data = yaml.safe_load(path.read_text()) or {}
        roles: Dict[str, List[Grant]] = {}
        for name, spec in (data.get("roles") or {}).items():
            grants: List[Grant] = []
            for raw in spec.get("grants", []) or []:
                grants.append(
                    Grant(
                        scope=raw["scope"],
                        capabilities=frozenset(raw.get("capabilities", [])),
                        max_layer=Layer(raw["max_layer"]),
                        retrieval_mode=raw.get("retrieval_mode", "auto"),
                    )
                )
            for inherited in spec.get("inherits", []) or []:
                grants.extend(roles[inherited])
            roles[name] = grants
        principals = {
            name: Principal(name=name, role=spec["role"], department=spec["department"])
            for name, spec in (data.get("principals") or {}).items()
        }
        return cls(roles=roles, principals=principals)

    def resolve(self, name: str) -> Optional[Principal]:
        return self.principals.get(name)

    def _grant_matches(self, grant_scope: str, scope: Scope, principal: Principal) -> bool:
        if scope.kind == ScopeKind.UNKNOWN:
            return False
        if grant_scope == "team_shared:home":
            return scope.kind == ScopeKind.TEAM_SHARED and scope.user == principal.department
        if grant_scope == "team_shared:all_except_home":
            return scope.kind == ScopeKind.TEAM_SHARED and scope.user != principal.department
        if grant_scope == "team_shared:all":
            return scope.kind == ScopeKind.TEAM_SHARED
        if grant_scope == "management_shared":
            return scope.kind == ScopeKind.MANAGEMENT_SHARED
        if grant_scope == "peer_private:self":
            return (
                scope.kind == ScopeKind.PEER_PRIVATE
                and scope.user == principal.department
                and scope.peer == principal.peer
            )
        if grant_scope == "peer_private:all":
            return scope.kind == ScopeKind.PEER_PRIVATE and scope.peer is not None
        if grant_scope == "confidential:home":
            return scope.kind == ScopeKind.CONFIDENTIAL and scope.user == principal.department
        if grant_scope == "confidential:all":
            return scope.kind == ScopeKind.CONFIDENTIAL
        return False

    def evaluate(self, principal_name: str, capability: str, uri: str) -> Evaluation:
        principal = self.resolve(principal_name)
        if principal is None:
            return Evaluation(False, reason="unknown principal")
        scope = classify_uri(uri)
        if scope.kind == ScopeKind.UNKNOWN:
            return Evaluation(False, scope=scope, reason="unknown scope")
        best: Optional[Layer] = None
        for grant in self.roles.get(principal.role, []):
            if capability not in grant.capabilities:
                continue
            if not self._grant_matches(grant.scope, scope, principal):
                continue
            if best is None or _rank(grant.max_layer) > _rank(best):
                best = grant.max_layer
        if best is None:
            return Evaluation(False, scope=scope, reason=f"no grant for {capability} on {scope.describe()}")
        return Evaluation(True, max_layer=best, scope=scope)


def _rank(layer: Layer) -> int:
    return {"L0": 0, "L1": 1, "L2": 2}[layer.value]


# ---------------------------------------------------------------------------
# Default policy resolution (test config until production policy.yaml exists)
# ---------------------------------------------------------------------------

def _default_policy_path() -> Path:
    env = os_environ_get("OV_PROXY_POLICY")
    if env:
        return Path(env)
    repo = Path(__file__).resolve().parents[1]
    for candidate in (repo / "policy.yaml", repo / "tests" / "config" / "policy.test.yaml"):
        if candidate.exists():
            return candidate
    raise FileNotFoundError("no policy config found (set OV_PROXY_POLICY)")


def os_environ_get(name: str) -> Optional[str]:
    import os
    return os.environ.get(name)


_policy_cache: Optional[Policy] = None


def get_default_policy() -> Policy:
    global _policy_cache
    if _policy_cache is None:
        _policy_cache = Policy.load(_default_policy_path())
    return _policy_cache


def evaluate(principal: str, capability: str, uri: str) -> Evaluation:
    return get_default_policy().evaluate(principal, capability, uri)
