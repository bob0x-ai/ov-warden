"""Authoritative policy decision table encoded from the design doc.

Each row is an expected decision for a (role, principal, operation, target URI).
This table is the contract tests assert against. It is derived from
``docs/ov-proxy-acl-draft-initial.md`` role policies and scope definitions, and
from the verified OV namespace layout under the ``test`` account.

Scope path patterns (test account):
  team_shared:<dept>     viking://user/<dept>/memories/events/**
  confidential:<dept>    viking://user/<dept>/memories/confidential/**
  peer_private:<dept>:<peer>  viking://user/<dept>/peers/<peer>/memories/**
  management_shared      viking://user/management/memories/events/**
  management_confidential viking://user/management/memories/confidential/**
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import List, Optional


class Capability(str, Enum):
    READ = "read"
    WRITE = "write"
    SEARCH = "search"
    FIND = "find"
    LIST = "list"
    GREP = "grep"
    GLOB = "glob"
    REMEMBER = "remember"
    FORGET = "forget"
    ADD_RESOURCE = "add_resource"


class Layer(str, Enum):
    L0 = "L0"
    L1 = "L1"
    L2 = "L2"


@dataclass(frozen=True)
class Decision:
    role: str
    principal: str
    capability: Capability
    uri: str
    allowed: bool
    max_layer: Optional[Layer] = None
    reason: str = ""


# Helpers to keep the table readable.
def allowed(role, principal, cap, uri, layer=None, reason=""):
    return Decision(role, principal, cap, uri, True, layer, reason)


def denied(role, principal, cap, uri, reason=""):
    return Decision(role, principal, cap, uri, False, None, reason)


# ---- Roles and principals used in the decision table ----
WORKER = "worker"
DEPARTMENT_HEAD = "department_head"
EXECUTIVE = "executive"

GROWTH_WORKER = "growth-worker"     # principal, home dept growth
GROWTH_YAN = "yan"                  # principal, home dept growth
HACKERS_HEAD = "hackers-head"       # principal, home dept hackers
PERSONA_WORKER = "persona-worker"   # principal, home dept persona
HIKARI = "hikari"                   # executive

# ---- URI templates ----
GROWTH_TEAM = "viking://user/growth/memories/events/growth-campaign.md"
GROWTH_CONF = "viking://user/growth/memories/confidential/partner-note.md"
GROWTH_YAN_PEER = "viking://user/growth/peers/yan/memories/events/yan-private.md"
GROWTH_WORKER_PEER = "viking://user/growth/peers/growth-worker/memories/events/worker-private.md"
MGMT_TEAM = "viking://user/management/memories/events/company-direction.md"
MGMT_CONF = "viking://user/management/memories/confidential/board-note.md"
HACKERS_TEAM = "viking://user/hackers/memories/events/platform-work.md"
HACKERS_CONF = "viking://user/hackers/memories/confidential/security-note.md"
PERSONA_TEAM = "viking://user/persona/memories/events/persona-plan.md"
PERSONA_CONF = "viking://user/persona/memories/confidential/launch-note.md"
GROWTH_TEAM_DIR = "viking://user/growth/memories/events"
GROWTH_PEERS_DIR = "viking://user/growth/peers"
GROWTH_YAN_PEERS_DIR = "viking://user/growth/peers/yan"


DECISIONS: List[Decision] = [
    # ============================ worker ============================
    # Worker: own team-shared read/write at L2.
    allowed(WORKER, GROWTH_WORKER, Capability.READ, GROWTH_TEAM, Layer.L2, "own team shared L2"),
    allowed(WORKER, GROWTH_WORKER, Capability.WRITE, GROWTH_TEAM, Layer.L2, "own team shared L2"),
    allowed(WORKER, GROWTH_WORKER, Capability.SEARCH, GROWTH_TEAM_DIR, Layer.L2, "own team search"),
    allowed(WORKER, GROWTH_WORKER, Capability.FIND, GROWTH_TEAM_DIR, Layer.L2, "own team find"),
    # Worker: own peer-private read/write at L2.
    allowed(WORKER, GROWTH_WORKER, Capability.READ, GROWTH_WORKER_PEER, Layer.L2, "own peer private L2"),
    allowed(WORKER, GROWTH_WORKER, Capability.WRITE, GROWTH_WORKER_PEER, Layer.L2, "own peer private L2"),
    # Worker: NEVER another peer's private scope, even same department.
    denied(WORKER, GROWTH_WORKER, Capability.READ, GROWTH_YAN_PEER, "peer-private is private"),
    denied(WORKER, GROWTH_WORKER, Capability.SEARCH, GROWTH_YAN_PEERS_DIR, "peer-private is private"),
    denied(WORKER, GROWTH_WORKER, Capability.FIND, GROWTH_YAN_PEERS_DIR, "peer-private is private"),
    denied(WORKER, GROWTH_WORKER, Capability.LIST, GROWTH_PEERS_DIR, "peer-private is private"),
    # Worker: NEVER other departments' shared material.
    denied(WORKER, GROWTH_WORKER, Capability.READ, MGMT_TEAM, "worker has no management access"),
    denied(WORKER, GROWTH_WORKER, Capability.READ, HACKERS_TEAM, "worker has no cross-dept access"),
    denied(WORKER, GROWTH_WORKER, Capability.SEARCH, MGMT_TEAM, "worker has no management access"),
    # Worker: NEVER confidential absent an explicit grant.
    denied(WORKER, GROWTH_WORKER, Capability.READ, GROWTH_CONF, "confidential requires grant"),
    denied(WORKER, GROWTH_WORKER, Capability.WRITE, GROWTH_CONF, "confidential requires grant"),
    # Worker: cannot write another peer's private scope.
    denied(WORKER, GROWTH_WORKER, Capability.WRITE, GROWTH_YAN_PEER, "no role writes another peer's private scope"),

    # ======================== department_head ========================
    # Own team-shared at L2.
    allowed(DEPARTMENT_HEAD, HACKERS_HEAD, Capability.READ, HACKERS_TEAM, Layer.L2, "own team shared L2"),
    allowed(DEPARTMENT_HEAD, HACKERS_HEAD, Capability.WRITE, HACKERS_TEAM, Layer.L2, "own team shared L2"),
    allowed(DEPARTMENT_HEAD, HACKERS_HEAD, Capability.SEARCH, "viking://user/hackers/memories/events", Layer.L2, "own team search L2"),
    # Own confidential at L2.
    allowed(DEPARTMENT_HEAD, HACKERS_HEAD, Capability.READ, HACKERS_CONF, Layer.L2, "own confidential L2"),
    allowed(DEPARTMENT_HEAD, HACKERS_HEAD, Capability.WRITE, HACKERS_CONF, Layer.L2, "own confidential L2"),
    # Cross-company ordinary shared at L0 only.
    allowed(DEPARTMENT_HEAD, HACKERS_HEAD, Capability.SEARCH, GROWTH_TEAM_DIR, Layer.L0, "cross-dept L0"),
    allowed(DEPARTMENT_HEAD, HACKERS_HEAD, Capability.FIND, GROWTH_TEAM_DIR, Layer.L0, "cross-dept L0"),
    allowed(DEPARTMENT_HEAD, HACKERS_HEAD, Capability.READ, GROWTH_TEAM, Layer.L0, "cross-dept L0 read"),
    allowed(DEPARTMENT_HEAD, HACKERS_HEAD, Capability.READ, MGMT_TEAM, Layer.L0, "management L0 read"),
    allowed(DEPARTMENT_HEAD, HACKERS_HEAD, Capability.SEARCH, "viking://user/management/memories/events", Layer.L0, "management L0 search"),
    # Department head: NEVER another peer's private, any layer.
    denied(DEPARTMENT_HEAD, HACKERS_HEAD, Capability.READ, GROWTH_YAN_PEER, "peer-private is private"),
    denied(DEPARTMENT_HEAD, HACKERS_HEAD, Capability.LIST, GROWTH_PEERS_DIR, "ancestor peers summary denied"),
    denied(DEPARTMENT_HEAD, HACKERS_HEAD, Capability.READ, "viking://user/growth/peers/yan/memories", "peer-private"),
    # Department head: NEVER another department's confidential.
    denied(DEPARTMENT_HEAD, HACKERS_HEAD, Capability.READ, GROWTH_CONF, "confidential cross-dept denied"),
    denied(DEPARTMENT_HEAD, HACKERS_HEAD, Capability.READ, MGMT_CONF, "confidential cross-dept denied"),
    # Department head: cannot write another department's confidential.
    denied(DEPARTMENT_HEAD, HACKERS_HEAD, Capability.WRITE, GROWTH_CONF, "no cross-dept confidential write"),

    # =========================== executive ===========================
    allowed(EXECUTIVE, HIKARI, Capability.READ, MGMT_TEAM, Layer.L2, "management L2"),
    allowed(EXECUTIVE, HIKARI, Capability.WRITE, MGMT_TEAM, Layer.L2, "management write L2"),
    allowed(EXECUTIVE, HIKARI, Capability.READ, MGMT_CONF, Layer.L2, "management confidential L2"),
    allowed(EXECUTIVE, HIKARI, Capability.WRITE, MGMT_CONF, Layer.L2, "management confidential write"),
    allowed(EXECUTIVE, HIKARI, Capability.READ, GROWTH_TEAM, Layer.L2, "all team shared L2"),
    allowed(EXECUTIVE, HIKARI, Capability.READ, GROWTH_YAN_PEER, Layer.L2, "all peer private L2 on request"),
    allowed(EXECUTIVE, HIKARI, Capability.READ, GROWTH_CONF, Layer.L2, "all confidential L2"),
    allowed(EXECUTIVE, HIKARI, Capability.WRITE, GROWTH_CONF, Layer.L2, "all confidential write"),
    # Executive peer-private: read all at L2 is granted, but only on deliberate
    # request (retrieval_mode=manual); the policy row is the access grant.
    allowed(EXECUTIVE, HIKARI, Capability.READ, GROWTH_WORKER_PEER, Layer.L2, "all peer private L2 on request"),
]


def decisions_for(role: str, principal: str, capability: Capability, uri: str) -> List[Decision]:
    return [d for d in DECISIONS if d.role == role and d.principal == principal
            and d.capability == capability and d.uri == uri]
