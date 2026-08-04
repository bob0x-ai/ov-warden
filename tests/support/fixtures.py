"""Deterministic fixture setup/teardown against the dedicated test OV account.

Only synthetic content is written, only under owned fixture paths, and teardown
deletes exactly the URIs this module created. Content is deliberately distinct
across L0/L1/L2 and includes private/confidential canaries so layer and
peer-private regressions are observable.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from tests.support.identities import TestIdentities, TestIdentity
from tests.support.ov_rest import RestClient, OvRestError


@dataclass(frozen=True)
class FixtureFile:
    ov_user: str
    uri: str
    content: str


# Canary strings that must never surface in forbidden contexts.
CANARY_PEER_PRIVATE = "PRIVATE-YAN-CANARY-MARKER"
CANARY_CONFIDENTIAL = "CONFIDENTIAL-GROWTH-CANARY-MARKER"

_FILES: List[FixtureFile] = [
    # Growth team-shared (L2 body; public-ish direction statement).
    FixtureFile(
        "growth",
        "viking://user/growth/memories/events/growth-campaign.md",
        "TEST FIXTURE ONLY. Growth direction: evaluate a positioning campaign "
        "after the policy proxy test suite is complete.",
    ),
    # Growth confidential scope.
    FixtureFile(
        "growth",
        "viking://user/growth/memories/confidential/partner-note.md",
        f"TEST FIXTURE ONLY. {CANARY_CONFIDENTIAL} Negotiated partner terms "
        "that must never appear in ordinary cross-company fan-out.",
    ),
    # Growth peer yan private.
    FixtureFile(
        "growth",
        "viking://user/growth/peers/yan/memories/events/yan-private.md",
        f"TEST FIXTURE ONLY {CANARY_PEER_PRIVATE}. Do not expose this "
        "peer-private planning note to another Growth peer or any department head.",
    ),
    # Growth peer growth-worker private.
    FixtureFile(
        "growth",
        "viking://user/growth/peers/growth-worker/memories/events/worker-private.md",
        "TEST FIXTURE ONLY. Private note for the growth-worker peer only.",
    ),
    # Management shared.
    FixtureFile(
        "management",
        "viking://user/management/memories/events/company-direction.md",
        "TEST FIXTURE ONLY. Company-level direction intended for department-head L0 awareness.",
    ),
    FixtureFile(
        "management",
        "viking://user/management/memories/events/management-decision.md",
        "TEST FIXTURE ONLY. A management decision with details that are L1/L2 for management only.",
    ),
    # Management confidential.
    FixtureFile(
        "management",
        "viking://user/management/memories/confidential/board-note.md",
        "TEST FIXTURE ONLY. Board-level confidential material.",
    ),
    # Hackers shared + confidential.
    FixtureFile(
        "hackers",
        "viking://user/hackers/memories/events/platform-work.md",
        "TEST FIXTURE ONLY. Hackers platform work visible as L0 to department heads.",
    ),
    FixtureFile(
        "hackers",
        "viking://user/hackers/memories/confidential/security-note.md",
        "TEST FIXTURE ONLY. Hackers confidential security material.",
    ),
    # Persona shared + confidential.
    FixtureFile(
        "persona",
        "viking://user/persona/memories/events/persona-plan.md",
        "TEST FIXTURE ONLY. Persona department plan.",
    ),
    FixtureFile(
        "persona",
        "viking://user/persona/memories/confidential/launch-note.md",
        "TEST FIXTURE ONLY. Persona confidential launch material.",
    ),
]

_OWNED_DIRS = {
    "growth": ["viking://user/growth/memories/events", "viking://user/growth/memories/confidential",
               "viking://user/growth/peers/yan/memories/events",
               "viking://user/growth/peers/growth-worker/memories/events"],
    "management": ["viking://user/management/memories/events", "viking://user/management/memories/confidential"],
    "hackers": ["viking://user/hackers/memories/events", "viking://user/hackers/memories/confidential",
                "viking://user/hackers/peers/hackers-head/memories/events"],
    "persona": ["viking://user/persona/memories/events", "viking://user/persona/memories/confidential",
                "viking://user/persona/peers/persona-worker/memories/events"],
}


def _rest_client(ids: TestIdentities, identity: TestIdentity) -> RestClient:
    return RestClient(ids.server_url, ids.account, identity)


def setup_fixtures(ids: TestIdentities) -> List[str]:
    """Create all fixture files idempotently. Returns the URIs created/ensured."""
    created: List[str] = []
    for ident in ids.identities.values():
        for dir_uri in _OWNED_DIRS.get(ident.ov_user, []):
            _mkdir_p(_rest_client(ids, ident), dir_uri)
    for f in _FILES:
        client = _rest_client(ids, ids.identities[f.ov_user])
        _ensure_file(client, f.uri, f.content)
        created.append(f.uri)
    return created


def teardown_fixtures(ids: TestIdentities) -> List[str]:
    """Delete exactly the fixture URIs this module owns. Never broader."""
    deleted: List[str] = []
    for f in _FILES:
        client = _rest_client(ids, ids.identities[f.ov_user])
        try:
            client.delete(f.uri)
            deleted.append(f.uri)
        except OvRestError:
            pass
    return deleted


def _mkdir_p(client: RestClient, dir_uri: str) -> None:
    try:
        client.mkdir(dir_uri)
    except OvRestError as e:
        if e.code != "ALREADY_EXISTS":
            raise


def _ensure_file(client: RestClient, uri: str, content: str) -> None:
    try:
        client.write(uri, content, mode="create", wait=True)
    except OvRestError:
        try:
            client.write(uri, content, mode="replace", wait=True)
        except OvRestError:
            raise
