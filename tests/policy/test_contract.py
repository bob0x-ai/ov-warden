"""Contract tests for the policy decision table itself.

These run immediately: they verify the decision table encoded from the design
doc is internally consistent (no contradictory rows, default deny, peer-private
and layer ceilings hold by construction where asserted).
"""

from __future__ import annotations

from collections import defaultdict

import pytest

from tests.policy.contract import (
    DECISIONS,
    Capability,
    Decision,
    decisions_for,
    Layer,
)


def test_no_duplicate_rows():
    seen = defaultdict(list)
    for d in DECISIONS:
        key = (d.role, d.principal, d.capability.value, d.uri)
        seen[key].append(d)
    dupes = {k: v for k, v in seen.items() if len(v) > 1}
    assert not dupes, f"contradictory/duplicate decisions: {dupes}"


def test_deny_is_not_contradicted_for_peer_private():
    """Worker/department_head may read ONLY their own peer-private, never a
    foreign peer's private memories."""
    for d in DECISIONS:
        if d.role in ("worker", "department_head") and "/peers/" in d.uri:
            peer = d.uri.split("/peers/")[1].split("/")[0]
            if d.principal == peer:
                assert d.allowed, f"own peer-private must be allowed: {d}"
            else:
                assert not d.allowed, f"foreign peer-private must be denied: {d}"


def test_department_head_cross_dept_layer_ceiling():
    """department_head cross-dept L0 must never exceed L0 (default role)."""
    for d in DECISIONS:
        if d.role == "department_head" and "management" in d.uri:
            if d.allowed:
                assert d.max_layer in (Layer.L0,), f"management default L0 ceiling violated: {d}"


def test_confidential_requires_grant():
    """worker never allowed on confidential; department_head only own dept."""
    for d in DECISIONS:
        if "confidential" in d.uri:
            if d.role == "worker":
                assert not d.allowed, f"worker confidential must be denied: {d}"
            if d.role == "department_head" and d.allowed:
                # own department confidential only
                assert d.principal.split("-")[0] in d.uri, f"cross-dept confidential leak: {d}"


def test_executive_grants_are_broad_but_deliberate():
    exec_rows = [d for d in DECISIONS if d.role == "executive"]
    assert exec_rows, "executive role must be represented"
    for d in exec_rows:
        assert d.allowed
        assert d.max_layer == Layer.L2


def test_write_never_targets_another_peer_private():
    for d in DECISIONS:
        if d.capability == Capability.WRITE and "/peers/" in d.uri:
            peer = d.uri.split("/peers/")[1].split("/")[0]
            if d.principal != peer:
                assert not d.allowed, f"write to foreign peer scope: {d}"
            else:
                assert d.allowed, f"own peer-private write must be allowed: {d}"


def test_every_decision_has_reason():
    for d in DECISIONS:
        assert d.reason, f"decision lacks reason: {d}"
