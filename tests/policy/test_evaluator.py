"""Policy evaluator contract tests.

These encode how the future proxy policy evaluator must behave for each
decision in the authoritative table. They skip until the proxy's policy module
exists (implementation-not-started); once ``ov_proxy.policy`` is importable they
run against it and must agree with the contract.
"""

from __future__ import annotations

import pytest

ov_policy = pytest.importorskip("ov_proxy.policy", reason="proxy policy module not implemented yet")

from tests.policy.contract import (  # noqa: E402
    DECISIONS,
    Capability,
    Decision,
    Layer,
)


def _call_evaluator(decision: Decision):
    """Resolve a contract row through the real evaluator."""
    return ov_policy.evaluate(
        principal=decision.principal,
        capability=decision.capability.value,
        uri=decision.uri,
    )


@pytest.mark.parametrize("decision", DECISIONS, ids=lambda d: f"{d.role}:{d.principal}:{d.capability.value}:{d.uri.split('/')[-1]}")
def test_evaluator_matches_contract(decision: Decision):
    result = _call_evaluator(decision)
    assert result.allowed == decision.allowed, (
        f"evaluator mismatch for {decision}: got allowed={result.allowed}"
    )
    if decision.allowed:
        assert result.max_layer == decision.max_layer, (
            f"layer mismatch for {decision}: got {result.max_layer}"
        )


def test_default_deny_unknown_principal():
    result = ov_policy.evaluate(principal="unknown-agent", capability="read", uri="viking://user/growth/memories/events/x.md")
    assert not result.allowed


def test_default_deny_unknown_uri():
    # A path outside every recognized scope class (not under memories/,
    # peers/, or confidential/) must be denied by default.
    result = ov_policy.evaluate(
        principal="growth-worker", capability="read", uri="viking://user/growth/staging/secret.md"
    )
    assert not result.allowed


def test_default_deny_non_granted_scope():
    # growth-worker is granted team_shared:home; a sibling user's tree is denied.
    result = ov_policy.evaluate(
        principal="growth-worker", capability="read", uri="viking://user/persona/memories/events/persona-plan.md"
    )
    assert not result.allowed
