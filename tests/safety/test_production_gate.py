"""Tests for the production-exclusion gate (AGENTS.md non-negotiable gates).

These tests themselves must never reference the production account's *data* —
they may name the constant in assertions, which is why the gate scans data
files only, never .py source.
"""

from __future__ import annotations

import pytest

from tests.safety.production_gate import (
    TEST_ACCOUNT,
    _decode_b64,
    key_account,
    run_gate,
    scan_env,
    scan_file,
    scan_text,
)
from tests.support.identities import load_test_identities

PROD = "neurosovereign"


def test_gate_passes_on_clean_repo_config():
    """The canonical test config must never trip the gate."""
    failures = run_gate()
    assert failures == [], f"gate failed on clean config: {failures}"


def test_gate_rejects_production_account_reference(tmp_path):
    f = tmp_path / "vault.yaml"
    f.write_text("targets:\n  - account: neurosovereign\n    key: xxx\n")
    failures = scan_file(f)
    assert any("production account" in x.detail for x in failures)


def test_gate_rejects_production_scoped_key(tmp_path):
    """A key whose decoded account segment is not `test` must fail."""
    f = tmp_path / "vault.yaml"
    # b64("neurosovereign") = bm5ldXJvc292ZXJlaWdu... build a syntactically
    # valid 3-part key by reusing the account b64 of the production name.
    import base64
    acct = base64.urlsafe_b64encode(b"neurosovereign").decode().rstrip("=")
    f.write_text(f"targets:\n  - key: {acct}.dXNlcg.abcdef0123456789abcdef0123456789abcdef01\n")
    failures = scan_file(f)
    assert any("not 'test'" in x.detail for x in failures)


def test_gate_rejects_mixed_test_and_production_vault(tmp_path):
    from tests.safety.production_gate import scan_text

    f = tmp_path / "vault.yaml"
    f.write_text("targets:\n  - account: test\n  - account: neurosovereign\n")
    failures = scan_file(f)
    assert failures


def test_key_account_decodes_test_identities():
    """Every key in the canonical test config decodes to the test account."""
    ids = load_test_identities()
    for name, ident in ids.identities.items():
        assert key_account(ident.api_key) == TEST_ACCOUNT, f"{name} key is not test-scoped"
    for name, ident in ids.fixture_principals.items():
        assert key_account(ident.api_key) == TEST_ACCOUNT, f"{name} key is not test-scoped"


def test_gate_rejects_production_in_env(monkeypatch):
    monkeypatch.setenv("OPENVIKING_API_KEY", "some.neurosovereign.thing")
    failures = scan_env()
    assert failures


def test_gate_rejects_production_target(monkeypatch):
    monkeypatch.setenv("OV_PROXY_TEST_UPSTREAM", "http://neurosovereign.example:1933")
    failures = run_gate()
    assert failures
