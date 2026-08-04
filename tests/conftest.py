"""Pytest bootstrap.

The production-exclusion gate runs at import/collection time, before any test
body executes. A failure here aborts the whole run with exit code 2.
"""

from __future__ import annotations

import pytest

from tests.safety.production_gate import assert_gate_passes

assert_gate_passes()

from tests.support.identities import load_test_identities  # noqa: E402
from tests.support.fixtures import setup_fixtures, teardown_fixtures  # noqa: E402


@pytest.fixture(scope="session")
def test_ids():
    return load_test_identities()


@pytest.fixture(scope="session")
def ov_upstream(test_ids) -> str:
    return test_ids.server_url


@pytest.fixture(scope="session")
def proxy_url() -> str:
    """Address of the ov-policy-proxy. Set OV_PROXY_TEST_PROXY to override."""
    import os
    return os.environ.get("OV_PROXY_TEST_PROXY", "http://127.0.0.1:1934")


@pytest.fixture(scope="session")
def fixtures(test_ids):
    """Ensure synthetic fixtures exist. Returns the owned fixture URIs."""
    created = setup_fixtures(test_ids)
    yield created
    teardown_fixtures(test_ids)
