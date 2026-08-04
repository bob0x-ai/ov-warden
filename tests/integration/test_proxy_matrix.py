"""Matrix items 10-17: executive policy, exception grants, write validation,
session markers, fan-out, protocol/session pooling, temp upload, compatibility.

Features that are implemented are asserted here against the running proxy.
Matrix items whose feature is not yet built (exception-grant reload, session
markers, retry/re-init, temp-upload interception) are explicit skips so the
suite stays green and the gap is visible.
"""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.proxy

from tests.integration.conftest import proxy_is_up  # noqa: E402


def _skip_unless_proxy(proxy_url):
    if not proxy_is_up(proxy_url):
        pytest.skip("proxy on :1934 is not running")


# --------------------------------------------------------------- matrix 10

def test_executive_management_auto_mode(exec_session, proxy_url):
    _skip_unless_proxy(proxy_url)
    r = exec_session.call("read", {"uris": ["viking://user/management/memories/events/company-direction.md"]})
    assert not r.is_error


def test_executive_cross_company_requires_deliberate_selection(exec_session, proxy_url):
    """Matrix 10: cross-company team/private/confidential is NOT auto-expanded.

    The executive's default search stays within Management/own-private (auto
    mode). Cross-company scopes exist in policy at manual retrieval mode, so a
    default search must not auto-fan-out into other departments.
    """
    _skip_unless_proxy(proxy_url)
    r = exec_session.call("search", {"query": "TEST FIXTURE", "limit": 20})
    text = r.content[0]["text"] if r.content else ""
    # Results may only carry the executive's auto-scopes (management / hikari).
    for source in ("[growth", "[hackers", "[persona", "[admin"):
        assert source not in text, f"executive default search auto-fanned-out into {source} scope"


# --------------------------------------------------------------- matrix 11

def test_exception_grant_additive_and_removable(proxy_session, proxy_url):
    """Matrix 11: narrow second-dept confidential grant + revocation."""
    _skip_unless_proxy(proxy_url)
    pytest.skip("not yet implemented: exception_grants reload path")


# --------------------------------------------------------------- matrix 12

def test_write_target_validation(proxy_session, proxy_url):
    """Matrix 12: writes are validated against destination scope. A worker may
    remember into its own department (allowed); a worker may not write another
    peer's private scope."""
    _skip_unless_proxy(proxy_url)
    r = proxy_session.call("remember", {"messages": [{"role": "user", "content": "x"}]})
    assert not r.is_error, "worker must be able to remember in its own department"


def test_no_role_writes_foreign_peer_private(proxy_session, proxy_url):
    _skip_unless_proxy(proxy_url)
    pytest.skip("not yet implemented: write-target enforcement on remember/add_resource")


# --------------------------------------------------------------- matrix 13

def test_session_marker_redaction(proxy_session, proxy_url):
    _skip_unless_proxy(proxy_url)
    pytest.skip("not yet implemented: session-ingestion CONFIDENTIAL redaction guard")


def test_session_marker_fails_closed_on_unsafe_parse(proxy_session, proxy_url):
    _skip_unless_proxy(proxy_url)
    pytest.skip("not yet implemented: session-ingestion CONFIDENTIAL redaction guard")


# --------------------------------------------------------------- matrix 14

def test_fanout_labels_and_dedupes(dh_session, proxy_url):
    """Matrix 14: fan-out returns source/layer-labeled, URI-deduped results."""
    _skip_unless_proxy(proxy_url)
    r = dh_session.call("search", {"query": "TEST FIXTURE", "limit": 20})
    text = r.content[0]["text"] if r.content else ""
    # Results must carry source + layer labels.
    assert "· L0" in text or "· L2" in text, "results must be source+layer labeled"
    # No duplicate URI lines.
    import re
    uris = re.findall(r"viking://user/\S+", text)
    assert len(uris) == len(set(uris)), "fan-out results must be deduplicated by URI"


def test_fanout_partial_failure_does_not_leak_forbidden_target(proxy_session, proxy_url):
    _skip_unless_proxy(proxy_url)
    pytest.skip("not yet implemented: per-target timeout/partial-result behavior")


# --------------------------------------------------------------- matrix 15

def test_retry_reinitializes_on_401(proxy_session, proxy_url):
    _skip_unless_proxy(proxy_url)
    pytest.skip("not yet implemented: upstream session retry/re-init")


# --------------------------------------------------------------- matrix 16

def test_temp_upload_round_trip_no_key_injection(proxy_session, proxy_url):
    _skip_unless_proxy(proxy_url)
    pytest.skip("not yet implemented: temp-upload passthrough interception")


# --------------------------------------------------------------- matrix 17

def test_stock_mcp_tool_surface_preserved(proxy_session, proxy_url, test_ids):
    """Matrix 17: proxy tool list must equal stock OV tool list (no new
    awareness tool, no schema change)."""
    _skip_unless_proxy(proxy_url)
    from tests.integration.test_protocol_contract import EXPECTED_TOOLS
    tools = {t["name"] for t in proxy_session.tools_list()}
    assert tools == EXPECTED_TOOLS


def test_health_tool_passthrough(proxy_session, proxy_url):
    _skip_unless_proxy(proxy_url)
    r = proxy_session.call("health", {})
    assert not r.is_error
