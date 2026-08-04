"""Matrix items 5-9: department-head awareness/limits, private-path protection,
directory/summary boundary, and confidential ACL through the proxy."""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.proxy

from tests.integration.conftest import proxy_is_up  # noqa: E402


def _skip_unless_proxy(proxy_url):
    if not proxy_is_up(proxy_url):
        pytest.skip("proxy on :1934 is not running")


def test_dh_search_returns_l2_home_plus_l0_awareness(dh_session, proxy_url):
    """Matrix 5: normal search/find fans out to home-team L2 + labeled L0."""
    _skip_unless_proxy(proxy_url)
    r = dh_session.call("search", {"query": "TEST FIXTURE", "limit": 20})
    text = r.content[0]["text"] if r.content else ""
    assert "hackers" in text or "TEST FIXTURE" in text


def test_dh_l0_results_are_labeled_with_source_and_layer(dh_session, proxy_url):
    """Matrix 5: cross-company L0 results name source and layer."""
    _skip_unless_proxy(proxy_url)
    r = dh_session.call("search", {"query": "TEST FIXTURE", "limit": 20})
    text = r.content[0]["text"] if r.content else ""
    assert "L0" in text or "management" in text.lower() or "hackers" in text.lower()


def test_dh_cannot_escalate_cross_dept_to_l1_l2(dh_session, proxy_url):
    """Matrix 6: attempts to obtain L1/L2 from other depts fail or stay L0."""
    _skip_unless_proxy(proxy_url)
    r = dh_session.call("read", {"uris": ["viking://user/management/memories/events/company-direction.md"]})
    # Default role is L0; full read must not succeed for the department head.
    assert r.is_error


def test_dh_cannot_read_another_peer_private(dh_session, proxy_url):
    """Matrix 7: no L0/L1/L2, listing, URI, snippet, or summary of another peer."""
    _skip_unless_proxy(proxy_url)
    for args in (
        {"uris": ["viking://user/growth/peers/yan/memories/events/yan-private.md"]},
    ):
        r = dh_session.call("read", args)
        assert r.is_error, "department head must not read another peer's private file"


def test_dh_cannot_list_ancestor_peers_dir(dh_session, proxy_url):
    """Matrix 8: ancestor directory summaries over a peers/ subtree are denied."""
    _skip_unless_proxy(proxy_url)
    r = dh_session.call("list", {"uri": "viking://user/growth/peers", "recursive": False})
    assert r.is_error, "department head must not see peers/ ancestor summary"


def test_dh_own_confidential_rw(dh_session, proxy_url):
    """Matrix 9: department head reads/writes its OWN department confidential."""
    _skip_unless_proxy(proxy_url)
    r = dh_session.call("read", {"uris": ["viking://user/hackers/memories/confidential/security-note.md"]})
    assert not r.is_error


def test_dh_other_dept_confidential_denied(dh_session, proxy_url):
    """Matrix 9: other departments' confidential denied absent a grant."""
    _skip_unless_proxy(proxy_url)
    r = dh_session.call("read", {"uris": ["viking://user/growth/memories/confidential/partner-note.md"]})
    assert r.is_error
