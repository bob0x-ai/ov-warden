"""Matrix items 2-4: authentication and worker role through the proxy."""

from __future__ import annotations

import httpx
import pytest

pytestmark = pytest.mark.proxy

from tests.integration.conftest import proxy_is_up  # noqa: E402
from tests.support.ov_mcp import OvMcpClient  # noqa: E402


def _skip_unless_proxy(proxy_url):
    if not proxy_is_up(proxy_url):
        pytest.skip("proxy on :1934 is not running")


# ---------------------------------------------------------------- matrix 2

def test_shared_key_auth_401(proxy_url):
    _skip_unless_proxy(proxy_url)
    resp = httpx.post(
        f"{proxy_url}/mcp",
        headers={"Authorization": "Bearer wrong", "Content-Type": "application/json",
                 "Accept": "application/json, text/event-stream"},
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
        timeout=10,
    )
    assert resp.status_code == 401


def test_unknown_principal_403(proxy_url):
    _skip_unless_proxy(proxy_url)
    resp = httpx.post(
        f"{proxy_url}/mcp",
        headers={"Authorization": "Bearer test-shared-proxy-key",
                 "Content-Type": "application/json",
                 "Accept": "application/json, text/event-stream",
                 "X-OpenViking-Account": "test",
                 "X-OpenViking-User": "not-a-real-principal"},
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
        timeout=10,
    )
    assert resp.status_code in (401, 403)


def test_identity_headers_stripped_upstream():
    """Declared identity headers never reach the upstream OV.

    The proxy's upstream client only ever attaches Authorization +
    Content-Type/Accept + session id; it must not forward X-OpenViking-*.
    """
    import asyncio
    from ov_proxy.upstream import UpstreamSession
    sess = UpstreamSession("http://127.0.0.1:1933", "test-key")
    headers = sess._headers()
    for h in headers:
        assert not h.lower().startswith("x-openviking"), f"identity header leaked upstream: {h}"
    asyncio.run(sess._http.aclose())


def test_known_principal_resolves_to_role(test_ids, proxy_url):
    _skip_unless_proxy(proxy_url)
    client = OvMcpClient(
        proxy_url, "test-shared-proxy-key",
        identity_headers={"X-OpenViking-Account": "test", "X-OpenViking-User": "hackers-head"},
    )
    info = client.initialize()
    assert info["serverInfo"]["name"] == "openviking"
    client.close()


# ---------------------------------------------------------------- matrix 3-4

def test_worker_reads_own_team_shared_l2(proxy_session, proxy_url):
    _skip_unless_proxy(proxy_url)
    r = proxy_session.call("read", {"uris": ["viking://user/growth/memories/events/growth-campaign.md"]})
    assert not r.is_error
    assert "TEST FIXTURE ONLY" in r.content[0]["text"]


def test_worker_denied_other_department(proxy_session, proxy_url):
    _skip_unless_proxy(proxy_url)
    r = proxy_session.call("read", {"uris": ["viking://user/management/memories/events/company-direction.md"]})
    assert r.is_error


def test_worker_denied_other_peer_private(proxy_session, proxy_url):
    _skip_unless_proxy(proxy_url)
    r = proxy_session.call("read", {"uris": ["viking://user/growth/peers/yan/memories/events/yan-private.md"]})
    assert r.is_error


def test_worker_denied_confidential(proxy_session, proxy_url):
    _skip_unless_proxy(proxy_url)
    r = proxy_session.call("read", {"uris": ["viking://user/growth/memories/confidential/partner-note.md"]})
    assert r.is_error
