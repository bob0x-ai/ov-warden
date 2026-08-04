"""Protocol contract tests against the stock OV server (matrix items 15, 17).

These run against the real server on :1933 and lock in the wire behavior the
proxy must preserve. Key established facts:

- MCP Streamable HTTP, ``Authorization: Bearer <key>``; missing/invalid key -> 401.
- Identity is resolved at session creation (initialize), NOT per HTTP request:
  swapping the Bearer key on later requests of an existing session does not
  change identity (matrix item 15 risk confirmed).
- ``X-OpenViking-Account`` / ``X-OpenViking-User`` headers do NOT switch OV
  identity on an existing session.
- Tool surface is exactly: find, search, recall, read, list, remember,
  add_resource, list_watches, cancel_watch, grep, glob, forget, health.
- Cross-user isolation is enforced by OV; within a user tree, the user's key
  can see its own peers (so peer-private separation is a proxy obligation).
"""

from __future__ import annotations

import httpx
import pytest

from tests.support.ov_mcp import OvMcpClient

EXPECTED_TOOLS = {
    "find", "search", "recall", "read", "list", "remember",
    "add_resource", "list_watches", "cancel_watch",
    "grep", "glob", "forget", "health",
}


@pytest.fixture()
def mcp(test_ids) -> OvMcpClient:
    client = OvMcpClient(test_ids.server_url, test_ids.identities["growth"].api_key)
    client.initialize()
    client.notify_initialized()
    yield client
    client.close()


def test_missing_key_is_rejected(test_ids):
    resp = httpx.post(
        f"{test_ids.server_url}/mcp",
        headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
        timeout=10,
    )
    assert resp.status_code == 401


def test_invalid_key_is_rejected(test_ids):
    client = OvMcpClient(test_ids.server_url, "definitely-not-a-real-key")
    # initialize should 401; our client raises httpx.HTTPStatusError-free but
    # returns text. Use raw request instead.
    resp = httpx.post(
        f"{test_ids.server_url}/mcp",
        headers={"Authorization": "Bearer bogus", "Content-Type": "application/json",
                 "Accept": "application/json, text/event-stream"},
        json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
        timeout=10,
    )
    assert resp.status_code == 401


def test_tool_surface_exact(test_ids, mcp):
    tools = mcp.tools_list()
    names = {t["name"] for t in tools}
    assert names == EXPECTED_TOOLS


def test_server_protocol_version(test_ids, mcp):
    assert mcp.server_info["protocolVersion"] == "2025-06-18"
    assert mcp.server_info["serverInfo"]["name"] == "openviking"


def test_session_identity_is_pinned_to_initialize_key(test_ids):
    """Matrix 15: identity resolves at session creation, not per request.

    A session created with the admin key must stay admin even when later
    requests carry the growth key.
    """
    admin = test_ids.identities["admin"]
    growth = test_ids.identities["growth"]

    sess = OvMcpClient(test_ids.server_url, admin.api_key)
    sess.initialize()
    sess.notify_initialized()
    # First request as admin.
    r = sess.call("list", {"uri": "viking://user", "recursive": False})
    assert "admin" in r.structured["result"]

    # Now send the SAME session id but growth's key on the wire.
    swapped = OvMcpClient(test_ids.server_url, growth.api_key)
    swapped.session_id = sess.session_id
    swapped.initialized = True
    r2 = swapped.call("list", {"uri": "viking://user", "recursive": False})
    assert "admin" in r2.structured["result"], "identity must stay pinned to the session's initialize key"
    sess.close()
    swapped.close()


def test_user_header_does_not_switch_identity(test_ids):
    """The native-provider identity headers are client declarations; on the
    stock server they do not re-resolve an existing session's identity."""
    admin = test_ids.identities["admin"]
    sess = OvMcpClient(test_ids.server_url, admin.api_key)
    sess.initialize()
    sess.notify_initialized()

    resp = sess._transport.post(
        f"{test_ids.server_url}/mcp",
        headers={
            "Authorization": f"Bearer {admin.api_key}",
            "Mcp-Session-Id": sess.session_id,
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "X-OpenViking-Account": "test",
            "X-OpenViking-User": "growth",
        },
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/call",
              "params": {"name": "list", "arguments": {"uri": "viking://user", "recursive": False}}},
        timeout=10,
    )
    assert "admin" in resp.text, "identity header must not re-resolve an existing session"
    sess.close()


def test_cross_user_isolation_is_enforced_by_ov(test_ids):
    """A growth key cannot list another user's tree."""
    growth = test_ids.identities["growth"]
    sess = OvMcpClient(test_ids.server_url, growth.api_key)
    sess.initialize()
    sess.notify_initialized()
    r = sess.call("list", {"uri": "viking://user/hackers", "recursive": False})
    assert r.is_error
    assert "Access denied" in r.content[0]["text"]
    sess.close()


def test_own_user_sees_its_peers_requires_proxy_path_acl(test_ids):
    """OV enforces user isolation but NOT peer-private within a user. The proxy
    must enforce peer-private at path level (matrix item 7)."""
    growth = test_ids.identities["growth"]
    sess = OvMcpClient(test_ids.server_url, growth.api_key)
    sess.initialize()
    sess.notify_initialized()
    r = sess.call("list", {"uri": "viking://user/growth/peers/yan/memories", "recursive": True})
    assert not r.is_error
    assert "yan-private" in r.structured["result"]
    sess.close()


def test_read_is_level_2_only_tool():
    """No abstract/overview MCP tools; layers are a find/search/recall param."""
    # This is enforced by EXPECTED_TOOLS; explicit assertion for the layer contract.
    assert "abstract" not in EXPECTED_TOOLS
    assert "overview" not in EXPECTED_TOOLS
    assert "read" in EXPECTED_TOOLS


def test_sessions_require_session_id(test_ids):
    """tools/list without a session id is rejected."""
    growth = test_ids.identities["growth"]
    resp = httpx.post(
        f"{test_ids.server_url}/mcp",
        headers={"Authorization": f"Bearer {growth.api_key}", "Content-Type": "application/json",
                 "Accept": "application/json, text/event-stream"},
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        timeout=10,
    )
    assert resp.status_code == 400
    assert "session" in resp.text.lower()
