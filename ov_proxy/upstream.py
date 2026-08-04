"""Upstream MCP client for the stock OpenViking server.

Because stock OV resolves identity at session creation (initialize) and pins it
for the session's lifetime (matrix item 15), the proxy must maintain ONE pooled
upstream MCP session per target OV user key. This module owns that pool.

The client speaks the same wire protocol as the test harness client
(``tests/support/ov_mcp.py``) so the proxy is transparent.
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass
from typing import Any, Dict, Optional

import httpx

logger = logging.getLogger("ov_proxy.upstream")

PROTOCOL_VERSION = "2025-06-18"


@dataclass
class UpstreamCallResult:
    ok: bool
    is_error: bool = False
    content: Optional[list] = None
    structured: Any = None
    raw: Any = None
    http_status: Optional[int] = None
    error_message: str = ""


class UpstreamSession:
    """A single upstream MCP session pinned to one OV user key."""

    def __init__(self, server_url: str, api_key: str, timeout: float = 30.0):
        self.server_url = server_url
        self.api_key = api_key
        self.session_id: Optional[str] = None
        self.initialized = False
        self._http = httpx.AsyncClient(timeout=timeout)
        self._init_lock = asyncio.Lock()
        self._call_lock = asyncio.Lock()

    def _headers(self, with_session: bool = True) -> Dict[str, str]:
        h = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if with_session and self.session_id:
            h["Mcp-Session-Id"] = self.session_id
        return h

    @staticmethod
    def _first_message(body: str) -> Dict[str, Any]:
        for line in body.splitlines():
            line = line.strip()
            if line.startswith("data: "):
                return json.loads(line[6:])
        return {}

    async def _rpc(self, payload: Dict[str, Any]) -> tuple[Dict[str, str], str]:
        resp = await self._http.post(
            f"{self.server_url}/mcp", headers=self._headers(), json=payload
        )
        return dict(resp.headers), resp.text

    async def initialize(self) -> bool:
        async with self._init_lock:
            if self.initialized:
                return True
            headers, body = await self._rpc(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": {},
                        "clientInfo": {"name": "ov-policy-proxy", "version": "0.1"},
                    },
                }
            )
            sid = headers.get("mcp-session-id")
            if not sid:
                logger.warning("initialize returned no session id: %s", body[:200])
                return False
            self.session_id = sid
            self.initialized = True
            # Send notifications/initialized to complete the handshake.
            try:
                await self._http.post(
                    f"{self.server_url}/mcp",
                    headers=self._headers(),
                    json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                )
            except Exception:
                pass
            return True

    async def tools_list(self) -> list[Dict[str, Any]]:
        await self.initialize()
        _, body = await self._rpc(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
        )
        msg = self._first_message(body)
        return msg.get("result", {}).get("tools", [])

    async def call(self, tool: str, args: Dict[str, Any]) -> UpstreamCallResult:
        # Stock OV serves one pending request per MCP session at a time; a
        # second concurrent POST on the same session hangs (its SSE response is
        # starved). Serialize calls per session.
        async with self._call_lock:
            await self.initialize()
            return await self._call_unlocked(tool, args)

    async def _call_unlocked(self, tool: str, args: Dict[str, Any]) -> UpstreamCallResult:
        try:
            _, body = await self._rpc(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": tool, "arguments": args},
                }
            )
        except httpx.HTTPStatusError as e:
            return UpstreamCallResult(ok=False, http_status=e.response.status_code,
                                      error_message=f"upstream HTTP {e.response.status_code}")
        except Exception as e:
            return UpstreamCallResult(ok=False, error_message=str(e))
        msg = self._first_message(body)
        if "error" in msg:
            err = msg["error"]
            return UpstreamCallResult(
                ok=False, is_error=True,
                error_message=err.get("message", ""),
                raw=err,
            )
        result = msg.get("result", {})
        return UpstreamCallResult(
            ok=True,
            is_error=result.get("isError", False),
            content=result.get("content"),
            structured=result.get("structuredContent"),
            raw=result,
        )

    async def aclose(self) -> None:
        await self._http.aclose()


class UpstreamPool:
    """One pooled session per OV user key."""

    def __init__(self, server_url: str, keys: Dict[str, str], timeout: float = 30.0):
        self.server_url = server_url
        self.keys = keys
        self.timeout = timeout
        self._sessions: Dict[str, UpstreamSession] = {}
        self._locks: Dict[str, asyncio.Lock] = {}
        self._tools_cache: Optional[list[Dict[str, Any]]] = None

    def _lock(self, user: str) -> asyncio.Lock:
        return self._locks.setdefault(user, asyncio.Lock())

    async def session(self, user: str) -> UpstreamSession:
        async with self._lock(user):
            if user not in self._sessions:
                key = self.keys.get(user)
                if not key:
                    raise KeyError(f"no vault key for target OV user {user!r}")
                self._sessions[user] = UpstreamSession(self.server_url, key, self.timeout)
            return self._sessions[user]

    async def tools(self) -> list[Dict[str, Any]]:
        if self._tools_cache is not None:
            return self._tools_cache
        first_user = next(iter(self.keys), None)
        if first_user is None:
            return []
        sess = await self.session(first_user)
        self._tools_cache = await sess.tools_list()
        return self._tools_cache

    async def call(self, user: str, tool: str, args: Dict[str, Any]) -> UpstreamCallResult:
        sess = await self.session(user)
        return await sess.call(tool, args)

    async def aclose(self) -> None:
        for sess in self._sessions.values():
            await sess.aclose()
