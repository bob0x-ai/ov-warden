"""Test-only MCP Streamable HTTP client for the stock OpenViking server.

Exposes enough of the MCP wire protocol to let integration tests assert the
protocol contract (session pinning, headers, tool surface) without hiding the
raw exchange. This is the same surface the proxy must present transparently.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import httpx

PROTOCOL_VERSION = "2025-06-18"


@dataclass
class McpResult:
    content: List[Dict[str, Any]]
    structured: Any
    is_error: bool = False
    raw: Any = None


@dataclass
class OvMcpClient:
    server_url: str
    api_key: str
    identity_headers: Dict[str, str] = field(default_factory=dict)
    _transport: httpx.Client = field(default_factory=lambda: httpx.Client(timeout=20))
    session_id: Optional[str] = None
    initialized: bool = False
    server_info: Optional[Dict[str, Any]] = None

    def initialize(self) -> Dict[str, Any]:
        hh, body = self._rpc(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "ov-policy-proxy-tests", "version": "0.1"},
                },
            },
            capture_headers=True,
        )
        sid = hh.get("mcp-session-id")
        if sid:
            self.session_id = sid
        msg = self._first_message(body)
        self.server_info = msg.get("result", {})
        self.initialized = True
        return self.server_info

    def notify_initialized(self) -> None:
        if not self.initialized:
            self.initialize()
        self._rpc({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def tools_list(self) -> List[Dict[str, Any]]:
        self.notify_initialized()
        msg = self._rpc_call("tools/list", {})
        return msg.get("result", {}).get("tools", [])

    def call(self, tool: str, args: Dict[str, Any]) -> McpResult:
        self.notify_initialized()
        msg = self._rpc_call("tools/call", {"name": tool, "arguments": args})
        if "error" in msg:
            return McpResult(content=[], structured=None, is_error=True, raw=msg["error"])
        result = msg.get("result", {})
        return McpResult(
            content=result.get("content", []),
            structured=result.get("structuredContent"),
            is_error=result.get("isError", False),
            raw=result,
        )

    def _rpc_call(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        hh, body = self._rpc(
            {"jsonrpc": "2.0", "id": 2, "method": method, "params": params},
            capture_headers=True,
        )
        return self._first_message(body)

    def _rpc(
        self,
        payload: Dict[str, Any],
        capture_headers: bool = False,
    ) -> tuple[Dict[str, str], str]:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        headers.update(self.identity_headers)
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        resp = self._transport.post(
            f"{self.server_url}/mcp", headers=headers, json=payload
        )
        if capture_headers:
            return dict(resp.headers), resp.text
        return {}, resp.text

    def _first_message(self, body: str) -> Dict[str, Any]:
        for line in body.splitlines():
            line = line.strip()
            if line.startswith("data: "):
                return json.loads(line[6:])
        return {}

    def close(self) -> None:
        self._transport.close()
