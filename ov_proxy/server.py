"""Transparent MCP Streamable HTTP proxy (service on :1934).

Mirrors stock OV's wire behavior (/mcp, SSE events, mcp-session-id header,
401 on bad key, 400 on missing session) while adding shared-key auth, principal
resolution from identity headers, policy evaluation, and fan-out/merge.

Identity is resolved at session creation (initialize): the declared principal
is captured from X-OpenViking-Account/User headers and bound to the session.
Those headers are never forwarded upstream.
"""

from __future__ import annotations

import asyncio
import json
import logging
import secrets
import time
from typing import Any, Dict, Optional

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from ov_proxy.auth import AuthError, resolve_principal, validate_shared_key
from ov_proxy.policy import Layer, Policy
from ov_proxy.routing import ForbiddenError, ResultMerger, Router
from ov_proxy.upstream import UpstreamPool

logger = logging.getLogger("ov_proxy.server")

PROTOCOL_VERSION = "2025-06-18"
SESSION_TTL_SECONDS = 3600


class _Session:
    __slots__ = ("id", "principal", "account", "created")

    def __init__(self, sid: str, principal, account: Optional[str]):
        self.id = sid
        self.principal = principal
        self.account = account
        self.created = time.time()


def _sse(payload: Dict[str, Any]) -> str:
    return f"event: message\ndata: {json.dumps(payload)}\n\n"


def _result_message(req_id: Any, result: Dict[str, Any]) -> str:
    return _sse({"jsonrpc": "2.0", "id": req_id, "result": result})


def _error_message(req_id: Any, code: int, message: str) -> str:
    return _sse({"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}})


class PolicyProxy:
    def __init__(
        self,
        policy: Policy,
        pool: UpstreamPool,
        shared_key: str,
        vault_users: set[str],
    ):
        self.policy = policy
        self.pool = pool
        self.shared_key = shared_key
        self.router = Router(policy, vault_users)
        self.sessions: Dict[str, _Session] = {}
        self._gc_lock = asyncio.Lock()

    # ------------------------------------------------------------------ app
    def app(self) -> Starlette:
        return Starlette(
            routes=[
                Route("/health", self._health),
                Route("/mcp", self._mcp, methods=["POST", "GET"]),
            ],
            exception_handlers={},
        )

    async def _health(self, request: Request) -> Response:
        return JSONResponse({"status": "ok", "healthy": True, "service": "ov-policy-proxy"})

    # ---------------------------------------------------------------- helpers
    def _session_for(self, request: Request) -> Optional[_Session]:
        sid = request.headers.get("mcp-session-id")
        if not sid:
            return None
        return self.sessions.get(sid)

    async def _auth(self, request: Request) -> Any:
        """Validate shared key + resolve principal. Returns principal."""
        auth = request.headers.get("authorization", "")
        provided = auth[7:] if auth.lower().startswith("bearer ") else None
        validate_shared_key(provided, self.shared_key)
        account = request.headers.get("x-openviking-account")
        user = request.headers.get("x-openviking-user")
        return resolve_principal(self.policy, account, user).principal

    # -------------------------------------------------------------- transport
    async def _mcp(self, request: Request) -> Response:
        if request.method == "GET":
            return await self._mcp_get(request)
        return await self._mcp_post(request)

    async def _mcp_get(self, request: Request) -> Response:
        # SSE resume stream for an existing session. Minimal keep-alive stream;
        # our clients primarily use POST. Mirrors OV's persistent stream shape.
        sid = request.headers.get("mcp-session-id")
        if not sid or sid not in self.sessions:
            return Response(status_code=404, content="Session not found")

        async def event_stream():
            try:
                while True:
                    yield ": keep-alive\n\n"
                    await asyncio.sleep(15)
            except asyncio.CancelledError:
                return

        return StreamingResponse(
            event_stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "Connection": "keep-alive"},
        )

    async def _mcp_post(self, request: Request) -> Response:
        accept = request.headers.get("accept", "")
        if "text/event-stream" not in accept:
            return Response(
                content=json.dumps({
                    "jsonrpc": "2.0", "id": "server-error",
                    "error": {"code": -32600, "message": "Not Acceptable: Client must accept text/event-stream"},
                }),
                status_code=406,
                media_type="application/json",
            )
        try:
            body = await request.json()
        except Exception:
            return Response(
                content=json.dumps({"jsonrpc": "2.0", "id": "server-error",
                                    "error": {"code": -32700, "message": "Parse error"}}),
                status_code=400, media_type="application/json",
            )

        if isinstance(body, list):
            body = body[0] if body else {}

        method = body.get("method")
        req_id = body.get("id")
        if method == "initialize":
            return await self._initialize(request, body, req_id)
        if method in ("notifications/initialized", "notifications/cancelled"):
            return Response(status_code=202)
        if method == "ping":
            return Response(content=_result_message(req_id, {}), media_type="text/event-stream",
                            headers={"Cache-Control": "no-cache"})
        if method in ("tools/list", "tools/call"):
            return await self._authorized_rpc(request, body, req_id, method)
        # Unknown method.
        return Response(content=_error_message(req_id, -32601, "Method not found"),
                        media_type="text/event-stream", headers={"Cache-Control": "no-cache"})

    async def _initialize(self, request: Request, body: Dict[str, Any], req_id: Any) -> Response:
        try:
            principal = await self._auth(request)
        except AuthError as e:
            return Response(
                content=json.dumps({
                    "jsonrpc": "2.0", "id": None,
                    "error": {"code": -32001, "message": e.args[0]},
                }),
                status_code=e.http_status, media_type="application/json",
            )
        sid = secrets.token_hex(16)
        account = request.headers.get("x-openviking-account")
        self.sessions[sid] = _Session(sid, principal, account)

        client_version = (body.get("params") or {}).get("protocolVersion", PROTOCOL_VERSION)
        result = {
            "protocolVersion": client_version,
            "capabilities": {
                "experimental": {},
                "prompts": {"listChanged": False},
                "resources": {"subscribe": False, "listChanged": False},
                "tools": {"listChanged": False},
            },
            "serverInfo": {"name": "openviking", "version": "1.29.0"},
        }
        return Response(
            content=_result_message(req_id, result),
            media_type="text/event-stream",
            headers={"mcp-session-id": sid, "Cache-Control": "no-cache"},
        )

    async def _authorized_rpc(self, request: Request, body: Dict[str, Any], req_id: Any, method: str) -> Response:
        session = self._session_for(request)
        if session is None:
            return Response(
                content=json.dumps({"jsonrpc": "2.0", "id": "server-error",
                                    "error": {"code": -32600, "message": "Bad Request: Missing session ID"}}),
                status_code=400, media_type="application/json",
            )
        if method == "tools/list":
            tools = await self.pool.tools()
            return Response(content=_result_message(req_id, {"tools": tools}),
                            media_type="text/event-stream", headers={"Cache-Control": "no-cache"})

        params = body.get("params") or {}
        tool = (params.get("name") or "").strip()
        args = params.get("arguments") or {}
        return await self._call_tool(session, req_id, tool, args)

    async def _call_tool(self, session: _Session, req_id: Any, tool: str, args: Dict[str, Any]) -> Response:
        try:
            result = await self._dispatch(session, tool, args)
        except ForbiddenError as e:
            result = {"content": [{"type": "text", "text": f"Forbidden: {e.message}"}],
                      "isError": True}
        except Exception as e:  # pragma: no cover - defensive
            logger.exception("tool dispatch failed for %s", tool)
            result = {"content": [{"type": "text", "text": f"Proxy error: {e}"}], "isError": True}
        return Response(content=_result_message(req_id, result),
                        media_type="text/event-stream", headers={"Cache-Control": "no-cache"})

    # ---------------------------------------------------------------- dispatch
    async def _dispatch(self, session: _Session, tool: str, args: Dict[str, Any]) -> Dict[str, Any]:
        principal = session.principal

        if tool == "health":
            return await self._forward_any(principal, tool, args)

        if tool in Router.FAN_OUT_TOOLS:
            targets = self.router.fan_out_targets(principal, tool, args)
            if not targets:
                return self._forbidden("no fan-out targets authorized")
            return await self._fan_out(tool, args, targets)

        target = self.router.resolve_single_target(principal, tool, args)
        # Layer ceiling for read: full content is L2; L0/L1 grants must not
        # leak it through the read tool.
        if tool == "read" and target.max_layer != Layer.L2:
            return self._forbidden(
                f"{principal.name} (role {principal.role}) may only read {target.max_layer.value} "
                f"from {target.scope.describe()}, not full content"
            )
        res = await self.pool.call(target.user, tool, args)
        return self._upstream_result(res)

    async def _forward_any(self, principal, tool: str, args: Dict[str, Any]) -> Dict[str, Any]:
        first = next(iter(self.pool.keys), None)
        if not first:
            return self._forbidden("no upstream configured")
        res = await self.pool.call(first, tool, args)
        return self._upstream_result(res)

    async def _fan_out(self, tool: str, args: Dict[str, Any], targets) -> Dict[str, Any]:
        from ov_proxy.upstream import UpstreamCallResult

        async def one(target) -> tuple:
            scoped_args = dict(args)
            # Scope the query to the approved root and granted layers.
            if tool in ("find", "search") and args.get("target_uri") in (None, ""):
                scoped_args["target_uri"] = self._target_root(target.scope)
            scoped_args["level"] = self._level_list(target.max_layer)
            res = await self.pool.call(target.user, tool, scoped_args)
            return target, res

        results = await asyncio.gather(*(one(t) for t in targets), return_exceptions=True)
        merger = ResultMerger()
        for target, res in results:
            if isinstance(res, Exception):
                continue
            merger.add(target.user, target.max_layer, res)
        if not merger.items:
            return {"content": [{"type": "text", "text": "No matching context found."}],
                    "isError": False}
        return {"content": [{"type": "text", "text": merger.merged_text()}], "isError": False}

    @staticmethod
    def _target_root(scope) -> str:
        if scope is None:
            return ""
        if scope.kind.value == "peer_private":
            return f"viking://user/{scope.user}/peers/{scope.peer}/memories"
        if scope.kind.value == "management_shared":
            return "viking://user/management/memories/events"
        if scope.kind.value == "confidential":
            return f"viking://user/{scope.user}/memories/confidential"
        return f"viking://user/{scope.user}/memories/events"

    @staticmethod
    def _level_list(layer: Layer) -> list[int]:
        return {"L0": [0], "L1": [0, 1], "L2": [0, 1, 2]}[layer.value]

    @staticmethod
    def _upstream_result(res) -> Dict[str, Any]:
        if not res.ok:
            return {"content": [{"type": "text", "text": f"Upstream error: {res.error_message}"}],
                    "isError": True}
        return {"content": res.content or [{"type": "text", "text": ""}],
                "structuredContent": res.structured, "isError": res.is_error}

    @staticmethod
    def _forbidden(message: str) -> Dict[str, Any]:
        return {"content": [{"type": "text", "text": f"Forbidden: {message}"}], "isError": True}


def build_proxy(policy: Policy, pool: UpstreamPool, shared_key: str) -> PolicyProxy:
    vault_users = set(pool.keys)
    return PolicyProxy(policy=policy, pool=pool, shared_key=shared_key, vault_users=vault_users)
