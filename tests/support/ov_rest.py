"""Test-only REST client for the stock OpenViking server.

The CLI talks to ``/api/v1/*`` with ``X-API-Key`` + ``X-OpenViking-Account`` /
``X-OpenViking-User`` headers. The test harness uses these endpoints for
deterministic fixture creation/teardown at exact URIs. Production account and
server are prohibited; callers pass test identities only.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict

import httpx

from tests.support.identities import TestIdentity

API = "/api/v1"


class OvRestError(RuntimeError):
    def __init__(self, message: str, code: str | None = None):
        super().__init__(message)
        self.code = code


@dataclass
class RestClient:
    server_url: str
    account: str
    identity: TestIdentity

    def _headers(self) -> Dict[str, str]:
        return {
            "X-API-Key": self.identity.api_key,
            "X-OpenViking-Account": self.account,
            "X-OpenViking-User": self.identity.ov_user,
        }

    def _url(self, path: str) -> str:
        return f"{self.server_url}{API}{path}"

    def _check(self, resp: httpx.Response) -> Any:
        if resp.status_code >= 400:
            try:
                body = resp.json()
                err = body.get("error", {})
                raise OvRestError(
                    f"{err.get('message', resp.text)}", err.get("code")
                )
            except ValueError:
                raise OvRestError(resp.text)
        data = resp.json()
        if data.get("status") == "error":
            err = data.get("error", {})
            raise OvRestError(err.get("message", str(data)), err.get("code"))
        return data.get("result")

    def mkdir(self, uri: str, recursive: bool = False) -> Any:
        resp = httpx.post(
            self._url("/fs/mkdir"),
            headers=self._headers(),
            json={"uri": uri, "recursive": recursive},
            timeout=20,
        )
        return self._check(resp)

    def write(self, uri: str, content: str, mode: str = "create", wait: bool = True) -> Any:
        resp = httpx.post(
            self._url("/content/write"),
            headers=self._headers(),
            json={"uri": uri, "content": content, "mode": mode, "wait": wait},
            timeout=60,
        )
        return self._check(resp)

    def ls(self, uri: str, recursive: bool = False) -> Any:
        resp = httpx.get(
            self._url("/fs/ls"),
            headers=self._headers(),
            params={"uri": uri, "recursive": str(recursive).lower()},
            timeout=20,
        )
        return self._check(resp)

    def delete(self, uri: str, recursive: bool = False) -> Any:
        resp = httpx.request(
            "DELETE",
            self._url("/fs"),
            headers=self._headers(),
            params={"uri": uri, "recursive": str(recursive).lower()},
            timeout=20,
        )
        return self._check(resp)

    def stat(self, uri: str) -> Any:
        resp = httpx.get(
            self._url("/fs/stat"),
            headers=self._headers(),
            params={"uri": uri},
            timeout=20,
        )
        return self._check(resp)

    def exists(self, uri: str) -> bool:
        try:
            self.stat(uri)
            return True
        except OvRestError:
            return False

    def list_uris(self, uri: str, recursive: bool = False) -> list[str]:
        entries = self.ls(uri, recursive=recursive) or []
        return [e["uri"] for e in entries]
