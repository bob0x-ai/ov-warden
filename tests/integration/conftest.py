"""Integration test fixtures for the ov-policy-proxy surface.

A session-scoped fixture starts the proxy service on :1934 (if not already
running) and terminates it at session end. Tests marked ``@pytest.mark.proxy``
then run against the real proxy; each test still guards with ``proxy_is_up`` so
the suite behaves correctly whether or not the service fixture ran.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from tests.support.ov_mcp import OvMcpClient

REPO = Path(__file__).resolve().parents[2]


def proxy_is_up(url: str) -> bool:
    try:
        resp = httpx.get(url.rstrip("/") + "/health", timeout=2)
        return resp.status_code == 200
    except Exception:
        return False


@pytest.fixture(scope="session", autouse=True)
def proxy_service(proxy_url):
    """Ensure the proxy is running on :1934 for the integration session."""
    if proxy_is_up(proxy_url):
        yield
        return

    env = dict(os.environ)
    env["OV_PROXY_TEST_VAULT"] = str(REPO / "credentials" / "test-identities.yaml")
    env.setdefault("OV_PROXY_POLICY", str(REPO / "tests" / "config" / "policy.test.yaml"))
    env.setdefault("OV_PROXY_PORT", proxy_url.rsplit(":", 1)[-1])
    env.setdefault("OV_PROXY_SHARED_KEY", "test-shared-proxy-key")
    proc = subprocess.Popen(
        [sys.executable, "-m", "ov_proxy"],
        cwd=str(REPO),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    deadline = time.time() + 30
    while time.time() < deadline:
        if proxy_is_up(proxy_url):
            break
        if proc.poll() is not None:
            out = proc.stdout.read().decode(errors="replace") if proc.stdout else ""
            raise RuntimeError(f"proxy failed to start: {out[-2000:]}")
        time.sleep(0.3)
    else:
        proc.terminate()
        raise RuntimeError("proxy did not become healthy within 30s")
    try:
        yield
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


@pytest.fixture()
def proxy_session(test_ids, proxy_url):
    """Open an MCP session through the proxy for a declared principal.

    The proxy authenticates a shared proxy credential and resolves the declared
    principal from X-OpenViking-* identity headers at session creation. Default
    principal is the growth-worker (worker role).
    """
    sess = _proxy_session_for(proxy_url, "growth-worker")
    yield sess
    sess.close()


def _proxy_session_for(proxy_url: str, principal: str):
    import os
    proxy_key = os.environ.get("OV_PROXY_TEST_KEY") or "test-shared-proxy-key"
    client = OvMcpClient(
        proxy_url,
        proxy_key,
        identity_headers={
            "X-OpenViking-Account": "test",
            "X-OpenViking-User": principal,
        },
    )
    client.initialize()
    return client


@pytest.fixture()
def dh_session(proxy_url):
    """Department-head session (hackers-head)."""
    sess = _proxy_session_for(proxy_url, "hackers-head")
    yield sess
    sess.close()


@pytest.fixture()
def exec_session(proxy_url):
    """Executive session (hikari)."""
    sess = _proxy_session_for(proxy_url, "hikari")
    yield sess
    sess.close()
