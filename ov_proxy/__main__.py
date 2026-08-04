"""Run the ov-policy-proxy service on :1934.

Config resolution order:
  OV_PROXY_POLICY        policy.yaml path
  OV_PROXY_VAULT         vault.yaml path
  OV_PROXY_SHARED_KEY    shared proxy credential (default: test-shared-proxy-key)
  OV_PROXY_UPSTREAM      upstream OV base URL (default http://127.0.0.1:1933)
  OV_PROXY_PORT          listen port (default 1934)
  OV_PROXY_TEST_VAULT    build vault from credentials/test-identities.yaml

Run:  .venv/bin/python -m ov_proxy
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

import uvicorn

from ov_proxy.config import load_policy, load_vault, vault_from_test_identities
from ov_proxy.policy import get_default_policy
from ov_proxy.server import build_proxy
from ov_proxy.upstream import UpstreamPool

logging.basicConfig(level=os.environ.get("OV_PROXY_LOG", "INFO"))


def main() -> None:
    repo = Path(__file__).resolve().parents[1]
    policy = load_policy(os.environ.get("OV_PROXY_POLICY") or get_default_policy_path(repo))
    if os.environ.get("OV_PROXY_TEST_VAULT"):
        vault = vault_from_test_identities(Path(os.environ["OV_PROXY_TEST_VAULT"]))
    else:
        vault = load_vault(os.environ.get("OV_PROXY_VAULT") or repo / "vault.yaml")
    upstream = os.environ.get("OV_PROXY_UPSTREAM", "http://127.0.0.1:1933")
    shared_key = os.environ.get("OV_PROXY_SHARED_KEY", "test-shared-proxy-key")

    pool = UpstreamPool(upstream, vault.targets)
    proxy = build_proxy(policy, pool, shared_key)
    app = proxy.app()
    host = os.environ.get("OV_PROXY_HOST", "127.0.0.1")
    port = int(os.environ.get("OV_PROXY_PORT", "1934"))
    uvicorn.run(app, host=host, port=port, log_level=os.environ.get("OV_PROXY_LOG", "info").lower())


def get_default_policy_path(repo: Path) -> Path:
    for candidate in (repo / "policy.yaml", repo / "tests" / "config" / "policy.test.yaml"):
        if candidate.exists():
            return candidate
    raise FileNotFoundError("no policy config found")


if __name__ == "__main__":
    main()
