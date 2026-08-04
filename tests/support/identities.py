"""Test-only identity loading.

The canonical test credential source is ``credentials/test-identities.yaml``
(account ``test``, server ``http://127.0.0.1:1933``). The ``ov_peer`` labels
identify synthetic fixture principals, NOT extra OV users.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict

import yaml

_REPO_ROOT = Path(__file__).resolve().parents[2]
_CREDENTIALS = _REPO_ROOT / "credentials" / "test-identities.yaml"


@dataclass(frozen=True)
class TestIdentity:
    name: str
    ov_user: str
    api_key: str
    ov_peer: str | None = None


@dataclass(frozen=True)
class TestIdentities:
    account: str
    server_url: str
    identities: Dict[str, TestIdentity]
    fixture_principals: Dict[str, TestIdentity]

    def identity(self, name: str) -> TestIdentity:
        return self.identities[name]


def load_test_identities() -> TestIdentities:
    data = yaml.safe_load(_CREDENTIALS.read_text())
    identities = {
        name: TestIdentity(name=name, ov_user=ent["ov_user"], api_key=ent["api_key"], ov_peer=ent.get("ov_peer"))
        for name, ent in data["identities"].items()
    }
    fixture_principals = {
        name: TestIdentity(name=name, ov_user=ent["ov_user"], api_key=ent["api_key"], ov_peer=ent.get("ov_peer"))
        for name, ent in data.get("fixture_principals", {}).items()
    }
    return TestIdentities(
        account=data["account"],
        server_url=data["server_url"],
        identities=identities,
        fixture_principals=fixture_principals,
    )
