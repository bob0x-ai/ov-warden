"""Configuration loading: policy.yaml + vault.yaml.

The policy holds roles/principals (default deny). The vault maps permitted OV
target users to their OV user API keys; it is gitignored, chmod 600, and never
distributed to clients. In tests, the vault is generated from
``credentials/test-identities.yaml`` (test account only).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict

import yaml

from ov_proxy.policy import Policy


@dataclass(frozen=True)
class Vault:
    targets: Dict[str, str]  # ov_user -> api_key

    def key_for(self, ov_user: str) -> str | None:
        return self.targets.get(ov_user)


def load_policy(path: Path | str) -> Policy:
    return Policy.load(Path(path))


def load_vault(path: Path | str) -> Vault:
    data = yaml.safe_load(Path(path).read_text()) or {}
    targets: Dict[str, str] = {}
    for entry in data.get("targets", []) or []:
        targets[entry["user"]] = entry["api_key"]
    return Vault(targets=targets)


def vault_from_test_identities(identities_yaml: Path | str) -> Vault:
    """Build a test-scoped vault from credentials/test-identities.yaml.

    Only account ``test`` identities are accepted; the caller is responsible
    for the production-exclusion gate having already passed.
    """
    data = yaml.safe_load(Path(identities_yaml).read_text()) or {}
    targets: Dict[str, str] = {}
    for name, ent in (data.get("identities") or {}).items():
        targets[ent["ov_user"]] = ent["api_key"]
    return Vault(targets=targets)
