"""Authentication and principal resolution for the proxy.

V1 model (see design doc): all local agents share one proxy key; the declared
principal identity arrives in ``X-OpenViking-Account`` / ``X-OpenViking-User``
headers (as supplied by the native OpenViking provider). The proxy validates the
shared key, resolves the declared principal to a role/department in policy.yaml,
and denies unknown principals. These identity headers never pass upstream.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from ov_proxy.policy import Policy, Principal


class AuthError(Exception):
    def __init__(self, message: str, http_status: int = 401):
        super().__init__(message)
        self.http_status = http_status


@dataclass(frozen=True)
class AuthContext:
    principal: Principal
    account: Optional[str] = None


def validate_shared_key(provided: Optional[str], expected: str) -> None:
    if not provided or provided != expected:
        raise AuthError("Invalid or missing proxy API key", http_status=401)


def resolve_principal(policy: Policy, account: Optional[str], user: Optional[str]) -> AuthContext:
    if not user:
        raise AuthError("Missing declared principal (X-OpenViking-User)", http_status=403)
    principal = policy.resolve(user)
    if principal is None:
        raise AuthError(f"Unknown principal: {user}", http_status=403)
    return AuthContext(principal=principal, account=account)
