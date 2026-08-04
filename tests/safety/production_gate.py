"""Production-exclusion safety gate for ov-policy-proxy tests.

Every pytest session that imports this package MUST pass the gate before any
test body runs. The gate scans test config, vault, credentials, target URIs,
and env vars for references to the production ``neurosovereign`` account and
verifies that every API key found decodes to the ``test`` account.

Structured data files (YAML/JSON) are parsed and their values walked, so
documentation comments inside them never trip the gate. Plain-text data files
(e.g. legacy CLI configs) are scanned raw for key tokens and account ids.

Failure is a hard abort (exits nonzero), not a warning. See AGENTS.md
"Non-negotiable safety gates".
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

import yaml

PRODUCTION_ACCOUNT = "neurosovereign"
TEST_ACCOUNT = "test"
TEST_SERVER_URL = "http://127.0.0.1:1933"

# OV api keys are dot-separated base64(account).base64(user).hexsignature.
_KEY_RE = re.compile(r"[A-Za-z0-9+/=_-]+\.[A-Za-z0-9+/=_-]+\.[0-9a-fA-F]{40,}")

_REPO_ROOT = Path(__file__).resolve().parents[2]

# Data files only. Test source code legitimately names the production account
# in assertions (e.g. asserting a header does NOT contain it), so .py files are
# never scanned. The gate covers config, vault, credentials, and target URIs.
_TEST_PATHS = (
    _REPO_ROOT / "credentials",
    _REPO_ROOT / "policy.yaml",
    _REPO_ROOT / "policy.test.yaml",
    _REPO_ROOT / "vault.yaml",
    _REPO_ROOT / "vault.test.yaml",
    _REPO_ROOT / "tests" / "config",
)
_ENV_VARS = ("OPENVIKING_API_KEY", "OPENVIKING_PUBLIC_BASE_URL")

_STRUCTURED_SUFFIXES = {".yaml", ".yml", ".json"}


@dataclass(frozen=True)
class GateFailure:
    source: str
    detail: str


def _decode_b64(s: str) -> str | None:
    s = s.strip("= ")
    if s in ("", "null", "None", "~"):
        return None
    try:
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (binascii.Error, ValueError):
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def key_account(api_key: str) -> str | None:
    """Return the decoded account segment of an OV api key, or None."""
    parts = api_key.split(".")
    if len(parts) != 3:
        return None
    return _decode_b64(parts[0])


def _check_key(value: str, source: str, failures: list[GateFailure]) -> None:
    acct = key_account(value)
    if acct is not None and acct != TEST_ACCOUNT:
        failures.append(
            GateFailure(source, f"api key decodes to account {acct!r}, not {TEST_ACCOUNT!r}")
        )


def _check_account_field(value: Any, source: str, failures: list[GateFailure]) -> None:
    if isinstance(value, str) and value == PRODUCTION_ACCOUNT:
        failures.append(GateFailure(source, f"references production account {PRODUCTION_ACCOUNT!r}"))


def _check_server_url(value: Any, source: str, failures: list[GateFailure]) -> None:
    if isinstance(value, str) and PRODUCTION_ACCOUNT in value:
        failures.append(GateFailure(source, "server/URL references production account"))


def _walk_structured(data: Any, source: str, failures: list[GateFailure]) -> None:
    if isinstance(data, dict):
        for key, value in data.items():
            if key in ("account", "account_id") or (isinstance(key, str) and "account" in key):
                _check_account_field(value, source, failures)
            if isinstance(key, str) and "url" in key.lower() or "server" in key.lower():
                _check_server_url(value, source, failures)
            if isinstance(key, str) and ("key" in key.lower() or "token" in key.lower()):
                if isinstance(value, str):
                    _check_key(value, source, failures)
            if isinstance(value, str) and _KEY_RE.fullmatch(value):
                _check_key(value, source, failures)
            _walk_structured(value, source, failures)
    elif isinstance(data, list):
        for item in data:
            _walk_structured(item, source, failures)
    elif isinstance(data, str):
        # Bare structured strings: a key or a URI mentioning production.
        if _KEY_RE.fullmatch(data):
            _check_key(data, source, failures)
        if PRODUCTION_ACCOUNT in data:
            failures.append(GateFailure(source, f"references production account {PRODUCTION_ACCOUNT!r}"))


def scan_structured(text: str, source: str) -> list[GateFailure]:
    failures: list[GateFailure] = []
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        # Fall back to raw scan for non-YAML text (should not happen for a
        # file with a structured suffix, but stay safe).
        return scan_text(text, source)
    if data is None:
        return failures
    _walk_structured(data, source, failures)
    return failures


def scan_text(text: str, source: str) -> list[GateFailure]:
    failures: list[GateFailure] = []
    if PRODUCTION_ACCOUNT in text:
        failures.append(GateFailure(source, f"references production account {PRODUCTION_ACCOUNT!r}"))
    for key in _KEY_RE.findall(text):
        _check_key(key, source, failures)
    return failures


def scan_file(path: Path) -> list[GateFailure]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [GateFailure(str(path), "unreadable file")]
    if path.suffix in _STRUCTURED_SUFFIXES:
        return scan_structured(text, str(path))
    return scan_text(text, str(path))


def scan_env() -> list[GateFailure]:
    failures: list[GateFailure] = []
    for name in _ENV_VARS:
        val = os.environ.get(name)
        if not val:
            continue
        failures.extend(scan_text(val, f"env:{name}"))
        if PRODUCTION_ACCOUNT in val:
            failures.append(
                GateFailure(f"env:{name}", f"references production account {PRODUCTION_ACCOUNT!r}")
            )
    return failures


def scan_targets() -> list[GateFailure]:
    failures: list[GateFailure] = []
    url = os.environ.get("OV_PROXY_TEST_UPSTREAM", TEST_SERVER_URL)
    if PRODUCTION_ACCOUNT in url:
        failures.append(GateFailure("OV_PROXY_TEST_UPSTREAM", "target URI references production account"))
    return failures


def run_gate() -> list[GateFailure]:
    failures: list[GateFailure] = []
    for path in _TEST_PATHS:
        if path.is_file():
            failures.extend(scan_file(path))
        elif path.is_dir():
            for p in sorted(path.rglob("*")):
                if p.is_file():
                    failures.extend(scan_file(p))
    failures.extend(scan_env())
    failures.extend(scan_targets())
    # Deduplicate identical findings from the structured walker.
    seen: set[tuple[str, str]] = set()
    unique: list[GateFailure] = []
    for f in failures:
        key = (f.source, f.detail)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def assert_gate_passes() -> None:
    failures = run_gate()
    if not failures:
        return
    lines = ["Production-exclusion gate FAILED — refusing to run proxy tests:", ""]
    for f in failures:
        lines.append(f"  {f.source}: {f.detail}")
    lines.append("")
    lines.append(
        "Test config, vault, credentials, env, and target URIs must reference only the "
        f"{TEST_ACCOUNT!r} account on the test server. Fix the offending file or unset the "
        "env var, then re-run."
    )
    print("\n".join(lines), file=sys.stderr)
    sys.exit(2)
