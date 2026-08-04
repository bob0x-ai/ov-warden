"""Policy-aware routing, fan-out, and merge for the proxy.

For each tool call the proxy:

1. Resolves the requested operation to a target scope (from args URI/path).
2. Evaluates policy for the resolved principal (capability + scope + layer).
3. For single-target operations, forwards to the owning OV user's pooled session.
4. For department-head cross-company awareness (search/find), fans out across
   permitted targets at their granted layers, then merges results labeled by
   source and layer, deduplicated by namespaced URI — never globally re-ranked.

Peer-private separation is a path-level obligation: OV's user keys can see all
peers under their own tree, so ancestor ``peers/`` summaries must be denied.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from ov_proxy.policy import Evaluation, Layer, Policy, Principal, Scope, ScopeKind
from ov_proxy.upstream import UpstreamCallResult, UpstreamPool


class ForbiddenError(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


_URI_USER_RE = re.compile(r"^viking://user/(?P<user>[^/]+)/")


def owning_user(uri: str) -> Optional[str]:
    """The OV user that owns the target URI's tree."""
    m = _URI_USER_RE.match(uri)
    return m.group("user") if m else None


@dataclass
class Target:
    user: str
    scope: Scope
    max_layer: Layer
    retrieval_mode: str = "auto"


class Router:
    """Decides which upstream target(s) a tool call may reach."""

    TOOL_CAPABILITY = {
        "read": "read",
        "list": "list",
        "grep": "grep",
        "glob": "glob",
        "find": "find",
        "search": "search",
        "recall": "recall",
        "remember": "write",
        "forget": "write",
        "add_resource": "write",
        "list_watches": "list",
        "cancel_watch": "write",
        "health": "read",
    }

    FAN_OUT_TOOLS = {"find", "search", "recall"}

    def __init__(self, policy: Policy, vault_users: Set[str], home_user: str = ""):
        self.policy = policy
        self.vault_users = vault_users
        self.home_user = home_user

    # -- capability mapping -------------------------------------------------

    def capability_for(self, tool: str) -> str:
        return self.TOOL_CAPABILITY.get(tool, "read")

    # -- single-target resolution --------------------------------------------

    def resolve_single_target(self, principal: Principal, tool: str, args: Dict[str, Any]) -> Target:
        """Resolve a single write/read/list operation to its target.

        Raises ForbiddenError when policy denies the operation.
        """
        capability = self.capability_for(tool)
        uri = self._target_uri(tool, args, principal)
        if not uri:
            raise ForbiddenError(f"no target URI for tool {tool}")
        eval_ = self.policy.evaluate(principal.name, capability, uri)
        if not eval_.allowed:
            raise ForbiddenError(
                f"{principal.name} is not allowed to {capability} {uri}"
                f" (role {principal.role})"
            )
        user = owning_user(uri)
        if not user or user not in self.vault_users:
            raise ForbiddenError(f"no vault target for {uri}")
        return Target(
            user=user,
            scope=eval_.scope,
            max_layer=eval_.max_layer or Layer.L2,
        )

    def _target_uri(self, tool: str, args: Dict[str, Any], principal: Principal) -> Optional[str]:
        if tool in ("read",):
            uris = args.get("uris") or []
            return uris[0] if uris else None
        if tool in ("list", "grep", "glob"):
            return args.get("uri")
        if tool in ("remember",):
            # Session ingestion is a home-scoped write; evaluate against the
            # principal's own memories root (worker/executive team-shared:home).
            return f"viking://user/{principal.department}/memories"
        if tool in ("forget",):
            return args.get("uri")
        if tool in ("add_resource",):
            return args.get("to") or args.get("parent")
        if tool in ("recall", "find", "search"):
            return args.get("target_uri") or self._home_dir(principal)
        return None

    def _home_dir(self, principal: Principal) -> str:
        return f"viking://user/{principal.department}/memories"

    # -- fan-out resolution (department_head cross-company awareness) ---------

    def fan_out_targets(self, principal: Principal, tool: str, args: Dict[str, Any]) -> List[Target]:
        """Enumerate the upstream targets a search/find/recall may reach."""
        capability = self.capability_for(tool)
        targets: List[Target] = []

        # Own team-shared + own peer-private at granted layer.
        own_team = self.policy.evaluate(
            principal.name, capability, f"viking://user/{principal.department}/memories/events"
        )
        if own_team.allowed:
            targets.append(Target(principal.department, own_team.scope, own_team.max_layer or Layer.L2))
        own_peer = self.policy.evaluate(
            principal.name, capability,
            f"viking://user/{principal.department}/peers/{principal.peer}/memories",
        )
        if own_peer.allowed:
            targets.append(Target(principal.department, own_peer.scope, own_peer.max_layer or Layer.L2))

        # Department head: management shared (L0) + every other department (L0).
        if principal.role == "department_head":
            mgmt = self.policy.evaluate(principal.name, capability, "viking://user/management/memories/events")
            if mgmt.allowed and "management" in self.vault_users:
                targets.append(Target("management", mgmt.scope, mgmt.max_layer or Layer.L0))
            for user in sorted(self.vault_users):
                if user in ("management", principal.department):
                    continue
                other = self.policy.evaluate(
                    principal.name, capability, f"viking://user/{user}/memories/events"
                )
                if other.allowed:
                    targets.append(Target(user, other.scope, other.max_layer or Layer.L0))

        # Executive: no automatic cross-company expansion.
        return targets


class ResultMerger:
    """Merge fan-out results: label source+layer, dedupe by URI, do not re-rank.

    Stock OV returns ``find``/``search`` results as a text block of the form::

        Found N item(s):

        - [memory 60%] viking://user/hackers/memories/events/x.md
            snippet line 1
            snippet line 2

        Use the read tool to expand a URI.

    Each ``- [type score%] URI`` entry (plus its indented snippet) is one item.
    """

    def __init__(self):
        self.seen: Set[str] = set()
        self.items: List[Dict[str, Any]] = []

    def add(self, source_user: str, layer: Layer, result: UpstreamCallResult) -> None:
        text = self._text(result)
        if not text:
            return
        for block in self._result_blocks(text):
            uri = block.get("uri")
            key = uri or block.get("raw", "")
            if key in self.seen:
                continue
            self.seen.add(key)
            self.items.append(
                {
                    "source": source_user,
                    "layer": layer.value,
                    "uri": uri,
                    "snippet": block.get("snippet", ""),
                    "raw": block.get("raw", ""),
                }
            )

    def merged_text(self) -> str:
        if not self.items:
            return "No matching context found."
        out = [f"Found {len(self.items)} item(s):", ""]
        for item in self.items:
            label = f"[{item['source']} · {item['layer']}]"
            head = item["raw"] or item["uri"] or ""
            out.append(f"- {label} {head}")
            if item.get("snippet"):
                for ln in item["snippet"].splitlines():
                    out.append(f"    {ln}")
            out.append("")
        out.append("Use the read tool to expand a URI.")
        return "\n".join(out)

    @staticmethod
    def _result_blocks(text: str) -> List[Dict[str, Any]]:
        """Split upstream result text into {uri, raw, snippet} items."""
        blocks: List[Dict[str, Any]] = []
        lines = text.splitlines()
        i = 0
        n = len(lines)
        while i < n:
            line = lines[i].rstrip()
            stripped = line.strip()
            # Item start: "- [memory 60%] viking://..."
            if stripped.startswith("- [") and "viking://" in line:
                uri = ResultMerger._extract_uri(line)
                raw = stripped
                snippet_lines: List[str] = []
                j = i + 1
                while j < n and (lines[j].startswith(" ") and lines[j].strip()):
                    snippet_lines.append(lines[j].strip())
                    j += 1
                blocks.append({"uri": uri, "raw": raw, "snippet": "\n".join(snippet_lines)})
                i = j
                continue
            i += 1
        return blocks

    @staticmethod
    def _extract_uri(line: str) -> Optional[str]:
        m = re.search(r"viking://[^\s]+", line)
        return m.group(0) if m else None

    @staticmethod
    def _text(result: UpstreamCallResult) -> str:
        if result.content:
            parts = [c.get("text", "") for c in result.content if c.get("type") == "text"]
            return "\n".join(parts)
        if isinstance(result.structured, dict):
            return str(result.structured.get("result", ""))
        return ""
