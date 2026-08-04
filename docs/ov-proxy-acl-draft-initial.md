# OpenViking Policy Proxy — Role-Based ACL Design

**Date:** 2026-08-04  
**Status:** Design agreed; implementation not started

## Objective

Build `ov-policy-proxy`: an ACL-aware, MCP-aware proxy in front of a stock,
localhost, `api_key`-mode OpenViking (OV).

The proxy gives NeuroSovereign agents the right memory visibility for their
organizational role without forking OV or changing Hermes' protocol. OV remains
vanilla. The proxy is the single policy-enforcement point.

The primary goal is **role-based access control (RBAC)**, not a growing list of
per-agent exceptions. Roles define ordinary access. Agents are assigned a role,
a department, and only rare explicit exception grants. This keeps the policy
legible as the agent fleet grows.

## Design principles

1. **Organization-aware, not universally isolated.** Department heads need a
   lightweight view of what is happening across the company. Workers do not.
2. **Private means private.** An agent's peer-private memories are never visible
   to another agent merely because they share a department or because one is the
   department head.
3. **Layers are disclosure ceilings.** Access is constrained both by a memory
   scope and by the greatest OV layer a role may receive: L0, L1, or L2.
4. **Confidentiality is a storage boundary.** Sensitive material goes to an
   explicit confidential scope. It is not a label retroactively applied to
   ordinary shared memories.
5. **Least surprise in retrieval.** `search` and `find` naturally include the
   cross-company L0 context useful to department heads. Agents should not need
   to remember a special `company_awareness` query.
6. **Access and context injection are separate.** Permission to retrieve a
   scope does not mean that scope is automatically injected into every session.

## Terms

### Principal

An authenticated calling agent/process. A principal has a role and a home
department. Examples: `hikari`, `yan`, a future Hackers department head.

### Role

A reusable access template. The initial roles are:

- `worker`
- `department_head`
- `executive`

Role policies are parameterized by the principal's home department. For example,
a `department_head` assigned to `growth` gets full access to Growth's ordinary
shared scope and only L0 awareness of other departments.

### Scope

A path class with a purpose and independent ACL. Conceptual paths below use
`<department>` for OV users such as `growth`, `hackers`, `persona`, or
`management`.

- **Team shared:** `viking://user/neurosovereign/<department>/memories/**`
  - Durable operating knowledge for the department.
- **Peer private:**
  `viking://user/neurosovereign/<department>/peers/<principal>/memories/**`
  - The owning agent's private working memory.
- **Management shared:**
  `viking://user/neurosovereign/management/memories/**`
  - Company decisions, operating context, and management work.
- **Department confidential:**
  `viking://user/neurosovereign/<department>/confidential/**`
  - Deliberately stored sensitive material for a department.

The exact OV paths may be normalized during implementation. The scope boundary,
not the spelling, is the contract.

### OV layers

- **L0 / abstract:** short relevance summary.
- **L1 / overview:** planning-level information.
- **L2 / details:** full original content.

A layer grant is a maximum disclosure level. A principal with L0 access must not
obtain L1/L2 through `read`, directory summaries, search snippets, metadata, or
any other route.

## Role policy

### `worker`

A worker may:

- Read and write its own department's team-shared scope at L2.
- Read and write its own peer-private scope at L2.

A worker may not:

- Read another agent's peer-private scope, including peers in its own department.
- Read management shared material.
- Read another department's shared material.
- Read or write any confidential scope unless an exceptional grant is made.

### `department_head`

A department head may:

- Read and write its own department's team-shared scope at L2.
- Read and write its own peer-private scope at L2.
- Search and find its own team's shared material at L2.
- Search and find all other departments' ordinary team-shared material at L0.
- Search and find management shared material at L0.
- Read and write its own department's confidential scope at L2.

A department head may not:

- Read another agent's peer-private memories at any layer.
- Obtain L1 or L2 from Management or another department's ordinary shared scope
  through its default role.
- Access another department's confidential scope unless explicitly granted.

Cross-company L0 is deliberate organizational awareness. It informs decisions
and coordination; it is not full evidence. Results must name their source and
layer, for example `Management · L0 abstract` or `Hackers · L0 abstract`.

### `executive`

The executive role is initially assigned to Hikari.

An executive may:

- Read and write Management shared and its own peer-private scope at L2.
- Read all ordinary team-shared scopes at L2 on deliberate request.
- Read all peer-private scopes at L2 on deliberate request.
- Read and write all department-confidential scopes at L2.

Broad access is not broad automatic injection. Default context loading remains
limited to the executive's own private and Management shared material. Company-
wide retrieval is manual, task-specific, or delivered through a deliberately
configured briefing.

### Exceptional grants

Roles are the default. An exception grant is allowed only when a specific,
reviewable need exists—for example, a named executive needs access to a second
department's confidential scope. Exceptions must be additive, explicit, and
narrow. Do not encode routine organization structure as per-agent exceptions.

## Authorization model

The conceptual authorization unit is:

```text
Grant(role, scope, capabilities, max_layer, retrieval_mode)
```

- **capabilities:** `read`, `write`, `search`, `find`, `list`, `grep`, `glob`,
  `remember`, `forget`, `add_resource`, and session operations as applicable.
- **max_layer:** `L0`, `L1`, or `L2`.
- **retrieval_mode:** `auto`, `briefing`, or `manual`. This controls injection
  and retrieval defaults; it is not a substitute for access control.

The proxy resolves a request as:

```text
client credential → fixed principal → role + department + exception grants
  → allowed scopes + capability + layer ceiling + retrieval mode
```

The proxy then uses the appropriate OV upstream key for the allowed target.

## Authentication and trust boundary

### V1: shared proxy credential on a trusted host

All local agents use one proxy key as `OPENVIKING_API_KEY`. Hermes' native
OpenViking provider supplies the preconfigured account/user/agent identity with
each request; the proxy resolves that declared principal to its role and home
department, then applies the role policy.

This is an intentional trusted-host design. A caller holding the shared key can
technically forge another principal's identity headers. That is not considered a
material operational threat in v1 because agents run on the same trusted host,
use the native provider rather than hand-crafted HTTP, and already share a Unix
trust boundary: a malicious process with arbitrary local filesystem access could
also read individual profile credentials.

The protection provided in v1 is against normal agent behavior, accidental
cross-team retrieval, and incorrect use of memory tools. It is not a defense
against a malicious same-host process with arbitrary code, network, or
filesystem access.

The shared credential is preferred because it removes a proven configuration
failure mode: per-agent OV keys and environment precedence caused OpenCode to
operate under the wrong OV identity. One stable `OPENVIKING_API_KEY` for every
client keeps client wiring simple; identity and authorization are centralized in
the proxy policy rather than distributed across fragile key/config combinations.

Proxy requirements in v1:

1. Validate the shared proxy key.
2. Read the declared principal identity from the configured OpenViking identity
   headers and resolve its role/department in `policy.yaml`.
3. Deny unknown principals and default-deny any scope/capability not granted by
   the resolved role.
4. Strip inbound identity headers before the upstream OV call.
5. Hold per-target OV keys in the vault and substitute the selected target key
   only after authorization. OV remains in `api_key` mode.
6. Bind the proxy and upstream OV to localhost/firewalled interfaces; do not
   expose their credentials or endpoints externally.

### Later hardening: principal-bound proxy credentials

If agents later receive meaningful isolation boundaries—separate Unix users,
containers, or remote hosts—the proxy can issue one credential per principal
and bind it server-side to a fixed identity. At that point the proxy ignores
caller-supplied identity headers for authorization.

This is an optional hardening path, not a v1 requirement. The RBAC policy,
scopes, and layer model do not change when authentication is upgraded.

## Retrieval behavior and enforcement

### Search and find

For `department_head`, ordinary `search` and `find` fan out concurrently across:

1. the principal's own team-shared scope (L2),
2. the principal's own peer-private scope (L2),
3. Management shared scope (L0), and
4. every other department's ordinary team-shared scope (L0).

They do not fan out across other peer-private or confidential scopes.

Results are merged by URI, labeled with department and layer, and must not be
re-ranked as if approximate semantic scores from independent targets were one
common result set.

For workers, search/find stay within their own team-shared and own peer-private
scopes. For executives, cross-company retrieval is available when deliberately
requested rather than automatically expanded in every search.

### Path-aware enforcement

The proxy authorizes paths, not merely OV users. Granting access to an OV user
must not expose all of that user's subtrees.

This matters especially for native OV directory abstracts. An ancestor directory
summary may include information about child `peers/` paths. A department head
must not receive L0/L1/L2 summaries of any directory whose descendants include
other agents' peer-private content. Cross-company L0 retrieval is limited to
approved team-shared and Management-shared roots.

The same scope and layer checks apply consistently to:

- `search`, `find`, and `recall`
- `read`, `abstract`, and `overview`
- `list`, `grep`, and `glob`
- response snippets, result metadata, URIs, and directory summaries
- session and resource operations

Filtering an unrestricted upstream response after retrieval is not sufficient
where an upstream query can disclose private titles, URIs, snippets, or
summaries. The proxy must route queries only to permitted roots wherever OV
supports it, then filter/validate the result envelope as defense in depth.

### Writes

Writes are single-target. The destination URI/path determines the requested
scope; the proxy checks that the principal's role has `write` authority there
before selecting an upstream OV key.

No role may write to another agent's peer-private scope. A department head may
write only its own department's confidential scope by default. An executive may
write all confidential scopes.

## Confidential material

Ordinary business discussion is not treated as secret. Native OV L0 summaries
of ordinary team-shared and Management-shared content are acceptable for
organizational awareness, including brainstorming. An L0 abstract is context,
not a guaranteed fact or decision.

Confidential material is different:

1. Store a durable confidential fact or decision explicitly in the appropriate
   `confidential/<department>/...` scope.
2. Do not expect a later ACL label to protect material already written or
   extracted into an ordinary shared/session-memory path.
3. A confidential scope is excluded from default cross-company awareness and
   all role-based fan-out except where an explicit confidential grant applies.

### `[CONFIDENTIAL]` session markers

The proxy sees Hermes' incremental session-ingestion traffic before OV's memory
extraction commit. It may support a deterministic marker protocol:

```text
[CONFIDENTIAL]
content that must not enter ordinary session capture
[/CONFIDENTIAL]
```

Initial marker behavior is deliberately narrow:

- Strip marked content from ordinary OV session-ingestion payloads, replacing it
  with a neutral omission marker or omitting it entirely.
- Do not automatically route marked content to a confidential OV session,
  namespace, or extraction pipeline.
- Do not automatically classify unmarked content as confidential.

The marker is a **do-not-retain-in-ordinary-memory** instruction, not automatic
confidential storage. Durable retention requires an explicit write to a
permitted confidential scope.

Implementation must handle markers spanning messages and must account for
assistant replies and tool outputs that repeat sensitive content. This is a
mechanical redaction feature, not an LLM judgment feature. If it cannot be
made reliably stateful across the actual session protocol, it must fail closed
by disabling ordinary capture for the affected session rather than risking
silent leakage.

## Components

1. **`ov-policy-proxy/`** — Python/FastMCP service on `:1934`.
   - Transparent MCP surface: clients see OV-compatible tools; do not add a
     separate awareness tool as a prerequisite for normal search.
   - Role/policy evaluation before every request.
   - Fan-out and response merge for authorized read/search operations.
2. **`policy.yaml`** — role definitions, department assignments, and explicit
   exception grants. Default deny.
3. **`vault.yaml`** — gitignored, `chmod 600`; maps permitted OV targets to
   their OV user/admin keys. It is not distributed to clients.
4. **Authentication middleware** — verifies unique proxy credentials, resolves
   a fixed principal, strips identity headers, and enforces the request policy.
5. **Upstream client** — forwards streamable HTTP/SSE correctly, rotates to the
   selected target OV key, and retries/re-initializes sessions when necessary.
6. **Merge/layer module** — labels target results, validates permitted URI roots
   and maximum layer, and deduplicates only by namespaced URI.
7. **Session-ingestion guard** — phase-gated support for `[CONFIDENTIAL]`
   redaction before ordinary session capture.

## OV deployment and client wiring

- OV remains unchanged in `api_key` auth mode.
- The proxy holds target keys and calls OV at its normal `/mcp` endpoint.
- Set `OPENVIKING_PUBLIC_BASE_URL=http://127.0.0.1:1934` so local-file upload
  URLs point to the proxy.
- Pass the temporary-upload token path through untouched. Do not inject proxy or
  OV API keys into token-only upload POSTs.
- Hermes, OpenCode, Codex, and Kimi Code point to `:1934/mcp` and use their own
  proxy credential. They do not receive upstream OV target keys.
- Preserve the OV MCP tool schema and protocol behavior. A schema mismatch is a
  client-breaking regression.

## Policy example

Illustrative YAML only; it is not a secret-bearing production file.

```yaml
roles:
  worker:
    grants:
      - scope: team_shared:home
        capabilities: [read, write, search, find, list, grep, glob]
        max_layer: L2
        retrieval_mode: auto
      - scope: peer_private:self
        capabilities: [read, write, search, find, list, grep, glob]
        max_layer: L2
        retrieval_mode: auto

  department_head:
    inherits: [worker]
    grants:
      - scope: management_shared
        capabilities: [read, search, find]
        max_layer: L0
        retrieval_mode: manual
      - scope: team_shared:all_except_home
        capabilities: [read, search, find]
        max_layer: L0
        retrieval_mode: manual
      - scope: confidential:home
        capabilities: [read, write, search, find, list, grep, glob]
        max_layer: L2
        retrieval_mode: manual

  executive:
    grants:
      - scope: management_shared
        capabilities: [read, write, search, find, list, grep, glob]
        max_layer: L2
        retrieval_mode: auto
      - scope: peer_private:self
        capabilities: [read, write, search, find, list, grep, glob]
        max_layer: L2
        retrieval_mode: auto
      - scope: team_shared:all
        capabilities: [read, search, find, list, grep, glob]
        max_layer: L2
        retrieval_mode: manual
      - scope: peer_private:all
        capabilities: [read, search, find, list, grep, glob]
        max_layer: L2
        retrieval_mode: manual
      - scope: confidential:all
        capabilities: [read, write, search, find, list, grep, glob]
        max_layer: L2
        retrieval_mode: manual

principals:
  hikari: {role: executive, department: management}
  yan:    {role: department_head, department: growth}
```

## Test-first development and isolation

**Tests are written before proxy implementation.** The initial handoff is a
runnable test suite, test fixtures, and a test-only configuration—not a proxy
stub. Implementation begins only after the tests encode the role, scope, layer,
session, and protocol contracts in this document.

### Dedicated OV test account

All development, integration, and end-to-end proxy tests use one dedicated OV
**test account**. The production `neurosovereign` account is prohibited from
proxy-method tests: no production reads, writes, searches, session ingestion,
keys, or target URIs.

The test account must contain realistic fixture namespaces matching the intended
organization shape:

- Management, Growth, Hackers, and Persona department users.
- At least two peers in one department, so private-peer isolation can be proved.
- Team-shared, peer-private, Management-shared, and confidential fixture data.
- Deliberately distinct L0/L1/L2 content, including private facts that would be
  visible if an ancestor-summary or layer check regresses.

Use synthetic, non-sensitive fixture content only. Tests must clean up or reset
the test account deterministically between runs.

### Production exclusion guard

The test harness must fail before starting if any test configuration, vault
entry, target URI, endpoint selection, or outbound request refers to the
production `neurosovereign` account. The test vault contains test-account keys
only. Production OV credentials must not be loaded into the test process.

Integration tests should additionally record/intercept upstream requests and
assert that every selected OV target belongs to the test account. This is a hard
safety gate, not a convention documented in a README.

## Test matrix

Tests must exercise the actual MCP/client path where possible, not merely policy
functions in isolation. Unit tests cover deterministic policy decisions; local
integration tests cover the proxy, a real stock OV instance, and the dedicated
test account. Every test category below is written before its corresponding
implementation path.

1. **Test-environment guard:** startup and every test command reject production
   account names, production key files, production target URIs, and mixed test /
   production vaults. Captured upstream traffic proves test-account-only access.
2. **Shared-key trusted-host authentication:** missing/wrong shared proxy key
   returns 401; a known preconfigured identity resolves to its declared role;
   an unknown principal returns 403; identity headers never pass upstream to OV.
   The test documents—not conceals—the accepted v1 fact that a caller holding
   the shared key can forge a declared identity.
3. **Worker baseline:** a worker can read/write/search/find its own team-shared
   and own peer-private scopes at L2.
4. **Worker isolation:** a worker gets 403/no result for Management, other
   departments, other peers, and confidential scopes; no forbidden title, URI,
   score, snippet, abstract, or metadata leaks.
5. **Department-head awareness:** normal `search/find` returns L2 home-team and
   own-private results plus labeled L0 results from Management and other
   departments' ordinary team-shared scopes. Verify source and layer labels.
6. **Department-head limits:** attempts to obtain L1/L2 from Management or other
   departments' team-shared scopes fail or return only L0. Cross-company
   awareness must not require a special tool/query name.
7. **Private-path protection:** a department head cannot retrieve another peer's
   private file, L0 abstract, L1 overview, directory listing, URI, snippet, or
   ancestor-directory summary. This includes `read`, `abstract`, `overview`,
   `list`, `grep`, `glob`, `search`, `find`, and `recall`.
8. **Directory/summary boundary:** native OV directory L0/L1 summaries covering
   a `peers/` subtree are denied to non-owners even when the parent department
   is otherwise visible. Approved team-shared roots still return their allowed
   native summaries.
9. **Confidential ACL:** home department-head read/write succeeds for its own
   confidential scope; other departments are denied absent an explicit grant;
   the executive succeeds. Confidential scopes never appear in ordinary
   cross-company fan-out.
10. **Executive policy:** Management and own-private material obey the configured
    auto mode; cross-company team/private/confidential material is accessible at
    L2 only through an explicit/manual retrieval selection, not a default broad
    query expansion.
11. **Exception grants:** a narrowly granted second-department confidential
    capability works; removal immediately restores denial; no unrelated scope
    expands as a side effect.
12. **Write target validation:** writes, remembers, forgets, and resource
    operations are rejected when destination scope/capability is disallowed;
    no role can write another peer's private scope.
13. **Session markers:** `[CONFIDENTIAL]...[/CONFIDENTIAL]` spans do not reach
    ordinary test-account session storage or commit extraction. Test same-
    message, multi-message, malformed, nested, missing-close, assistant-echo,
    and tool-output cases. Unsafe parsing fails closed by disabling ordinary
    capture for the affected session. Explicit confidential writes still work.
14. **Fan-out behavior:** authorized targets run concurrently; results are
    source/layer labeled, URI-deduplicated, and not globally re-ranked by
    incomparable semantic scores. A failing/slow target has defined timeout and
    partial-result/error behavior without leaking a forbidden target.
15. **Protocol/session behavior:** verify whether OV resolves identity per HTTP
    request under an MCP session. If it does not, test pooled upstream sessions
    per target. Exercise session retry/re-initialization on 400/401/404 and
    forward `Mcp-Session-Id`, protocol-version, SSE, and required request
    headers correctly.
16. **Temp upload:** local-file `temp_upload` round-trip through the proxy works
    against the test account without injecting proxy/OV API keys into token-only
    upload POSTs. Tokens and keys never appear in logs or test failures.
17. **Compatibility:** stock OV MCP tool list and expected protocol behavior
    remain compatible for existing single-team flows. Proxy additions must not
    require a special awareness tool or a client schema change.
18. **Regression suite:** every discovered identity, path, layer, merge,
    redaction, or protocol bug adds a minimal test before its fix is accepted.

## Known risks and non-goals

- **OV session identity:** if identity is pinned to an upstream MCP session,
  per-request key rotation requires a separate pooled session per target.
- **Native summaries:** L0 can contain meaningful information. That is intended
  for ordinary Management/team-shared scope and must never be relied upon to
  protect confidential material.
- **Session capture:** a marker cannot remove information already stored in an
  ordinary scope or repeated later in an unmarked assistant/tool message.
- **No OAuth/Web Studio fan-out in v1.** The proxy focuses on MCP and required
  upload passthrough.
- **No OV fork.** The earlier server-side `policy` auth-plugin fork remains only
  a fallback if transparent proxy enforcement cannot handle a proven protocol
  limitation.
- **No routine per-agent ACLs.** Roles, departments, and scope classes are the
  operating model. Exceptions are deliberately rare and audited.
