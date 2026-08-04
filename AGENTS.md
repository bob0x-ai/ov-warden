# AGENTS.md

## Project status

`ov-policy-proxy`: an ACL-aware, MCP-aware proxy in front of a stock, localhost, `api_key`-mode OpenViking (OV).

- Full design and 18-item test matrix: `docs/ov-proxy-acl-draft-initial.md`. Read it before any implementation work.
- **Proxy is implemented** under `ov_proxy/` (policy evaluator, config/vault, pooled upstream client, Starlette MCP Streamable HTTP proxy on `:1934`). Test harness under `tests/` passes 93 tests; 7 matrix items are explicit skips for features not yet built (exception-grant reload, session-marker redaction, upstream retry/re-init, temp-upload interception).
- `credentials/` is git-ignored and mode 0600. Never commit it.

## Running the proxy

```bash
.venv/bin/python -m ov_proxy                          # :1934, uses tests/config policy
OV_PROXY_TEST_VAULT=credentials/test-identities.yaml \
  OV_PROXY_POLICY=tests/config/policy.test.yaml \
  .venv/bin/python -m ov_proxy                        # test-scoped vault + policy
```

Config env vars: `OV_PROXY_POLICY`, `OV_PROXY_VAULT` (or `OV_PROXY_TEST_VAULT` to build from test identities), `OV_PROXY_SHARED_KEY` (default `test-shared-proxy-key`), `OV_PROXY_UPSTREAM` (default `http://127.0.0.1:1933`), `OV_PROXY_PORT`/`OV_PROXY_HOST`.

## Running tests

```bash
.venv/bin/python -m pytest          # full suite; integration tests auto-start the proxy on :1934
.venv/bin/python -m pytest tests/safety tests/policy  # gate + policy contracts (no server needed)
.venv/bin/python -m pytest tests/integration/test_protocol_contract.py -m live   # protocol wire contract vs :1933
```

- The production-exclusion gate runs at collection time in `tests/conftest.py` and exits 2 if any test config/vault/credentials/env/target references the `neurosovereign` account. It scans structured data files only (never `.py` source, which legitimately names production in assertions). OV keys decode as `b64(account).b64(user).hex`, so the gate verifies key ownership cryptographically.
- `tests/integration/conftest.py` auto-spawns the proxy as a subprocess for the session (or reuses an existing `:1934`), then terminates it.
- Integration/fixture tests hit the real test OV on `:1933` and take ~60s (fixture writes trigger embedding/vector processing).
- Set `OV_PROXY_TEST_PROXY` to override the proxy URL (default `http://127.0.0.1:1934`).

## Verified protocol facts (stock OV 1.29.0, api_key mode)

- MCP Streamable HTTP at `/mcp`, `Authorization: Bearer <ov-user-key>`; missing/invalid key -> 401.
- **Identity is resolved at session creation (`initialize`), NOT per HTTP request.** Swapping the Bearer key on later requests of an existing session does not change identity (design matrix item 15 risk CONFIRMED). The proxy must maintain one pooled upstream session per target OV key.
- **Stock OV serves one pending request per MCP session at a time**: a second concurrent `tools/call` on the same session hangs (SSE response starved). `UpstreamSession` serializes calls per session with a lock.
- `X-OpenViking-Account`/`X-OpenViking-User` headers do NOT switch OV identity on an existing session; they are client-declared identity the proxy reads then strips.
- MCP tool surface is exactly: `find, search, recall, read, list, remember, add_resource, list_watches, cancel_watch, grep, glob, forget, health`. **No `abstract`/`overview` MCP tools** — layers flow through the `level` param on find/search/recall; `read` is L2.
- OV enforces cross-*user* isolation itself, but a user's key CAN see all peers under its own tree (`viking://user/<user>/peers/...`). Peer-private separation is therefore a proxy path-level obligation.
- The production `neurosovereign` account lives on the SAME `:1933` server as the `test` account, and the active `ov` CLI config points at it. Never run `ov` CLI commands against the active config in tests; use REST with test identities instead.

## Test-only REST surface (fixture setup)

The stock server also serves `/api/v1/*` (CLI surface) using `X-API-Key` + `X-OpenViking-Account/User` headers. The harness uses it for deterministic fixture files: `content/write` with `mode:create` creates a file at an exact URI; `fs/mkdir`, `fs/stat` (files), and `DELETE /fs?uri=...&recursive=true` support teardown. `fs/ls` does NOT work on file URIs.

## Workflow rules

- **Test-first:** tests, fixtures, and test-only config are written BEFORE proxy implementation. The initial handoff is a runnable test suite, not a proxy stub. Implementation begins only after tests encode the role/scope/layer/session/protocol contracts in the design doc.
- Every discovered bug (identity, path, layer, merge, redaction, protocol) gets a minimal regression test before its fix is accepted (matrix item 18).

## Non-negotiable safety gates

- The production `neurosovereign` account is PROHIBITED in proxy tests: no production reads, writes, searches, session ingestion, keys, or target URIs.
- The test harness must FAIL BEFORE STARTING if any test config, vault entry, target URI, endpoint, or outbound request references the production account. Integration tests intercept/record upstream requests and assert every selected OV target belongs to the test account. This is a hard gate, not a documented convention.
- Test vault holds test-account keys only; production OV credentials must never load into the test process.

## Credentials

- `credentials/test-identities.yaml` is the canonical test credential source (account `test`, server `http://127.0.0.1:1933`). The `ovcli.conf.*` files under `credentials/legacy/` are obsolete.
- `ov_peer` labels are synthetic fixture principals, NOT extra OV users.
- `vault.yaml` (when created) is gitignored, `chmod 600`, and never distributed to clients.

## Architecture

- Proxy: Python (Starlette + `mcp` SDK protocol) service on `:1934`, transparent OV-compatible MCP surface — no new awareness tool and no client schema change. `ov_proxy/server.py` mirrors stock OV's wire behavior (SSE events, `mcp-session-id` header, 401/403/406/400 statuses).
- OV upstream: unchanged, `api_key` mode, called at its normal `/mcp` endpoint.
- Components: role/policy evaluator (`ov_proxy/policy.py`, `policy.yaml`, default deny), auth middleware (shared proxy key, resolve declared principal from `X-OpenViking-*` headers, strip them upstream, substitute per-target vault key), pooled upstream client (`ov_proxy/upstream.py`, one session per target OV key), router/fan-out/merge (`ov_proxy/routing.py`, source+layer labeled, URI-deduped).
- Clients (Hermes, OpenCode, Codex, Kimi Code) point at `:1934/mcp` with their own proxy credential; they never receive upstream OV target keys. Set `OPENVIKING_PUBLIC_BASE_URL=http://127.0.0.1:1934` for upload URLs; pass temp-upload tokens through untouched (never inject proxy/OV keys into token-only POSTs).

## Design invariants (do not break)

- **Default deny.** Roles (`worker`, `department_head`, `executive`) are the operating model; exception grants are additive, explicit, narrow, audited. Do not encode org structure as per-agent ACLs.
- **Layer = ceiling.** A grant's `max_layer` is a maximum disclosure: L0 access must not leak L1/L2 via read, directory summaries, snippets, metadata, URIs, or any other route.
- **Authorize paths, not just OV users.** Never route queries that could disclose private titles/URIs/snippets/summaries (e.g. ancestor `peers/` directory summaries). Filter the result envelope only as defense in depth, not as the primary control.
- **Peer-private is private.** Never visible to another agent, even same-department. No role writes another peer's private scope.
- **Confidential is a storage boundary**, not a retroactive label. Ordinary business discussion is not confidential; store real secrets explicitly under `confidential/<department>/`. Confidential scopes are excluded from default cross-company awareness and role fan-out unless an explicit grant applies.
- **`[CONFIDENTIAL]...[/CONFIDENTIAL]` markers = do-not-retain-in-ordinary-memory** (mechanical redaction), NOT automatic confidential storage and not classification of unmarked content. If not reliably stateful, fail closed by disabling ordinary capture for the affected session.
- **No OV fork.** The server-side policy auth-plugin fork is a fallback only if the transparent proxy cannot handle a proven protocol limitation.
- **Fan-out merges** are source+layer labeled and deduplicated by namespaced URI; never re-rank as if semantic scores from independent targets were one comparable set.

## Testing

- Use the dedicated test OV account with realistic fixture namespaces: Management, Growth, Hackers, Persona departments; ≥2 peers in one department (to prove peer-private isolation); team-shared, peer-private, management-shared, and confidential data; deliberately distinct L0/L1/L2 content. Synthetic content only; clean up/reset deterministically between runs.
- Unit tests cover deterministic policy decisions; local integration tests exercise the proxy against a real stock OV instance + test account, through the actual MCP/client path where possible.
