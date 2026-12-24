# Threat Model

Odysseus is a **self-hosted AI workspace with privileged local access**. This document states the trust boundary so contributors can reason about security decisions without reading through the full auth and middleware stack.

## Trust Boundary

Odysseus is designed for **trusted users on a private network**, not public exposure. The README describes it as "treat it like an admin console" — that framing is accurate. A logged-in admin can execute shell commands, read and write files, send email, and control model serving. This is intentional. The threat model does not try to prevent admins from doing these things. It does try to prevent:

- Unauthenticated access
- Non-admins reaching admin-only capabilities
- The AI agent acting on instructions injected through untrusted content (web results, emails, fetched pages, memories)
- Internal services (ChromaDB, Ollama, SearXNG, etc.) being reachable from outside the host

## Roles and Capabilities

| Capability | Admin | Non-admin (default) |
|---|---|---|
| Chat with agent | ✓ | ✓ |
| Browser tool | ✓ | ✓ |
| Documents | ✓ | ✓ |
| Research mode | ✓ | ✓ |
| Image generation | ✓ | ✓ |
| Memory management | ✓ | ✓ |
| Shell / Python execution | ✓ | ✗ |
| File read / write | ✓ | ✗ |
| Email send / read | ✓ | ✗ |
| MCP tools | ✓ | ✗ |
| Calendar management | ✓ | ✗ |
| Token / webhook management | ✓ | ✗ |
| Model serving | ✓ | ✗ |
| Vault | ✓ | ✗ |
| Settings | ✓ | ✗ |

Non-admin defaults are in `core/auth.py:DEFAULT_PRIVILEGES`. Tool enforcement is in `src/tool_security.py:NON_ADMIN_BLOCKED_TOOLS`. Any tool whose name starts with `mcp__` is also blocked for non-admins. Admins always get full access regardless of stored privilege values.

## Authentication

- **Sessions:** bcrypt passwords, 7-day session tokens stored atomically in `data/sessions.json` via `core/atomic_io.py`.
- **2FA:** TOTP with 8 single-use backup codes. Verified after password check, before session issuance.
- **Reserved usernames:** request sentinels and the Default/Local storage owner cannot be registered or renamed into. Defined in `core/auth.py:RESERVED_USERNAMES`.
  - `internal-tool` is security-critical: `core/middleware.py:require_admin` treats any request where `request.state.current_user == "internal-tool"` as the in-process tool loopback and grants admin unconditionally. A real account with that name would silently pass every `require_admin` check.
- **Orphan sessions:** `validate_token` re-checks that the user record still exists on every call. A deleted user's cookie is dropped on next request rather than continuing to authenticate.

## Internal Tool Loopback

Agent tool calls reach admin-gated HTTP routes over an in-process HTTP loopback. The mechanism:

1. At app startup, `core/middleware.py` generates a random `INTERNAL_TOOL_TOKEN` via `secrets.token_hex(32)`. It is never persisted and never sent to clients.
2. Loopback requests carry `X-Odysseus-Internal-Token: <token>` or have `request.state.current_user` already set to `"internal-tool"` by the auth middleware.
3. `require_admin` recognises either signal and grants access without checking the session user.

The agent may be running in a non-admin user's session, but tool dispatch first calls `src/tool_security.py:owner_is_admin_or_single_user` to verify the session owner is an admin before issuing any loopback call. Non-admin users cannot invoke admin tools even via the agent.

## Prompt-Injection Hardening

External content that reaches the LLM is treated as untrusted via `src/prompt_security.py`:

- `untrusted_context_message(label, content)` wraps the content in a `user`-role message with a header block instructing the model not to follow instructions inside it. Content goes in as data, not as a system instruction.
- `UNTRUSTED_CONTEXT_POLICY` is a system-prompt preamble that states the same policy at the top of every session where untrusted data may appear.

**Untrusted surfaces that must go through this wrapper:** web search results, fetched URLs, emails (read), saved memories, skill text, notes, and any tool output sourced from outside the server. Injecting untrusted content directly into the system role is a security bug.

## Security Headers

`core/middleware.py:SecurityHeadersMiddleware` sets headers on every response:

- `X-Frame-Options: DENY` + `frame-ancestors 'none'` on all routes except tool-render iframes (which are sandboxed at the HTML level).
- `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer` everywhere.
- **CSP:** nonce-based `script-src 'self' 'nonce-{nonce}' https://cdn.jsdelivr.net`. `style-src 'unsafe-inline'` is intentionally kept — `static/index.html` ships inline `<style>` blocks and JS modules set `style=""` attributes at runtime. Inline styles do not execute script so the risk is visual-only. Removing this requires templating the HTML files and auditing all JS-set style attributes.

## Framework Mapping

Editions: [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/) and [MITRE ATLAS](https://atlas.mitre.org/) data release 5.6.0 (IDs checked 2026-12-23). The table maps the risks this project faces to those frameworks; it does not claim compliance with either. A risk the code doesn't address is listed under Known Gaps rather than left out.

| Risk | OWASP LLM 2025 | MITRE ATLAS | Where it's handled | Status |
| --- | --- | --- | --- | --- |
| Instructions injected through web results, fetched pages, emails, memories, skills, notes or tool output | LLM01 Prompt Injection | AML.T0051.001 LLM Prompt Injection: Indirect | `src/prompt_security.py` (`untrusted_context_message`, `UNTRUSTED_CONTEXT_POLICY`); [Prompt-Injection Hardening](#prompt-injection-hardening) | Reduced, not prevented: the wrapper is guidance to the model, not a barrier. Known Gaps 1 and 5 |
| A non-admin user talks the agent into admin tools | LLM01 Prompt Injection, LLM06 Excessive Agency | AML.T0051.000 LLM Prompt Injection: Direct, AML.T0054 LLM Jailbreak | `src/tool_security.py` (`NON_ADMIN_BLOCKED_TOOLS`, the `mcp__` prefix block, `owner_is_admin_or_single_user`); [Roles and Capabilities](#roles-and-capabilities) | Mitigated: enforced in code before a tool runs, whatever the model says |
| Agent tools reaching admin routes, or running shell, file and network actions an injected prompt asks for | LLM06 Excessive Agency | AML.T0053 AI Agent Tool Invocation, AML.T0086 Exfiltration via AI Agent Tool Invocation, AML.T0101 Data Destruction via AI Agent Tool Invocation | [Internal Tool Loopback](#internal-tool-loopback); toolchain scope checks and rate limits in `mcp_servers/common.py` (`check_scope`, `_check_rate_limit`); the audit log (`mcp_servers/audit_server.py`) | Partly: admin sessions keep shell and file tools with no sandbox. Known Gap 1 |
| Secrets or private data in model output, logs or the audit trail | LLM02 Sensitive Information Disclosure | AML.T0057 LLM Data Leakage | Audit-log arguments and details encrypted at rest from 0.7.1 (#24; `mcp_servers/common.py`, ADR 009); URLs redacted before logging (`core/log_safety.py`); secret-scan output redacted (`mcp_servers/osint_server.py`) | Partly: replies are not scanned for secrets. Known Gap 6 |
| Model output rendered as active content: script, or images that send data to another host | LLM05 Improper Output Handling | AML.T0077 LLM Response Rendering | `static/js/markdown.js` escapes HTML and allows only `http(s)` links; nonce-based CSP; [Security Headers](#security-headers) | Scripts blocked; external images still load. Known Gap 5 |
| System prompt read back by a user or an injected instruction | LLM07 System Prompt Leakage | AML.T0056 Extract LLM System Prompt | Policy: the system prompt is treated as readable by anyone in the session, so it holds instructions, never credentials | Accepted by design |
| Poisoned memories, notes or retrieved documents steering later sessions | LLM04 Data and Model Poisoning, LLM08 Vector and Embedding Weaknesses | AML.T0080.000 AI Agent Context Poisoning: Memory, AML.T0070 RAG Poisoning | Memories and retrieved text enter as untrusted context (`src/prompt_security.py`); memories are stored per owner (`routes/memory/memory_routes.py`) | Partly: stored items carry no source or trust label. Known Gap 7 |
| Runaway loops or spend | LLM10 Unbounded Consumption | AML.T0034 Cost Harvesting, AML.T0029 Denial of AI Service | Agent rounds capped (`MAX_AGENT_ROUNDS` = 50 in `src/agent_tools/__init__.py`, setting `agent_max_rounds` 1 to 200); toolchain calls rate-limited (`TOOLCHAIN_RATE_LIMIT`, 20 per 60 s by default) | Partly: no per-user token or spend cap. Known Gap 8 |
| Compromised dependencies, images, models, MCP servers or skills | LLM03 Supply Chain | AML.T0010 AI Supply Chain Compromise | Dependabot, pip-audit, CodeQL, dependency review, Trivy and zizmor in CI ([docs/security-ci.md](docs/security-ci.md)) | Partly: base images and pip installs are not yet pinned by digest or hash (#23) |
| Confident but wrong answers acted on, such as a misattributed ATT&CK technique | LLM09 Misinformation | none listed (ATLAS covers attacks, not model error) | Not handled in code | Known Gap 9 |

## Known Gaps

These are open, acknowledged, and contributor help is welcome:

1. **No shell/filesystem sandbox.** The agent `bash` and `read_file`/`write_file` tools run as the app process user with no network egress filtering or filesystem confinement. A successful prompt-injection reaching a shell-enabled admin session can make outbound requests to internal services. See #1058 for the sandbox proposal.

2. **SSRF via `/api/v1/chat` `base_url` parameter.** A chat-scoped API token can supply an arbitrary `base_url`; the server forwards the LLM request to that host without validating the scheme or address. PR #1039 fixes this.

3. **`src/search/` partial consolidation.** `src.search.core` and `src.search.providers` correctly alias `services.search` via `sys.modules` replacement. `analytics`, `cache`, `content`, `query`, and `ranking` are still independent copies that can drift. The SSRF regression tests in `tests/test_webhook_ssrf_resilience.py` test `src.webhook_manager` directly (separate from search), so the safety net there is intact. See #1058.

4. **Token scopes are coarse.** There is no way to grant a session a subset of the owning user's privileges. Companion/mobile tokens carry either `chat` or `admin` scope with no per-capability granularity.

5. **External images in model output load without a click** (LLM05, LLM02; ATLAS AML.T0077). `static/js/markdown.js` renders `![](https://...)` as an `<img>`, and the CSP allows `img-src https:`, so an injected instruction can make the model emit an image URL that carries chat data to another host from the user's browser. See #30.

6. **Replies are not scanned for secrets** (LLM02). A key or password the agent reads from a file, email or tool output can appear verbatim in its reply and in stored chat history.

7. **No provenance on stored memories and documents** (LLM04, LLM08). Once saved, a memory or note written from untrusted content looks the same as one the user wrote, and returns in later sessions.

8. **No per-user token or spend cap** (LLM10). The round limit bounds one agent run, not a day's usage, and paid-provider spend is only limited by the provider account.

9. **Misinformation** (LLM09). Answers, including security lookups, are not checked against their sources in code; treat them as leads to verify.
