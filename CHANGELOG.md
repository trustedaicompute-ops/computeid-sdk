# Changelog

## 2.0.0 — Breaking: genuine, server-backed HTTP client

**This is a breaking rewrite. If you're upgrading from 1.x, read this in full before updating.**

### What changed and why

Every version of this SDK before 2.0.0 was a **purely local, in-memory
simulation**. Concretely, in 1.x:

- `AgentPassport.issue()` never made a network call — the docstring said so
  ("local object — not server-backed") but this was easy to miss.
- `.is_trusted()`, `.verify_action()`, `.revoke()`, `.log_action()`,
  `.get_audit_log()` all only read/wrote a local Python object's attributes.
- `PassportOffice` (and its earlier name, `TrustRegistry`) tracked agents in
  a plain in-memory `dict` — nothing was ever sent to
  `https://api.aicomputeid.com`.
- The only appearances of a real API call anywhere in the module were inside
  **docstrings**, as illustrative examples — not executable code.

This meant a 1.x user calling `.is_trusted()` was checking a fact their own
process had made up, not a fact the server actually knew. That's now fixed:
**every method in 2.0.0 makes a genuine HTTP request** to the live ComputeID
API (or whatever `base_url` you configure) and returns the server's real
response, or raises `ComputeIDError` with the server's real error.

### Removed

- `AgentCapabilities` and the `requires_passport` decorator — these modeled a
  fictional boolean capability bundle (`can_browse_web`, `can_execute_code`,
  etc.) that never corresponded to the real API's capability model, which is
  just a list of capability strings (e.g. `["read", "invoke:llm"]`). Pass
  that list directly to `register_agent(..., capabilities=[...])` instead.
- `issue_agent_passport()` standalone quickstart function — use
  `AgentPassport.issue(client, ...)` instead, which requires (and uses) a
  real `ComputeIDClient`.
- Local-only trust math (`TRUST_LEVELS`, capability-name mapping) — trust and
  authorization are now real, server-computed facts (see Trust Score below),
  not a client-side approximation.

### Added — the real, live API surface

- `ComputeIDClient` — the real HTTP client. Every other class delegates to it.
- DevicePassport support (quantum-safe, ML-DSA-87): `register_device()`,
  `verify_device()`, `revoke_device()`. (1.x had removed DevicePassport
  entirely — see commit `17aeac3`, "remove DevicePassport, agent-only SDK".)
- WorkloadPassport support (bounded execution instances — containers, batch
  jobs, GPU tasks): `register_workload()`, `verify_workload()`,
  `revoke_workload()`.
- Trust Score — contextual, per-action scoring across identity, authority,
  integrity, evidence, and relationship dimensions: `get_trust_score()`,
  `get_trust_score_for_agent()`.
- Company-level Trust Score rollup: `get_company_trust_summary()`.
- Trust Graph (passport-to-passport relationships — ownership/delegation):
  `create_relationship()`, `revoke_relationship()`.
- Revocation Impact — a passport's real Trust Score plus a genuine "if this
  passport were revoked right now" recomputation for everything it owns or
  delegates to: `get_revocation_impact()`.
- `ComputeIDError` — a real exception type carrying the actual HTTP status
  code and server error body. No more silent failures or fabricated
  successes.

### Migration

```python
# 1.x (local simulation, never touched the network)
from computeid import AgentPassport, AgentCapabilities
passport = AgentPassport.issue(
    agent_name="ResearchAgent", owner_org="Acme Corp",
    owner_email="admin@acme.com", capabilities=AgentCapabilities.standard(),
)
passport.is_trusted()          # local Python attribute check only

# 2.0.0 (real HTTP client)
from computeid import ComputeIDClient, AgentPassport
client = ComputeIDClient(api_key="your-api-key")
passport = AgentPassport.issue(
    client, "ResearchAgent", organization="Acme Corp",
    capabilities=["read", "web_browse"],
)
passport.is_trusted()          # real GET /v1/agents/:id/verify, every call
```

---

## 1.1.1 and earlier

See git history. Summary: local-only `AgentPassport`/`PassportOffice`
simulation, `computeid_sdk` package on PyPI, no real network calls.
