# ComputeID Integration Guide

**Identity, capability scope, and audit trails for AI agents.**

ComputeID issues a verifiable identity — an **AgentPassport** — to every AI agent in your stack. Each passport carries an issuer-signed registration record, a declared capability list, a server-side audit trail, and instant revocation. Your platform (and your customers) get a clear answer to: *which agent did this, what was it allowed to do, and can we shut it off right now?*

- **Live API:** `https://api.aicomputeid.com`
- **Website:** [compute-id.com](https://compute-id.com)
- **GitHub:** [github.com/trustedaicompute-ops](https://github.com/trustedaicompute-ops)
- **Contact:** praveen.gajjala@compute-id.com

---

## What ComputeID provides (and what it doesn't)

We believe identity infrastructure should be precise about its guarantees.

**Provided today:**

- Server-registered agent identity with a unique passport ID (UUID)
- Issuer-signed registration record (RSA-2048 / SHA-256) created at issuance
- Declared capability lists, stored and checkable server-side per capability
- Server-side audit trail: passport lifecycle events plus any agent actions you log
- Instant revocation — verification and capability checks reflect revoked status immediately
- DevicePassports for GPUs/servers, with admin approval workflow
- WorkloadPassports for bounded execution instances (containers, batch jobs, GPU tasks)
- Post-quantum dual-signing: every AgentPassport carries a live ML-DSA (FIPS 204) signature alongside RSA-2048: new AgentPassports and all DevicePassports use ML-DSA-87, AgentPassports issued earlier use ML-DSA-65 — all verifiable offline
- Trust Score — a contextual, per-action score (identity, authority, integrity, evidence, and relationship dimensions), not a static per-identity number
- Trust Graph — passport-to-passport ownership/delegation relationships, and Revocation Impact — a real "what does revoking this passport actually affect" computation

**Not provided today (roadmap):**

- Agent-held keys and proof-of-possession (current model is issuer-side attestation)
- Hardware-rooted trust (TPM/TEE attestation)
- Decentralised verification (verification is served by our API)

If your integration depends on something in the second list, talk to us — partner requirements directly shape the roadmap.

---

## Integration option 1 — REST API (any language)

The fastest path. Five endpoints cover the full lifecycle.

### Issue a passport

```bash
curl -X POST https://api.aicomputeid.com/v1/agents/register \
  -H "Content-Type: application/json" \
  -d '{
    "name": "ResearchAgent",
    "description": "Summarises market research",
    "organization": "Acme Corp",
    "capabilities": ["read", "web_browse", "api_call"]
  }'
```

Response (201):

```json
{
  "passport_id": "128079cb-9aa2-49ac-94ff-5f7c87f4c5a5",
  "name": "ResearchAgent",
  "organization": "Acme Corp",
  "status": "active",
  "public_key": "-----BEGIN PUBLIC KEY-----...",
  "signature": "QeTTEA0G401Iyn1wqQ0eN7+...",
  "signature_algorithm": "RSA-SHA256",
  "capabilities": ["read", "web_browse", "api_call"],
  "issued_at": "2026-06-12T08:03:14.973Z"
}
```

Store the `passport_id` with your agent.

### Verify a passport

```bash
curl https://api.aicomputeid.com/v1/agents/{passport_id}/verify
```

Returns `status` (`active` / `revoked`), `signature_valid`, capabilities, and timestamps.

> **Authorisation rule:** require `status == "active"` **and** `signature_valid == true`. The two fields are independent by design — a revoked passport retains a valid signature because it was legitimately issued.

### Check a specific capability

```bash
curl https://api.aicomputeid.com/v1/agents/{passport_id}/capabilities/web_browse
```

Returns `{"granted": true, "capability": "web_browse", "scope": {}, "bound_at": "..."}` or `{"granted": false, "reason": "capability_not_found"}`. After revocation, every capability returns `{"granted": false, "reason": "passport_revoked"}`.

### Log an agent action

```bash
curl -X POST https://api.aicomputeid.com/v1/agents/{passport_id}/actions \
  -H "Content-Type: application/json" \
  -d '{"action": "web_search", "details": {"query": "GPU prices"}, "outcome": "success"}'
```

### Read an agent's audit trail

```bash
curl https://api.aicomputeid.com/v1/agents/{passport_id}/actions?limit=20
```

### Revoke a passport

```bash
curl -X DELETE https://api.aicomputeid.com/v1/agents/{passport_id}/revoke \
  -H "Content-Type: application/json" \
  -d '{"reason": "Task complete"}'
```

### List all passports

```bash
curl https://api.aicomputeid.com/v1/agents
curl "https://api.aicomputeid.com/v1/agents?status=active"
```

---

## Integration option 2 — Python

**As of `computeid-sdk` 2.0.0, the SDK is a genuine, server-backed HTTP
client** — every method makes a real request and returns the real response.
(Versions before 2.0.0 were a local-only simulation that never called the
network; see that package's `CHANGELOG.md` if you're upgrading.)

```python
from computeid import ComputeIDClient

client = ComputeIDClient(api_key="your-api-key")

# 1. Issue a passport when you create an agent
agent = client.register_agent(
    "ResearchAgent", organization="Acme Corp",
    description="Summarises market research",
    capabilities=["read", "web_browse", "api_call"],
)
passport_id = agent["passport_id"]

# 2. Gate actions on verification + capability (both real, live calls)
def agent_may(capability: str) -> bool:
    v = client.verify_agent(passport_id)
    if v["status"] != "active" or not v["signature_valid"]:
        return False
    c = client.check_agent_capability(passport_id, capability)
    return c["granted"]

if agent_may("web_browse"):
    run_browse_task()
    # 3. Log what the agent did
    client.log_agent_action(passport_id, "web_search", details={"query": "GPU prices"})

# 4. Real, contextual Trust Score before a sensitive action
score = client.get_trust_score(passport_id, "web_browse")
if score["decision"] != "ALLOW":
    raise RuntimeError(f"blocked: {score['decision']} — {score['dimensions']}")

# 5. Revoke when the agent is done (or misbehaves)
client.revoke_agent(passport_id, reason="Task complete")
```

Equivalent raw `requests` (any Python project that doesn't want the
dependency) — same five calls, one-to-one:

```python
import requests
API = "https://api.aicomputeid.com"
headers = {"X-API-Key": "your-api-key"}

agent = requests.post(f"{API}/v1/agents/register", headers=headers, json={
    "name": "ResearchAgent", "organization": "Acme Corp",
    "capabilities": ["read", "web_browse", "api_call"],
}).json()
passport_id = agent["passport_id"]

v = requests.get(f"{API}/v1/agents/{passport_id}/verify").json()  # public, no key needed
c = requests.get(f"{API}/v1/agents/{passport_id}/capabilities/web_browse", headers=headers).json()
requests.post(f"{API}/v1/agents/{passport_id}/actions", headers=headers, json={
    "action": "web_search", "details": {"query": "GPU prices"}, "outcome": "success",
})
requests.delete(f"{API}/v1/agents/{passport_id}/revoke", headers=headers, json={"reason": "Task complete"})
```

---

## Integration option 3 — MCP (Claude and MCP-compatible runtimes)

If your stack uses the Model Context Protocol, agents can manage their own identity natively.

```bash
pip install computeid-mcp   # v1.1.0+
```

Claude Desktop config (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "computeid": {
      "command": "computeid-mcp"
    }
  }
}
```

Tools exposed:

| Tool | Purpose |
|---|---|
| `computeid_status` | API health check |
| `issue_agent_passport` | Register an agent, get a passport |
| `verify_agent_passport` | Status + signature validity + capabilities |
| `check_agent_capability` | Per-capability grant check with reason |
| `log_agent_action` | Append to the agent's audit trail |
| `get_agent_audit_log` | Read an agent's audit trail |
| `revoke_agent_passport` | Revoke immediately |
| `list_agent_passports` | List all agents |
| `generate_audit_summary` | Data summary across agents, devices, logs |

Trust-level presets (`restricted`, `standard`, `elevated`, `autonomous`) map to explicit capability lists — or pass your own `capabilities` array.

**Current, real scope of `compute-mcp`** — precise, not generic: agent passport operations (the table above) genuinely call the live API. `register_device` / `list_devices` / `approve_device` / `revoke_device` are also exposed as tools, but they call `/api/devices/...` — a path the live API doesn't serve at `/api/devices` (the real mount is `/v1/devices/...`), so these four tools 404 against production today; treat them as non-functional until that's fixed. There is no MCP tool support yet for the Quantum-Safe DevicePassport tier (`/v1/device-passports`), WorkloadPassport, Trust Score, Trust Graph, or Revocation Impact — none of those endpoints are called anywhere in `compute-mcp` today.

---

## Integration option 4 — CLI

```bash
pip install computeid-cli
computeid status                              # check API connection
computeid login                               # admin login
computeid agent issue --name X --org Y        # register an agent
computeid agent verify <passport_id>          # verify status + signatures
computeid agent check <passport_id> <cap>     # capability check
computeid agent revoke <passport_id>          # revoke
```

**Current, real scope of `computeid-cli`** — precise, not generic: it supports only the original agent-lifecycle operations — `agent issue` (register), `agent verify`, `agent check` (capability), `agent log` / `agent audit` (actions), and `agent revoke` — plus `status`, `login`/`logout`, and `logs`. There are no `device`, `workload`, `trust-score`, `trust-graph`, or `revocation-impact` commands; none of those endpoints are called anywhere in `computeid-cli` today.

---

## Recommended integration pattern

For a platform running agents on behalf of customers:

1. **Issue at creation.** When a customer deploys an agent, register it and store the `passport_id` alongside the agent record. Scope capabilities to what that agent actually needs.
2. **Gate at the boundary.** Before privileged actions (external API calls, code execution, spawning agents), check `verify` + `check_capability`. Cache for seconds, not hours — revocation should bite fast.
3. **Log meaningful actions.** Not every token — every consequential act: external calls, sends, executions. This becomes your customer-facing audit trail and supports record-keeping obligations such as EU AI Act Article 12.
4. **Revoke on offboarding or anomaly.** Revocation is immediate and permanent; verification reflects it on the next check.

---

## Licensing

- **Free tier** — evaluate with a small number of agents and devices at no cost.
- **Startup tier** — $199/month.
- **Platform / OEM partnerships** — if you build ComputeID in as the identity layer for your customers' agents, we offer partner licensing at a significant discount to standard rates. Contact us.

---

## Support

- Email: praveen.gajjala@compute-id.com
- GitHub issues: [github.com/trustedaicompute-ops](https://github.com/trustedaicompute-ops)
- Website: [compute-id.com](https://compute-id.com)

*ComputeID — identity infrastructure for the agentic AI era.*
