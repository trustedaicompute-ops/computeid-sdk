"""
ComputeID SDK — a genuine, server-backed HTTP client for the ComputeID API.

v2.0.0 is a breaking rewrite. Every version before this one (see CHANGELOG.md)
was a purely local, in-memory simulation: `AgentPassport.issue()` never made a
network call, `.is_trusted()`/`.verify_action()`/`.revoke()` only mutated a
Python object, and `PassportOffice`/`TrustRegistry` tracked passports in a
plain dict. None of it talked to https://api.aicomputeid.com.

Every method in this module now makes a real HTTP request via `requests` and
returns the server's real JSON response (or raises `ComputeIDError` carrying
the server's real error message). There is no local simulation left.

Covers the live API surface as of 2026-09-16:
  - AgentPassport:    register / verify / revoke / log action / check capability
  - DevicePassport:   register / verify / revoke      (quantum-safe, ML-DSA-87)
  - WorkloadPassport: register / verify / revoke      (bounded execution instances)
  - Trust Score:      POST /v1/trust-score, GET /v1/trust/:agent_id
  - Trust Summary:    GET /v1/companies/:organization/trust-summary
  - Trust Graph:      POST/DELETE /v1/passport-relationships
  - Revocation Impact: GET /v1/passports/:id/revocation-impact

Quickstart:
    from computeid import ComputeIDClient

    client = ComputeIDClient(api_key="your-api-key")
    agent = client.register_agent("ResearchAgent", organization="Acme Corp",
                                   capabilities=["read", "web_browse"])
    print(agent["passport_id"], agent["status"])

    v = client.verify_agent(agent["passport_id"])
    print(v["signature_valid"], v["pq_signature_valid"])

Or with the object-oriented wrapper, if you prefer instance methods:
    from computeid import ComputeIDClient, AgentPassport

    client = ComputeIDClient(api_key="your-api-key")
    passport = AgentPassport.issue(client, "ResearchAgent", organization="Acme Corp",
                                    capabilities=["read", "web_browse"])
    if passport.is_trusted():          # real GET .../verify under the hood
        passport.log_action("web_search", {"query": "GPU prices"})
    passport.revoke(reason="Task complete")   # real DELETE .../revoke
"""
import requests

__version__ = "2.0.0"

DEFAULT_BASE_URL = "https://api.aicomputeid.com"


class ComputeIDError(Exception):
    """
    Raised for every real API or network failure. Always carries the actual
    server response — status code and (when the server returned JSON) the
    real error body — never a fabricated or generic message.
    """

    def __init__(self, message, status_code=None, response_body=None):
        super().__init__(message)
        self.status_code = status_code
        self.response_body = response_body

    def __repr__(self):
        return f"<ComputeIDError status={self.status_code}: {self.args[0]!r}>"


class ComputeIDClient:
    """
    Real HTTP client for the ComputeID API.

    Args:
        api_key: your ComputeID API key. Required for every endpoint except
            the public GET .../verify routes (matches the server's own
            middleware/auth.py: verification is intentionally unauthenticated).
        base_url: defaults to the live production API. Point this at a local
            or staging server for testing (see tests/test_computeid.py).
        timeout: seconds before a request is aborted (default 15).
        session: optionally supply your own `requests.Session` (e.g. to reuse
            connection pooling across many clients); a new one is created if
            omitted.
    """

    def __init__(self, api_key=None, base_url=DEFAULT_BASE_URL, timeout=15, session=None):
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._session = session or requests.Session()

    def _headers(self):
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        return headers

    def _request(self, method, path, json_body=None, params=None, auth_required=True):
        if auth_required and not self.api_key:
            raise ComputeIDError(
                f"{method} {path} requires an API key, but this ComputeIDClient "
                f"was constructed without one. Pass api_key=... to ComputeIDClient()."
            )

        url = f"{self.base_url}{path}"
        try:
            resp = self._session.request(
                method, url, json=json_body, params=params,
                headers=self._headers(), timeout=self.timeout,
            )
        except requests.RequestException as e:
            raise ComputeIDError(f"network error calling {method} {path}: {e}") from e

        if resp.status_code >= 400:
            message = resp.text or resp.reason
            body = None
            try:
                body = resp.json()
                message = body.get("error") or body.get("detail") or message
            except ValueError:
                pass
            raise ComputeIDError(
                f"{method} {path} -> {resp.status_code}: {message}",
                status_code=resp.status_code,
                response_body=body,
            )

        if resp.status_code == 204 or not resp.content:
            return None
        try:
            return resp.json()
        except ValueError as e:
            raise ComputeIDError(
                f"{method} {path} returned {resp.status_code} with a non-JSON body: {resp.text[:200]!r}"
            ) from e

    # ── AgentPassport ────────────────────────────────────────────────────
    def register_agent(self, name, organization=None, capabilities=None, description=None):
        """POST /v1/agents/register — real, server-issued RSA + ML-DSA-87 passport (accounts registered before the 87 tier keep ML-DSA-65 passports)."""
        return self._request("POST", "/v1/agents/register", json_body={
            "name": name,
            "organization": organization,
            "capabilities": list(capabilities) if capabilities else [],
            "description": description,
        })

    def verify_agent(self, passport_id):
        """GET /v1/agents/:id/verify — public, no API key required."""
        return self._request("GET", f"/v1/agents/{passport_id}/verify", auth_required=False)

    def revoke_agent(self, passport_id, reason="Revoked"):
        """DELETE /v1/agents/:id/revoke"""
        return self._request("DELETE", f"/v1/agents/{passport_id}/revoke", json_body={"reason": reason})

    def log_agent_action(self, passport_id, action, details=None, outcome="success"):
        """POST /v1/agents/:id/actions"""
        return self._request("POST", f"/v1/agents/{passport_id}/actions", json_body={
            "action": action, "details": details or {}, "outcome": outcome,
        })

    def check_agent_capability(self, passport_id, capability):
        """GET /v1/agents/:id/capabilities/:name"""
        return self._request("GET", f"/v1/agents/{passport_id}/capabilities/{capability}")

    # ── DevicePassport (quantum-safe tier: ML-DSA-87) ───────────────────
    def register_device(self, name, device_category="generic", device_attestation_type=None, organization=None):
        """POST /v1/device-passports/register"""
        return self._request("POST", "/v1/device-passports/register", json_body={
            "name": name,
            "device_category": device_category,
            "device_attestation_type": device_attestation_type,
            "organization": organization,
        })

    def verify_device(self, passport_id):
        """GET /v1/device-passports/:id/verify — public, no API key required."""
        return self._request("GET", f"/v1/device-passports/{passport_id}/verify", auth_required=False)

    def revoke_device(self, passport_id, reason="manual_revocation"):
        """DELETE /v1/device-passports/:id/revoke"""
        return self._request("DELETE", f"/v1/device-passports/{passport_id}/revoke", json_body={"reason": reason})

    # ── WorkloadPassport (bounded execution instances) ──────────────────
    def register_workload(self, name, workload_type, organization=None, started_at=None,
                           expected_duration_seconds=None, parent_device_id=None):
        """
        POST /v1/workload-passports/register
        workload_type must be one the server accepts (e.g. 'container', 'batch_job',
        'gpu_task' — see the live API for the current enum; an invalid value raises
        ComputeIDError with the server's real 400 message listing valid options).
        """
        return self._request("POST", "/v1/workload-passports/register", json_body={
            "name": name,
            "workload_type": workload_type,
            "organization": organization,
            "started_at": started_at,
            "expected_duration_seconds": expected_duration_seconds,
            "parent_device_id": parent_device_id,
        })

    def verify_workload(self, passport_id):
        """GET /v1/workload-passports/:id/verify — public, no API key required."""
        return self._request("GET", f"/v1/workload-passports/{passport_id}/verify", auth_required=False)

    def revoke_workload(self, passport_id, reason="manual_revocation"):
        """DELETE /v1/workload-passports/:id/revoke"""
        return self._request("DELETE", f"/v1/workload-passports/{passport_id}/revoke", json_body={"reason": reason})

    # ── Trust Score ──────────────────────────────────────────────────────
    def get_trust_score(self, passport_id, action):
        """
        POST /v1/trust-score — contextual, per-action score (identity, authority,
        integrity, evidence, relationship dimensions). Not a static identity score;
        `action` is required and changes the result (see authority_trust).
        """
        return self._request("POST", "/v1/trust-score", json_body={
            "passport_id": passport_id, "action": action,
        })

    def get_trust_score_for_agent(self, agent_id, action):
        """GET /v1/trust/:agent_id?action=... — alias for get_trust_score()."""
        return self._request("GET", f"/v1/trust/{agent_id}", params={"action": action})

    def get_company_trust_summary(self, organization):
        """GET /v1/companies/:organization/trust-summary — org-level rollup."""
        return self._request("GET", f"/v1/companies/{organization}/trust-summary")

    # ── Trust Graph (passport-to-passport relationships) ────────────────
    def create_relationship(self, subject_passport_id, object_passport_id, relationship_type,
                             scope=None, evidence_payload=None, evidence_signature=None, established_by=None):
        """
        POST /v1/passport-relationships
        relationship_type: one of 'owns', 'delegates_to', 'runs_on', 'operates'.
        Directionality: subject -[relationship_type]-> object, e.g.
        create_relationship(owner_id, agent_id, 'owns') reads "owner owns agent".
        """
        return self._request("POST", "/v1/passport-relationships", json_body={
            "subject_passport_id": subject_passport_id,
            "object_passport_id": object_passport_id,
            "relationship_type": relationship_type,
            "scope": scope,
            "evidence_payload": evidence_payload,
            "evidence_signature": evidence_signature,
            "established_by": established_by,
        })

    def revoke_relationship(self, relationship_id, reason="manual_revocation", revoked_by=None):
        """DELETE /v1/passport-relationships/:id"""
        return self._request("DELETE", f"/v1/passport-relationships/{relationship_id}", json_body={
            "reason": reason, "revoked_by": revoked_by,
        })

    # ── Revocation Impact ────────────────────────────────────────────────
    def get_revocation_impact(self, passport_id):
        """
        GET /v1/passports/:id/revocation-impact
        This passport's own Trust Score plus, for every passport it owns/
        delegates to, a genuine "if this passport were revoked right now"
        relationship_trust recomputation (not an estimate — see the backend's
        lib/revocation-impact.js for how it's derived).
        """
        return self._request("GET", f"/v1/passports/{passport_id}/revocation-impact")


class AgentPassport:
    """
    Thin, real-backed wrapper around an agent passport's server response.
    Every method here delegates to a `ComputeIDClient` and makes a genuine
    HTTP call — this object caches only the LAST real response it received,
    never a local simulation of one.
    """

    def __init__(self, client, data):
        self._client = client
        self._data = data

    @classmethod
    def issue(cls, client, name, organization=None, capabilities=None, description=None):
        """Real replacement for the old (local-only) `AgentPassport.issue()`.
        Calls ComputeIDClient.register_agent() and wraps the real response."""
        data = client.register_agent(name, organization=organization,
                                      capabilities=capabilities, description=description)
        return cls(client, data)

    @property
    def passport_id(self):
        return self._data["passport_id"]

    @property
    def name(self):
        return self._data.get("name")

    @property
    def status(self):
        return self._data.get("status")

    @property
    def capabilities(self):
        return self._data.get("capabilities", [])

    def verify(self):
        """Re-fetches this passport's real, current state from the server."""
        self._data = self._client.verify_agent(self.passport_id)
        return self._data

    def is_trusted(self):
        """
        Real, live check — performs a fresh GET .../verify and returns True
        only if BOTH signatures independently verify AND status is active.
        This is a network call every time, not a cached local flag.
        """
        v = self.verify()
        return bool(v.get("signature_valid")) and bool(v.get("pq_signature_valid")) and v.get("status") == "active"

    def revoke(self, reason="Revoked"):
        self._data = self._client.revoke_agent(self.passport_id, reason=reason)
        return self._data

    def check_capability(self, capability):
        return self._client.check_agent_capability(self.passport_id, capability)

    def log_action(self, action, details=None, outcome="success"):
        return self._client.log_agent_action(self.passport_id, action, details=details, outcome=outcome)

    def get_trust_score(self, action):
        return self._client.get_trust_score(self.passport_id, action)

    def to_dict(self):
        return dict(self._data)

    def __repr__(self):
        return f"<AgentPassport {self.passport_id} | {self.name} | {self.status}>"


class PassportOffice:
    """
    Organisation-wide agent tracking. Real: every trust check re-verifies
    against the live server. This object only remembers WHICH passport_ids
    you've told it about — it never caches whether they're trusted.
    """

    def __init__(self, client, org_name):
        self.client = client
        self.org_name = org_name
        self._agent_ids = set()

    def register_agent(self, name, capabilities=None, description=None):
        """Issues a real passport (via the client) and starts tracking it."""
        passport = AgentPassport.issue(self.client, name, organization=self.org_name,
                                        capabilities=capabilities, description=description)
        self._agent_ids.add(passport.passport_id)
        return passport

    def track(self, passport_id):
        """Start tracking an already-existing passport_id issued elsewhere."""
        self._agent_ids.add(passport_id)

    def is_trusted(self, passport_id):
        """Real, live check via GET .../verify — not a local lookup."""
        v = self.client.verify_agent(passport_id)
        return bool(v.get("signature_valid")) and bool(v.get("pq_signature_valid")) and v.get("status") == "active"

    def revoke_agent(self, passport_id, reason="Revoked by PassportOffice"):
        return self.client.revoke_agent(passport_id, reason=reason)

    def get_active_agents(self):
        """
        Real: sends a live GET .../verify for every tracked passport_id right
        now and returns the real verification responses for the active ones.
        A passport_id that no longer resolves (e.g. never existed) is skipped,
        not silently treated as active.
        """
        active = []
        for pid in list(self._agent_ids):
            try:
                v = self.client.verify_agent(pid)
            except ComputeIDError:
                continue
            if v.get("status") == "active":
                active.append(v)
        return active

    def __repr__(self):
        return f"<PassportOffice {self.org_name} | tracking {len(self._agent_ids)} agents>"
