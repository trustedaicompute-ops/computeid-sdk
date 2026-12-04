"""
Real tests for computeid.py's HTTP client — v2.0.0 rewrite.

These tests make GENUINE HTTP requests against a real, running computeid-backend
server (server.js) pointed at a real Postgres database, exactly the way this
package's own end user would use it. Nothing here mocks requests or fabricates
a response — if the server or database is unreachable, tests fail loudly
rather than silently passing on a fake success.

Why a local server, not the public production API: this is a public package's
test suite; running it against https://api.aicomputeid.com would need a real
production API key checked into (or fetched by) CI, would pollute production
data with test passports on every run, and offers no way to test error paths
like "server unreachable." A local instance of the same real server code,
pointed at a throwaway database, gives every test a genuinely live HTTP
target without those problems — this is the same pattern
computeid-backend's own test suite (tests/*.test.js) uses.

Setup (must be running BEFORE this file is invoked):
    computeid-backend checked out locally, server.js started against a real
    Postgres database (e.g. computeid_test) with a valid, active,
    account-linked API key. Point this file at it via environment variables:

        COMPUTEID_TEST_BASE_URL   (default: http://127.0.0.1:3098)
        COMPUTEID_TEST_API_KEY    (required — tests skip loudly without it)

Run:
    python3 -m unittest tests/test_computeid.py -v
"""
import os
import sys
import unittest
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from computeid import ComputeIDClient, ComputeIDError, AgentPassport, PassportOffice  # noqa: E402

BASE_URL = os.environ.get("COMPUTEID_TEST_BASE_URL", "http://127.0.0.1:3098")
API_KEY = os.environ.get("COMPUTEID_TEST_API_KEY")


def unique_name(base):
    return f"{base}-{uuid.uuid4().hex[:8]}"


@unittest.skipUnless(API_KEY, "COMPUTEID_TEST_API_KEY not set — see module docstring for setup")
class TestComputeIDClientReal(unittest.TestCase):
    """Every test below hits a real, running server. No mocks."""

    def setUp(self):
        self.client = ComputeIDClient(api_key=API_KEY, base_url=BASE_URL, timeout=10)

    # ── AgentPassport lifecycle ──────────────────────────────────────────

    def test_register_agent_is_a_real_server_issued_passport(self):
        data = self.client.register_agent(
            unique_name("sdk-test-agent"), organization="sdk-test-suite", capabilities=["read"]
        )
        self.assertIn("passport_id", data)
        self.assertEqual(data["status"], "active")
        # Real crypto material, not a fabricated placeholder.
        self.assertIn("BEGIN PUBLIC KEY", data["public_key"])
        self.assertTrue(data["signature"])
        self.assertEqual(data["pq_signature_algorithm"], "ML-DSA-87")  # new registrations; pre-87 passports stay ML-DSA-65

    def test_verify_agent_reflects_real_server_state(self):
        reg = self.client.register_agent(unique_name("sdk-test-verify"), organization="sdk-test-suite")
        v = self.client.verify_agent(reg["passport_id"])
        self.assertTrue(v["signature_valid"])
        self.assertTrue(v["pq_signature_valid"])
        self.assertEqual(v["status"], "active")

    def test_revoke_agent_then_verify_shows_real_revocation(self):
        reg = self.client.register_agent(unique_name("sdk-test-revoke"), organization="sdk-test-suite")
        rev = self.client.revoke_agent(reg["passport_id"], reason="sdk test revocation")
        self.assertEqual(rev["status"], "revoked")

        v = self.client.verify_agent(reg["passport_id"])
        self.assertEqual(v["status"], "revoked")
        # Revocation is a status fact, not a signature fact — the same
        # invariant tested throughout computeid-backend tonight.
        self.assertTrue(v["signature_valid"])

    def test_check_capability_granted_and_denied_for_real(self):
        reg = self.client.register_agent(
            unique_name("sdk-test-cap"), organization="sdk-test-suite", capabilities=["invoke:llm"]
        )
        granted = self.client.check_agent_capability(reg["passport_id"], "invoke:llm")
        self.assertTrue(granted["granted"])

        denied = self.client.check_agent_capability(reg["passport_id"], "write:payments")
        self.assertFalse(denied["granted"])
        self.assertEqual(denied["reason"], "capability_not_found")

    def test_log_agent_action_is_persisted_server_side(self):
        reg = self.client.register_agent(unique_name("sdk-test-log"), organization="sdk-test-suite")
        result = self.client.log_agent_action(reg["passport_id"], "web_search", details={"query": "gpu prices"})
        self.assertEqual(result["action"], "web_search")
        self.assertEqual(result["outcome"], "success")

    # ── Trust Score ──────────────────────────────────────────────────────

    def test_trust_score_is_computed_for_real_including_relationship_dimension(self):
        reg = self.client.register_agent(
            unique_name("sdk-test-trust"), organization="sdk-test-suite", capabilities=["read"]
        )
        score = self.client.get_trust_score(reg["passport_id"], "read")
        self.assertEqual(score["trust_score"], 100)
        self.assertEqual(score["max_score"], 125)
        self.assertEqual(score["decision"], "ALLOW")
        self.assertIn("relationship_trust", score["dimensions"])

    def test_trust_score_for_agent_alias_matches_post_endpoint(self):
        reg = self.client.register_agent(unique_name("sdk-test-trust-alias"), organization="sdk-test-suite",
                                          capabilities=["read"])
        via_post = self.client.get_trust_score(reg["passport_id"], "read")
        via_get = self.client.get_trust_score_for_agent(reg["passport_id"], "read")
        self.assertEqual(via_post["trust_score"], via_get["trust_score"])
        self.assertEqual(via_post["decision"], via_get["decision"])

    # ── Trust Graph + Revocation Impact ──────────────────────────────────

    def test_relationship_and_revocation_impact_end_to_end_real(self):
        owner = self.client.register_agent(unique_name("sdk-test-owner"), organization="sdk-test-suite",
                                            capabilities=["read"])
        dependent = self.client.register_agent(unique_name("sdk-test-dependent"), organization="sdk-test-suite",
                                                capabilities=["read"])

        rel = self.client.create_relationship(owner["passport_id"], dependent["passport_id"], "owns")
        self.assertEqual(rel["relationship_type"], "owns")

        impact = self.client.get_revocation_impact(owner["passport_id"])
        self.assertEqual(impact["revocation_impact"]["relationship_count"], 1)
        related = impact["revocation_impact"]["related_passports"][0]
        self.assertEqual(related["passport_id"], dependent["passport_id"])
        self.assertGreater(related["relationship_trust_now"]["score"], 0)

        rev = self.client.revoke_relationship(rel["id"])
        self.assertTrue(rev["revoked_at"])

    # ── DevicePassport / WorkloadPassport ────────────────────────────────

    def test_device_passport_lifecycle_real(self):
        reg = self.client.register_device(unique_name("sdk-test-device"), device_category="gpu")
        self.assertIn("passport_id", reg)
        v = self.client.verify_device(reg["passport_id"])
        self.assertEqual(v["status"], "active")
        rev = self.client.revoke_device(reg["passport_id"], reason="sdk test")
        self.assertEqual(rev["status"], "revoked")

    def test_workload_passport_lifecycle_real(self):
        reg = self.client.register_workload(unique_name("sdk-test-workload"), workload_type="container")
        self.assertIn("passport_id", reg)
        v = self.client.verify_workload(reg["passport_id"])
        self.assertEqual(v["status"], "active")
        rev = self.client.revoke_workload(reg["passport_id"], reason="sdk test")
        self.assertEqual(rev["status"], "revoked")

    # ── Real error handling — genuine HTTP failures, not swallowed ────────

    def test_verify_nonexistent_passport_raises_with_real_404(self):
        with self.assertRaises(ComputeIDError) as ctx:
            self.client.verify_agent("00000000-0000-0000-0000-000000000000")
        self.assertEqual(ctx.exception.status_code, 404)
        self.assertIn("not found", str(ctx.exception).lower())

    def test_register_workload_invalid_type_raises_with_real_400(self):
        with self.assertRaises(ComputeIDError) as ctx:
            self.client.register_workload(unique_name("sdk-test-badtype"), workload_type="not_a_real_type")
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertIn("workload_type must be one of", str(ctx.exception))

    def test_missing_api_key_raises_before_any_network_call(self):
        anon_client = ComputeIDClient(base_url=BASE_URL)
        with self.assertRaises(ComputeIDError) as ctx:
            anon_client.register_agent(unique_name("sdk-test-noauth"))
        self.assertIsNone(ctx.exception.status_code)  # never even sent — no key to send

    def test_wrong_api_key_raises_with_real_401(self):
        bad_client = ComputeIDClient(api_key="not-a-real-key", base_url=BASE_URL)
        with self.assertRaises(ComputeIDError) as ctx:
            bad_client.register_agent(unique_name("sdk-test-badkey"))
        self.assertEqual(ctx.exception.status_code, 401)

    # ── Object-oriented wrapper (AgentPassport / PassportOffice) ─────────

    def test_agent_passport_wrapper_is_genuinely_real(self):
        passport = AgentPassport.issue(self.client, unique_name("sdk-test-wrapper"),
                                        organization="sdk-test-suite", capabilities=["read"])
        self.assertTrue(passport.is_trusted())  # real network call
        passport.log_action("did_a_thing")
        passport.revoke(reason="done")
        self.assertFalse(passport.is_trusted())  # re-verifies for real, now revoked

    def test_passport_office_tracks_and_verifies_for_real(self):
        office = PassportOffice(self.client, org_name=unique_name("sdk-test-office"))
        p1 = office.register_agent(unique_name("sdk-test-office-agent1"))
        p2 = office.register_agent(unique_name("sdk-test-office-agent2"))
        office.revoke_agent(p2.passport_id)

        active = office.get_active_agents()
        active_ids = {a["passport_id"] for a in active}
        self.assertIn(p1.passport_id, active_ids)
        self.assertNotIn(p2.passport_id, active_ids)


if __name__ == "__main__":
    unittest.main()
