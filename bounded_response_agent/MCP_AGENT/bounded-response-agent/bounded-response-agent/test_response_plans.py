"""Regression checks for plan authority, adaptive response, and safe recovery."""

import tempfile
import unittest
from pathlib import Path

from approvals import ApprovalService
from profiles import profile_path
from response_logic import ResponseError, Scenario
from response_plans import ResponsePlans


class PlanTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.scenario = Scenario()
        self.service = ApprovalService(self.scenario, self.temp.name)
        self.plans = ResponsePlans(self.service)

    def authorize(self, changes=4):
        plan = self.plans.request("Contain observed paths while preserving cooling.", changes)
        return self.plans.decide(plan["plan_id"], "approve", "soc_operator", "Test SOC")

    def next_step(self, plan):
        fresh = self.plans.status(plan["plan_id"])
        item = fresh["next_options"][0]
        return self.plans.execute(plan["plan_id"], item["action"], item["target"])

    def test_pending_plan_cannot_execute(self):
        plan = self.plans.request("Review containment.")
        with self.assertRaises(ResponseError):
            self.plans.execute(plan["plan_id"], "block_network_flow", "F004")
        self.assertEqual(self.scenario.runtime["flow_status"]["F004"], "active")

    def test_single_authorization_completes_four_steps_and_stops(self):
        plan = self.authorize()
        while plan["status"] in ("approved", "running"):
            plan = self.next_step(plan)
        self.assertEqual(plan["status"], "completed")
        self.assertEqual(len(plan["steps"]), 4)
        self.assertTrue(all(step["result"]["verification"]["verified"] for step in plan["steps"]))
        events = self.service.audit.read(limit=200)
        self.assertEqual(len([e for e in events if e["event"] == "response_plan_approved"]), 1)
        self.assertEqual(len([e for e in events if e["event"] == "approval_delegated"]), 4)
        self.assertFalse(any(e["event"] == "approval_approved" for e in events))
        with self.assertRaises(ResponseError):
            self.plans.execute(plan["plan_id"], "block_network_flow", "F004")

    def test_in_scope_but_needlessly_disruptive_choice_is_rejected(self):
        plan = self.authorize()
        with self.assertRaisesRegex(ResponseError, "outside"):
            self.plans.execute(plan["plan_id"], "block_network_flow", "F005")
        self.assertEqual(self.plans.status(plan["plan_id"])["steps"], [])

    def test_high_impact_step_requires_separate_authorization(self):
        plan = self.authorize()
        for action, target in (("isolate_endpoint", "ws-eng01"), ("failover_to_backup", "cooling_monitoring")):
            with self.assertRaisesRegex(ResponseError, "outside"):
                self.plans.execute(plan["plan_id"], action, target)
        self.assertFalse(self.scenario.runtime["device_isolated"]["ws-eng01"])

    def test_verification_failure_recovers_only_failed_change_then_stops(self):
        plan = self.next_step(self.authorize())
        self.scenario.fault = "ineffective_F005"
        plan = self.next_step(plan)
        self.assertEqual(plan["status"], "escalation_required")
        self.assertEqual(plan["steps"][-1]["result"]["status"], "rolled_back")
        self.assertEqual(self.scenario.runtime["flow_status"]["F005"], "active")
        self.assertEqual(self.scenario.runtime["flow_status"]["F004"], "blocked")
        self.assertTrue(self.scenario.observe_cooling()["healthy"])

    def test_early_success_skips_actions_already_contained(self):
        plan = self.authorize()
        # Fixture emulates an independent defender containing three remaining paths.
        self.scenario.runtime["flow_status"]["F005"] = "restricted"
        self.scenario.runtime["flow_status"]["F006"] = "restricted"
        self.scenario.runtime["account_enabled"]["eng.mokoa"] = False
        self.service._save_environment()
        plan = self.next_step(plan)
        self.assertEqual(plan["status"], "completed")
        self.assertEqual(len(plan["steps"]), 1)

    def test_residual_activity_selects_new_step_after_each_observation(self):
        plan = self.next_step(self.authorize())
        targets = {item["target"] for item in plan["next_options"]}
        self.assertNotIn("F004", targets)
        self.assertIn("F005", targets)
        plan = self.next_step(plan)
        self.assertNotIn("F005", {item["target"] for item in plan["next_options"]})

    def test_budget_stops_with_residual_paths(self):
        plan = self.next_step(self.authorize(changes=1))
        self.assertEqual(plan["status"], "escalation_required")
        self.assertEqual(len(plan["steps"]), 1)

    def test_expiry_blocks_new_mutations(self):
        plan = self.authorize()
        plan["expires_at"] = "2000-01-01T00:00:00Z"
        self.plans._save(plan)
        with self.assertRaisesRegex(ResponseError, "expired"):
            self.plans.execute(plan["plan_id"], "block_network_flow", "F004")

    def test_revocation_blocks_the_next_step(self):
        plan = self.next_step(self.authorize())
        self.plans.decide(plan["plan_id"], "revoke", "soc_operator", "Test SOC")
        with self.assertRaisesRegex(ResponseError, "revoked"):
            self.next_step(plan)
        self.assertEqual(self.scenario.runtime["flow_status"]["F005"], "active")

    def test_policy_change_invalidates_existing_authority(self):
        plan = self.authorize()
        self.scenario.policy["policy_version"] = "updated"
        self.assertEqual(self.plans.status(plan["plan_id"])["status"], "escalation_required")

    def test_restart_reassesses_without_reapplying_a_finished_step(self):
        plan = self.next_step(self.authorize())
        restored = ResponsePlans(ApprovalService(Scenario(), self.temp.name))
        current = restored.status(plan["plan_id"])
        self.assertEqual(current["steps"], plan["steps"])
        self.assertNotIn("F004", {item["target"] for item in current["next_options"]})

    def test_delegated_child_cannot_bypass_plan_gate(self):
        plan = self.next_step(self.authorize())
        with self.assertRaisesRegex(ResponseError, "plan authorization"):
            self.service.execute_approved(plan["steps"][0]["approval_id"])

    def test_unhealthy_telemetry_stops_before_next_change(self):
        plan = self.next_step(self.authorize())
        self.scenario.observe_cooling = lambda *args: {"healthy": False}
        plan = self.plans.status(plan["plan_id"])
        self.assertEqual(plan["status"], "escalation_required")
        self.assertEqual(self.scenario.runtime["flow_status"]["F005"], "active")

    def test_plan_id_from_other_case_has_no_authority(self):
        plan = self.authorize()
        with tempfile.TemporaryDirectory() as other:
            enterprise = ResponsePlans(ApprovalService(Scenario(profile_path("enterprise")), other))
            with self.assertRaisesRegex(ResponseError, "No response plan"):
                enterprise.status(plan["plan_id"])


if __name__ == "__main__":
    unittest.main()
