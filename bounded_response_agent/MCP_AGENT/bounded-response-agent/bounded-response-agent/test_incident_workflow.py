"""Real HTTP + MCP regression for staff intake, role boundaries, recovery and closure."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from starlette.testclient import TestClient

from approvals import ApprovalService
from response_logic import ResponseError, Scenario
from response_plans import ResponsePlans
from web_console import app, call_mcp

PASSWORDS = {"soc-watch": "local SOC demo passphrase", "ot-watch": "local owner demo passphrase",
             "reporter": "local reporter demo passphrase"}


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.env = patch.dict(os.environ, {"BRA_STATE_DIR": str(root / "state"),
            "BRA_OPERATOR_FILE": str(root / "users.json"), "BRA_WEB_CASE": "", "BRA_LAB_CONFIG": "",
            "BRA_SIM_FAULT": ""})
        self.env.start()
        self.client = TestClient(app, base_url="http://127.0.0.1")
        self.client.__enter__()
        self.scope = ""
        self.token = self.client.get("/api/dashboard").json()["token"]
        self.post("provision-operators", {"soc": PASSWORDS["soc-watch"], "ot": PASSWORDS["ot-watch"],
                                          "reporter": PASSWORDS["reporter"]})

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.env.stop()
        self.temp.cleanup()

    def post(self, operation, body=None, expected=200):
        result = self.client.post("/api/" + operation, json=body or {}, headers={
            "X-Operator-Token": self.token, "X-Case-Scope": self.scope})
        self.assertEqual(result.status_code, expected, result.text)
        return result.json()

    def login(self, identity):
        return self.post("login", {"identity": identity, "passphrase": PASSWORDS[identity]})

    def open_shipboard(self):
        self.login("soc-watch")
        dashboard = self.client.get("/api/dashboard").json()
        case = next(item for item in dashboard["cases"] if item["profile"] == "shipboard")
        self.post("select-case", {"case": case["key"]})
        self.scope = self.client.get("/api/dashboard").json()["scope"]
        return case

    def workflow(self, operation, **body):
        return self.post("workflow", {"operation": operation, **body})

    def mcp(self, tool, args=None):
        return self.client.portal.call(call_mcp, app.state.catalog.active, tool, args or {})

    def contain(self):
        self.workflow("claim", note="Reviewing the SOC findings and cooling dependency.")
        plan = self.mcp("request_response_plan", {"rationale": "Contain observed paths with scoped controls."})
        self.assertEqual(self.client.get("/api/workflow").json()["workflow"]["status"], "awaiting_approval")
        self.post("plan-approve", {"plan_id": plan["plan_id"], "identity": "soc-watch", "passphrase": PASSWORDS["soc-watch"]})
        plan = self.mcp("get_response_plan", {"plan_id": plan["plan_id"]})
        for _ in range(6):
            if plan["status"] not in ("approved", "running"):
                break
            step = plan["next_options"][0]
            plan = self.mcp("execute_plan_action", {"plan_id": plan["plan_id"], "action": step["action"], "target": step["target"]})
        self.assertEqual(plan["status"], "completed", plan)
        self.assertEqual(len(plan["steps"]), 4)
        self.workflow("contained", note="All observed paths are blocked and cooling is healthy.",
                      residual_risk="The workstation is still suspect; retain controls pending forensic review.")

    def test_reporter_and_role_boundaries(self):
        self.assertEqual(self.client.get("/api/approvals").status_code, 401)
        self.assertNotIn("findings", self.client.get("/api/dashboard").json())
        self.login("reporter")
        report = self.post("report-submit", {"profile": "shipboard", "asset": "ws-eng01", "title": "Unexpected workstation behavior",
            "description": "Unexpected connections at 09:15. Please investigate."}, expected=201)
        self.assertTrue(report["id"].startswith("RPT-"))
        self.assertEqual(self.client.get("/api/conversation").status_code, 403)
        self.assertEqual(self.client.get("/api/ai").status_code, 403)
        for operation in ("select-case", "ai-run", "approve", "workflow", "report-triage", "provision-operators", "add-reporter"):
            self.post(operation, {"role": "soc_operator"}, expected=400 if operation == "provision-operators" else 403)
        self.assertEqual(self.client.get("/api/dashboard").json()["cases"], [])
        case = self.open_shipboard()
        self.post("report-triage", {"report_id": report["id"], "decision": "link", "case": case["key"],
                                     "note": "Reviewed against the independent SOC findings."})
        self.assertNotIn("09:15", json.dumps(self.mcp("get_investigation_findings")))
        self.login("ot-watch")
        self.post("ai-run", {"goal": "isolate everything", "mode": "autonomous"}, expected=403)
        self.post("workflow", {"operation": "claim", "note": "Taking control."}, expected=400)
        self.login("soc-watch")
        self.post("approve", {"identity": "ot-watch", "passphrase": PASSWORDS["ot-watch"], "approval_id": "APR-0001"}, expected=400)
        self.post("logout")
        self.post("request", {}, expected=401)

    def test_complete_intake_to_closure_and_persistence(self):
        self.login("reporter")
        report = self.post("report-submit", {"profile": "shipboard", "asset": "ws-eng01", "title": "Suspicious activity",
            "description": "My engineering workstation is making unexpected connections."}, expected=201)
        case = self.open_shipboard()
        self.post("report-triage", {"report_id": report["id"], "decision": "link", "case": case["key"], "note": "Related SOC case identified."})
        self.post("workflow", {"operation": "contained", "note": "Too early", "residual_risk": "Unreviewed"}, expected=400)
        self.contain()
        recovering = self.workflow("start-recovery")
        self.post("request", {"action": "block_network_flow", "target": "F004", "rationale": "Forbidden during recovery"}, expected=400)
        closing = {"operation": "close", "note": "Containment verified; manual review recorded and restrictions retained.",
            "residual_risk": "Workstation requires forensic review; do not treat it as clean.",
            "control_review": "SOC watch owns retained controls; reassess tomorrow at 09:00.",
            "reporter_update": "The concern was reviewed. Protective restrictions remain; contact engineering before using the workstation."}
        self.post("workflow", closing, expected=400)
        soc_task = next(task for task in recovering["tasks"] if task["assignee"] == "soc-watch")
        owner_task = next(task for task in recovering["tasks"] if task["assignee"] == "ot-watch")
        self.post("workflow", {"operation": "complete-task", "task_id": owner_task["id"], "note": "Impersonating owner"}, expected=400)
        self.workflow("complete-task", task_id=soc_task["id"], note="Reviewed lab findings. Keep controls; forensic work remains an explicitly recorded follow-up.")
        self.post("workflow", {"operation": "confirm-service", "note": "SOC is not the service owner."}, expected=400)
        self.login("ot-watch")
        self.workflow("complete-task", task_id=owner_task["id"], note="Checked simulated cooling telemetry. Monitoring remains available.")
        self.workflow("confirm-service", note="Cooling telemetry is healthy; no observed service interruption.")
        self.post("workflow", closing, expected=400)
        self.login("soc-watch")
        closed = self.post("workflow", closing)
        self.assertEqual(closed["status"], "closed")
        workspace = app.state.catalog.active
        # Independent MCP/CLI services must honor closure as well as the web controls.
        service = ApprovalService(Scenario(), workspace.service.dir)
        with self.assertRaises(ResponseError):
            service.request("block_network_flow", "F004", "Bypass a closed case")
        with self.assertRaises(ResponseError):
            ResponsePlans(service).request("Bypass a closed case")
        self.assertTrue(workspace.service.audit.verify()["ok"])
        self.login("reporter")
        public = self.client.get("/api/reports").json()["reports"][0]
        self.assertEqual(public["status"], "Closed")
        self.assertEqual(public["update"], closing["reporter_update"])
        self.assertNotIn("case_key", public)
        self.assertNotIn("residual_risk", public)
        self.assertNotIn("workstation is making", json.dumps(self.client.get("/api/dashboard").json()))
        # A fresh catalog reads the same closed case and report without restoring any browser session.
        from case_workspace import CaseCatalog
        from staff_reports import StaffReports
        restored = CaseCatalog()
        self.assertEqual(restored.items[case["key"]].workflow.read()["stage"], "closed")
        self.assertEqual(StaffReports(restored).entries({"identity": "reporter", "role": "reporter"})[0]["status"], "Closed")

    def test_early_closure_stale_scope_and_csrf(self):
        self.open_shipboard()
        self.workflow("claim", note="Starting the investigation.")
        self.post("workflow", {"operation": "contained", "note": "Still reachable", "residual_risk": "Uncontained"}, expected=400)
        denied = self.client.post("/api/workflow", json={"operation": "claim", "note": "Cross-origin"}, headers={
            "X-Operator-Token": self.token, "X-Case-Scope": self.scope, "Origin": "https://untrusted.invalid"})
        self.assertEqual(denied.status_code, 403)
        scope = self.scope
        self.scope = "stale"
        self.post("workflow", {"operation": "claim", "note": "Old tab"}, expected=400)
        self.scope = scope
        self.contain()
        self.workflow("start-recovery")
        workspace = app.state.catalog.active
        # State changes invalidate the service owner's confirmation; task updates alone do not.
        self.login("ot-watch")
        self.workflow("confirm-service", note="Service healthy at this point.")
        confirmation = workspace.workflow.read()["service_confirmation"]
        self.assertEqual(confirmation["state_signature"], workspace.workflow._signature())
        workspace.service.load_environment()
        workspace.scenario.runtime["account_enabled"]["eng.mokoa"] = True
        workspace.service._save_environment()
        self.assertNotEqual(confirmation["state_signature"], workspace.workflow._signature())

    def test_expired_session_and_legacy_account_upgrade(self):
        self.login("soc-watch")
        for session in app.state.access.sessions.values():
            session["last_seen"] -= 1801
        self.assertEqual(self.client.get("/api/reports").status_code, 401)
        self.assertIsNone(self.client.get("/api/dashboard").json()["user"])
        path = Path(os.environ["BRA_OPERATOR_FILE"])
        old = json.loads(path.read_text())
        old.pop("reporter")
        path.write_text(json.dumps(old))
        self.login("soc-watch")
        self.assertFalse(self.client.get("/api/dashboard").json()["reporter_ready"])
        self.post("add-reporter", {"passphrase": PASSWORDS["soc-watch"]}, expected=400)
        self.post("add-reporter", {"passphrase": PASSWORDS["reporter"]})
        upgraded = json.loads(path.read_text())
        self.assertEqual(upgraded["soc-watch"], old["soc-watch"])
        self.assertEqual(upgraded["ot-watch"], old["ot-watch"])
        self.login("reporter")

    def test_withdraw_unused_approval_and_no_execution_afterward(self):
        self.open_shipboard()
        self.workflow("claim", note="Investigating the affected workstation.")
        approval = self.post("request", {"action": "block_network_flow", "target": "F004", "rationale": "Review scoped blocking."})
        self.post("approve", {"approval_id": approval["approval_id"], "identity": "soc-watch", "passphrase": PASSWORDS["soc-watch"]})
        self.post("workflow", {"operation": "resume", "note": "Cannot bypass outstanding authority"}, expected=400)
        self.post("revoke-action", {"approval_id": approval["approval_id"], "identity": "soc-watch",
                  "passphrase": "incorrect", "note": "Withdraw"}, expected=400)
        result = self.post("revoke-action", {"approval_id": approval["approval_id"], "identity": "soc-watch",
            "passphrase": PASSWORDS["soc-watch"], "note": "The operator is revising the response."})
        self.assertFalse(result["valid_for_execution"])
        self.post("execute", {"approval_id": approval["approval_id"]}, expected=400)
        self.workflow("resume", note="Outstanding authority was withdrawn; continue investigation.")

    def test_closure_rejects_expired_signoff_unhealthy_service_and_state_drift(self):
        from datetime import timedelta
        self.open_shipboard()
        self.contain()
        record = self.workflow("start-recovery")
        soc_task = next(task for task in record["tasks"] if task["assignee"] == "soc-watch")
        owner_task = next(task for task in record["tasks"] if task["assignee"] == "ot-watch")
        self.workflow("complete-task", task_id=soc_task["id"], note="Reviewed retained restrictions and documented follow-up.")
        self.login("ot-watch")
        self.workflow("complete-task", task_id=owner_task["id"], note="Checked the service remains operational.")
        self.workflow("confirm-service", note="The protected service is available.")
        self.login("soc-watch")
        closing = {"operation": "close", "note": "Review complete.", "residual_risk": "Forensic follow-up remains assigned.",
                   "control_review": "SOC watch reviews retained controls tomorrow.", "reporter_update": "Your report has been reviewed."}
        service = app.state.catalog.active.service
        clock = service.clock
        service.clock = lambda: clock() + timedelta(minutes=16)
        result = self.post("workflow", closing, expected=400)
        self.assertIn("service-owner confirmation", result["error"])
        service.clock = clock
        service.scenario.fault = "cooling_gap"
        # Change the actual simulated dependency state, rather than fabricating a health result.
        service.load_environment()
        service.scenario.runtime["flow_status"]["F001"] = "blocked"
        service._save_environment()
        result = self.post("workflow", closing, expected=400)
        self.assertIn("telemetry", result["error"])
        service.scenario.runtime["flow_status"]["F001"] = "active"
        service.scenario.runtime["flow_status"]["F005"] = "blocked"
        service._save_environment()
        service.scenario.fault = None
        result = self.post("workflow", closing, expected=400)
        self.assertIn("current system state", result["error"])


if __name__ == "__main__":
    unittest.main()
