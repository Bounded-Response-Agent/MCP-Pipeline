"""Human-approved action envelopes and adaptive containment decisions."""

import json
import re
import secrets
from datetime import timedelta
from typing import Any

from approvals import ApprovalService, _canonical, _iso, _parse, _sha
from response_logic import ResponseError

SAFE_ACTIONS = {"block_network_flow", "restrict_network_flow", "disable_account"}
TERMINAL = {"completed", "escalation_required", "revoked", "denied", "expired"}


class ResponsePlans:
    """Authorize a bounded set of low-impact actions once, checking each use."""

    def __init__(self, approvals: ApprovalService):
        self.service = approvals
        self.scenario = approvals.scenario
        self.directory = approvals.dir / "plans"

    def _binding(self) -> str:
        s = self.scenario
        return _sha(_canonical({"case": s.findings, "profile": s.profile, "policy": s.policy,
                                "functions": s.functions, "dependencies": s.dependencies,
                                "scope": str(self.service.dir.resolve())}))

    def _save(self, record: dict[str, Any]) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self.directory / f"{record['plan_id']}.json"
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(record, indent=2), encoding="utf-8")
        temporary.replace(path)

    def _event(self, record: dict[str, Any], event: str, actor: str = "agent", **fields: Any) -> None:
        self.service.audit.append(event, actor, plan_id=record["plan_id"],
                                  case_id=record["case_id"], **fields)

    def _load(self, plan_id: str) -> dict[str, Any]:
        if not isinstance(plan_id, str) or not re.fullmatch(r"PLN-[a-f0-9]{12}", plan_id):
            raise ResponseError("Invalid response plan ID.")
        path = self.directory / f"{plan_id}.json"
        if not path.exists():
            raise ResponseError("No response plan exists in this case.")
        record = json.loads(path.read_text(encoding="utf-8"))
        if record["status"] not in TERMINAL:
            if self.service.clock() >= _parse(record["expires_at"]):
                record.update(status="expired", reason="The response plan expired.")
            elif record["binding"] != self._binding():
                record.update(status="escalation_required", reason="Case evidence, policy or environment changed.")
            else:
                return record
            self._save(record)
            self._event(record, "response_plan_stopped", reason=record["reason"])
        return record

    def request(self, rationale: str, max_changes: int = 4) -> dict[str, Any]:
        """Propose an exact action envelope, without executing any step."""
        if not isinstance(rationale, str) or not 1 <= len(rationale.strip()) <= 500:
            raise ResponseError("A rationale of 1–500 characters is required.")
        if type(max_changes) is not int or not 1 <= max_changes <= 6:
            raise ResponseError("Choose a limit between one and six changes.")
        with self.service._transaction():
            self.service.require_workflow_open()
            health = self.scenario.observe_cooling()
            if not health["healthy"]:
                raise ResponseError("Fresh healthy mission telemetry is required to propose a response plan.")
            options = self.scenario.list_response_options()["options"]
            scope = []
            for option in options:
                if (option["action"] in SAFE_ACTIONS and option["verdict"] == "allowed"
                        and option["approval_required"] == "soc_operator"):
                    sim = self.scenario.simulate_response(option["action"], option["target"])
                    self.service._check_lab_policy(sim, phase="proposal")
                    scope.append({"action": option["action"], "target": option["target"],
                                  "impact": sim["mission_impact"], "changes": sim["predicted_state_changes"],
                                  "rollback": sim["rollback"]})
            if not scope:
                raise ResponseError("No supported low-impact actions need plan authorization.")
            now = self.service.clock()
            record = {
                "plan_id": "PLN-" + secrets.token_hex(6), "case_id": self.scenario.findings["case_id"],
                "environment": self.scenario.profile["id"], "binding": self._binding(),
                "rationale": rationale.strip(), "scope": scope, "required_role": "soc_operator",
                "status": "pending", "requested_at": _iso(now),
                "expires_at": _iso(now + timedelta(seconds=900)), "max_changes": max_changes,
                "mission_limit_s": health["limit_s"],
                "recovery_policy": "On verification failure, scoped rollback if mission-safe, then stop for review.",
                "escalation_policy": "Failover, isolation, scope expansion, failed or uncertain results require human review.",
                "steps": [], "decided_by": None,
            }
            self._save(record)
            self._event(record, "response_plan_requested", scope=scope, max_changes=max_changes)
            return record

    def decide(self, plan_id: str, decision: str, role: str, name: str) -> dict[str, Any]:
        """Trusted operator channel. The model never receives a decision tool."""
        with self.service._transaction():
            record = self._load(plan_id)
            if decision not in ("approve", "deny", "revoke") or not name.strip():
                raise ResponseError("An operator and valid decision are required.")
            level = self.service._level(role)
            if decision in ("approve", "revoke") and level < self.service._level(record["required_role"]):
                raise ResponseError("The operator role cannot authorize this response plan.")
            permitted = ("pending",) if decision != "revoke" else ("approved", "running")
            if record["status"] not in permitted:
                raise ResponseError(f"The plan is {record['status']}; this decision is unavailable.")
            if decision == "approve":
                self.service.require_workflow_open()
                if not self.scenario.observe_cooling()["healthy"]:
                    raise ResponseError("Mission telemetry must be healthy before approval.")
                for item in record["scope"]:
                    sim = self.scenario.simulate_response(item["action"], item["target"])
                    if sim["verdict"] != "allowed":
                        raise ResponseError("The reviewed scope changed. Request a new plan.")
                    self.service._check_lab_policy(sim, phase="approval", operator_role=role)
                record["decided_by"] = {"name": name, "role": role}
                record["expires_at"] = _iso(self.service.clock() + timedelta(seconds=900))
            record["status"] = {"approve": "approved", "deny": "denied", "revoke": "revoked"}[decision]
            self._save(record)
            self._event(record, "response_plan_" + record["status"], actor=f"operator:{name}:{role}")
            return record

    def list(self) -> list[dict[str, Any]]:
        """Read the case's response plans and refresh expiry."""
        with self.service._transaction():
            return [self._load(path.stem) for path in sorted(self.directory.glob("PLN-*.json"))]

    def _stop(self, record: dict[str, Any], reason: str) -> dict[str, Any]:
        record.update(status="escalation_required", reason=reason)
        self._save(record)
        self._event(record, "response_plan_stopped", reason=reason)
        return record

    def _assess(self, record: dict[str, Any]) -> dict[str, Any]:
        if record["status"] not in ("approved", "running"):
            return record
        # Unfinished writes must be reconciled before relying on the observations.
        if record.get("in_flight"):
            return record
        health, probes = self.scenario.observe_cooling(), self.scenario.observe_threats()
        record["observations"] = {"cooling": health, "probes": probes}
        if not health["healthy"]:
            return self._stop(record, "Protected-service telemetry is unhealthy or unavailable.")
        if not probes or any("allowed" not in probe for probe in probes.values()):
            return self._stop(record, "Containment observations are missing.")
        if not any(probe["allowed"] > 0 for probe in probes.values()):
            record.update(status="completed", reason="All observed attack paths are contained; stop further changes.")
            record["next_options"] = []
            self._save(record)
            self._event(record, "response_plan_completed", observations=record["observations"])
            return record
        if len(record["steps"]) >= record["max_changes"]:
            return self._stop(record, "The approved change limit was reached; residual threats require review.")
        plan = self.scenario.compare_response_plans()["recommended_plan"]
        scope = {(item["action"], item["target"]) for item in record["scope"]}
        attempted = {(step["action"], step["target"]) for step in record["steps"]}
        steps = plan["steps"] if plan else []
        options = [item for item in steps if (item["action"], item["target"]) in scope
                   and (item["action"], item["target"]) not in attempted and item["verdict"] == "allowed"]
        if not options:
            return self._stop(record, "No effective next step is inside this authorization. Request review or OT escalation.")
        # The planner selected a minimal effective combination; the model chooses the next step within it.
        record["next_options"] = [{"action": item["action"], "target": item["target"],
                                   "reason": item["reasons"], "impact": item["impact"]} for item in options]
        self._save(record)
        return record

    def status(self, plan_id: str) -> dict[str, Any]:
        """Return live observations and the permitted next decisions."""
        with self.service._transaction():
            record = self._load(plan_id)
            try:
                return self._assess(record)
            except ResponseError as exc:
                return self._stop(record, str(exc))

    def execute(self, plan_id: str, action: str, target: str) -> dict[str, Any]:
        """Execute one freshly assessed step within a human-approved plan."""
        with self.service._transaction():
            self.service.require_workflow_open()
            record = self._load(plan_id)
            if record["status"] not in ("approved", "running"):
                raise ResponseError(f"Plan is {record['status']}; autonomous changes are blocked.")
            try:
                if record.get("in_flight"):
                    child_id = record["in_flight"]
                    child = self.service._load(child_id)
                    if (action, target) != (child["action"], child["target"]):
                        raise ResponseError("Reconcile the previous plan step before choosing another action.")
                    if f"EXE-{child_id[4:]}" not in self.scenario.executions:
                        return self._stop(record, "An interrupted change has an uncertain result. Operator review required.")
                else:
                    self._assess(record)
                    if record["status"] in TERMINAL:
                        return record
                    allowed = {(item["action"], item["target"]) for item in record.get("next_options", [])}
                    if (action, target) not in allowed:
                        self._event(record, "response_plan_action_blocked", action=action, target=target)
                        raise ResponseError("This step is outside the current approved response choices.")
                    child = self.service._request(action, target, f"Delegated by {plan_id}: {record['rationale']}"[:500])
                    if child.get("status") != "pending" or child.get("note"):
                        return self._stop(record, "A separate action approval or case review must be resolved.")
                    child_id = child["approval_id"]
                    child = self.service._load(child_id)
                    child.update(status="approved", delegated_plan_id=plan_id,
                                 decided_by=record["decided_by"], expires_at=record["expires_at"])
                    self.service._save(child)
                    record.update(status="running", in_flight=child_id)
                    record["steps"].append({"action": action, "target": target, "approval_id": child_id})
                    self._save(record)
                    self._event(record, "response_plan_step_selected", action=action, target=target,
                                approval_id=child_id, reason="Selected from the least disruptive effective remaining plan.")
                    self.service.audit.append("approval_delegated", f"plan:{plan_id}", approval_id=child_id,
                                              action=action, target=target, operator=record["decided_by"])
                result = self.service._execute_approved(child_id, delegated_plan=plan_id)
                record["steps"][-1]["result"] = result
                record.pop("in_flight", None)
                self._save(record)
                if result["status"] != "verified":
                    return self._stop(record, "Verification failed. Review the recorded recovery before further action.")
                return self._assess(record)
            except ResponseError as exc:
                # Rejected scope choices should remain reviewable without consuming authority.
                if str(exc) == "This step is outside the current approved response choices.":
                    raise
                return self._stop(record, str(exc))
