"""Human-owned case lifecycle. Model messages cannot change lifecycle or close cases."""

import json
import os
import secrets

from approvals import _canonical, _iso, _sha, _parse
from response_logic import ResponseError

STAGES = {"needs_review": "Needs review", "investigating": "Investigating", "awaiting_approval": "Awaiting approval",
          "responding": "Responding", "escalation_required": "Escalation required", "contained": "Contained",
          "recovering": "Recovering", "closed": "Closed"}


def text(value, label, maximum=1200):
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= maximum:
        raise ResponseError(f"Provide {label} with 1–{maximum} characters.")
    return value.strip()


class IncidentWorkflow:
    def __init__(self, workspace):
        self.workspace = workspace
        self.service = workspace.service
        self.path = self.service.dir / "workflow.json"

    def read(self):
        if self.path.exists():
            return json.loads(self.path.read_text(encoding="utf-8"))
        return {"stage": "needs_review", "owner": None, "residual_risk": "", "tasks": [],
                "service_confirmation": None, "events": [], "review_seq": 0}

    def _save(self, record, user, event, note):
        at = _iso(self.service.clock())
        record["updated_at"] = at
        record["events"] = (record["events"] + [{"at": at, "actor": user["identity"], "event": event,
                                                 "note": note, "stage": record["stage"]}])[-100:]
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(record, indent=2), encoding="utf-8")
        os.replace(temporary, self.path)
        self.service.audit.append("incident_" + event, "user:" + user["identity"],
                                  case_id=self.workspace.summary()["case_id"], stage=record["stage"], note=note)

    def _approvals(self):
        return [self.service._refresh(row) for row in self.service._stored()]

    def _plans(self):
        return [self.workspace.plans._load(path.stem) for path in sorted(self.workspace.plans.directory.glob("PLN-*.json"))]

    def view(self):
        with self.service._transaction():
            record = self.read()
            stage = record["stage"]
            if stage not in ("recovering", "closed"):
                approvals, plans = self._approvals(), self._plans()
                events = self.service.audit.read(200)
                failures = [entry for entry in events if entry["seq"] > record["review_seq"] and (
                    entry["event"] in ("response_plan_stopped", "action_outcome_unconfirmed", "automatic_recovery")
                    or entry["event"] == "action_verification" and not entry.get("observations", {}).get("verified"))]
                if failures:
                    stage = "escalation_required"
                elif any(row["status"] == "pending" for row in approvals + plans):
                    stage = "awaiting_approval"
                elif any(row["status"] in ("approved", "running") for row in plans) or any(
                    row["status"] == "approved" and not row.get("execution_id") for row in approvals):
                    stage = "responding"
            return {**record, "status": stage, "label": STAGES[stage],
                    "saved_stage": record["stage"]}

    def _idle(self, busy):
        if busy or any(row["status"] in ("pending", "approved", "running") for row in self._plans()) or any(
            row["status"] in ("pending", "approved") and not row.get("execution_id") for row in self._approvals()):
            raise ResponseError("Finish the AI run and resolve outstanding approvals or plans first.")
        hold = getattr(self.workspace.scenario, "hold", None)
        if hold and hold.exists():
            raise ResponseError("Reconcile the uncertain lab action before advancing the incident.")

    def _observations(self):
        scenario = self.workspace.scenario
        health, probes = scenario.observe_cooling(), scenario.observe_threats()
        if not health.get("healthy"):
            raise ResponseError("Fresh healthy protected-service telemetry is required.")
        if not probes or any(type(probe.get("allowed")) is not int or probe["allowed"] != 0
                             or probe.get("hostile_attempts", 0) < 1 for probe in probes.values()):
            raise ResponseError("All observed attack paths must be verified blocked before containment or closure.")
        return {"health": health, "probes": probes, "checked_at": _iso(self.service.clock())}

    def _signature(self):
        return _sha(_canonical({"runtime": self.workspace.scenario.runtime,
                                "executions": self.workspace.scenario.executions}))

    def change(self, operation, body, user, *, busy=False):
        role = user["role"]
        if role not in ("soc_operator", "ot_supervisor"):
            raise ResponseError("This account cannot manage incidents.")
        if operation not in ("complete-task", "confirm-service") and role != "soc_operator":
            raise ResponseError("A SOC operator must manage the incident workflow.")
        with self.service._transaction():
            record = self.read()
            if record["stage"] == "closed" and operation != "reopen":
                raise ResponseError("Reopen the incident before changing its records.")
            if operation in ("claim", "reopen"):
                if operation == "reopen" and record["stage"] != "closed":
                    raise ResponseError("Only a closed incident can be reopened.")
                self._idle(busy)
                note = text(body.get("note"), "an investigation / reopening note")
                if operation == "claim" and record["stage"] == "recovering":
                    raise ResponseError("Use Resume investigation to leave recovery.")
                record.update(stage="investigating", owner=user["identity"], service_confirmation=None)
                if operation == "reopen":
                    record["tasks"] = []
                record["review_seq"] = (self.service.audit.read(1) or [{"seq": 0}])[-1]["seq"]
            elif operation == "resume":
                self._idle(busy)
                note = text(body.get("note"), "a review note")
                record.update(stage="investigating", owner=user["identity"], service_confirmation=None)
                record["review_seq"] = (self.service.audit.read(1) or [{"seq": 0}])[-1]["seq"]
            elif operation == "contained":
                if record["stage"] != "investigating" or not record["owner"]:
                    raise ResponseError("Take ownership and investigate before marking containment.")
                self._idle(busy)
                record["containment_check"] = self._observations()
                record["residual_risk"] = text(body.get("residual_risk"), "the remaining risk and follow-up")
                note = text(body.get("note"), "a containment note")
                record["stage"] = "contained"
                record["review_seq"] = (self.service.audit.read(1) or [{"seq": 0}])[-1]["seq"]
            elif operation == "start-recovery":
                if record["stage"] != "contained":
                    raise ResponseError("Verify containment before starting recovery.")
                self._idle(busy)
                self._observations()
                record["stage"] = "recovering"
                if not record["tasks"]:
                    record["tasks"] = [
                        {"id": "TASK-" + secrets.token_hex(4), "title": title, "assignee": assignee, "done": False}
                        for title, assignee in (
                            ("Review the suspected workstation; record remediation or retained restrictions.", "soc-watch"),
                            ("Check the protected service and record the operational result.", "ot-watch"))]
                note = "Recovery started. Tasks require human confirmation; no remediation is performed automatically."
            elif operation == "add-task":
                if record["stage"] != "recovering" or len(record["tasks"]) >= 12:
                    raise ResponseError("Add up to 12 tasks during recovery.")
                assignee = body.get("assignee")
                if assignee not in ("soc-watch", "ot-watch"):
                    raise ResponseError("Assign the task to SOC watch or the OT supervisor.")
                note = text(body.get("title"), "a task description", 300)
                record["tasks"].append({"id": "TASK-" + secrets.token_hex(4), "title": note,
                                        "assignee": assignee, "done": False})
            elif operation == "complete-task":
                if record["stage"] != "recovering":
                    raise ResponseError("Complete manual tasks during recovery.")
                task = next((item for item in record["tasks"] if item["id"] == body.get("task_id")), None)
                if not task or task["assignee"] != user["identity"] or task["done"]:
                    raise ResponseError("Only the assigned person can complete an unfinished task.")
                note = text(body.get("note"), "the manual result / evidence")
                task.update(done=True, result=note, completed_by=user["identity"], completed_at=_iso(self.service.clock()),
                            verification="Human confirmation; not automatically verified")
            elif operation == "confirm-service":
                if role != "ot_supervisor" or record["stage"] != "recovering":
                    raise ResponseError("The service owner must confirm operation during recovery.")
                self._idle(busy)
                observations = self._observations()
                note = text(body.get("note"), "the service-owner confirmation")
                record["service_confirmation"] = {"by": user["identity"], "note": note,
                    "at": _iso(self.service.clock()), "state_signature": self._signature(), "observations": observations}
            elif operation == "close":
                if record["stage"] != "recovering":
                    raise ResponseError("Complete recovery before closing the incident.")
                self._idle(busy)
                observations = self._observations()
                if not record["tasks"] or any(not task["done"] for task in record["tasks"]):
                    raise ResponseError("Complete every recovery task before closure.")
                confirmation = record["service_confirmation"]
                if (not confirmation or confirmation["state_signature"] != self._signature()
                        or (self.service.clock() - _parse(confirmation["at"])).total_seconds() > 900):
                    raise ResponseError("Obtain service-owner confirmation for the current system state.")
                if not self.service.audit.verify()["ok"]:
                    raise ResponseError("Resolve audit integrity before closure.")
                note = text(body.get("note"), "a closing summary")
                record.update(stage="closed", closed_by=user["identity"], closed_at=_iso(self.service.clock()),
                    closure_check=observations, closure_note=note,
                    residual_risk=text(body.get("residual_risk"), "the residual risk"),
                    control_review=text(body.get("control_review"), "retained-control ownership and review timing"),
                    reporter_update=text(body.get("reporter_update"), "a non-sensitive reporter update", 600))
            else:
                raise ResponseError("Unknown workflow operation.")
            self._save(record, user, operation.replace("-", "_"), note)
        return self.view()
