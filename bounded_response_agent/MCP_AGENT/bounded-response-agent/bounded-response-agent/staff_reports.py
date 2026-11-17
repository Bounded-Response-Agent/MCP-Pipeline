"""Untrusted staff concerns, separately stored from investigation findings."""

import json
import os
import secrets
from datetime import datetime, timezone

from approvals import _file_lock
from incident_workflow import IncidentWorkflow, text
from response_logic import ResponseError


class StaffReports:
    def __init__(self, catalog):
        self.catalog = catalog
        self.path = catalog.root / "staff-reports.json"

    def _read(self):
        return json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}

    def _save(self, records):
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(records, indent=2), encoding="utf-8")
        os.replace(temporary, self.path)

    def inventory(self):
        rows = {}
        for workspace in self.catalog.items.values():
            profile = workspace.scenario.profile
            rows[profile["id"]] = {"profile": profile["id"], "name": profile["name"],
                                    "assets": list(workspace.scenario.devices)}
        return list(rows.values())

    def submit(self, body, user):
        if user["role"] != "reporter":
            raise ResponseError("Use the reporter account to submit a staff concern.")
        inventory = next((item for item in self.inventory() if item["profile"] == body.get("profile")), None)
        if not inventory or body.get("asset") not in inventory["assets"]:
            raise ResponseError("Select a registered environment and asset.")
        row = {"id": "RPT-" + secrets.token_hex(6), "created_at": datetime.now(timezone.utc).isoformat(),
               "reported_by": user["identity"], "profile": body["profile"], "asset": body["asset"],
               "title": text(body.get("title"), "a report title", 140),
               "description": text(body.get("description"), "what you observed", 2000), "status": "Submitted",
               "update": "Received. A SOC operator will review your concern.", "case_key": None}
        with _file_lock(self.path.with_suffix(".lock")):
            records = self._read()
            if len(records) >= 1000:
                raise ResponseError("The local demo report store is full.")
            records[row["id"]] = row
            self._save(records)
        return {"id": row["id"], "status": row["status"], "update": row["update"]}

    def entries(self, user):
        with _file_lock(self.path.with_suffix(".lock")):
            rows = list(self._read().values())
        results = []
        for row in rows:
            if user["role"] == "reporter" and row["reported_by"] != user["identity"]:
                continue
            workspace = self.catalog.items.get(row.get("case_key"))
            if workspace:
                record = IncidentWorkflow(workspace).view()
                row = {**row, "status": record["label"], "case_id": workspace.summary()["case_id"],
                       "update": record.get("reporter_update") if record["status"] == "closed" else
                       "Your report is linked to an incident. Current status: " + record["label"] + "."}
            if user["role"] == "reporter":
                row = {key: row[key] for key in ("id", "created_at", "title", "description", "profile", "asset", "status", "update")}
            results.append(row)
        return sorted(results, key=lambda row: row["created_at"], reverse=True)

    def triage(self, body, user):
        if user["role"] != "soc_operator":
            raise ResponseError("A SOC operator must review staff reports.")
        note = text(body.get("note"), "a review note", 600)
        with _file_lock(self.path.with_suffix(".lock")):
            records = self._read()
            row = records.get(body.get("report_id"))
            if not row or row["status"] != "Submitted":
                raise ResponseError("Select an unreviewed report.")
            if body.get("decision") == "dismiss":
                row.update(status="Reviewed — no incident", update=note, reviewed_by=user["identity"])
            elif body.get("decision") == "link":
                workspace = self.catalog.items.get(body.get("case"))
                if not workspace or workspace.scenario.profile["id"] != row["profile"] or row["asset"] not in workspace.scenario.devices:
                    raise ResponseError("Link a case in the reported environment with the registered asset.")
                if IncidentWorkflow(workspace).read()["stage"] == "closed":
                    raise ResponseError("Reopen the case or choose an open incident before linking.")
                # Reports are displayed as staff statements, never copied to trusted findings or policies.
                row.update(status="Linked", case_key=workspace.key, reviewed_by=user["identity"], triage_note=note)
                workspace.service.audit.append("staff_report_linked", "user:" + user["identity"],
                                                report_id=row["id"], case_id=workspace.summary()["case_id"], note=note)
            else:
                raise ResponseError("Choose link or dismiss.")
            self._save(records)
        return {"id": row["id"], "status": row["status"]}
