# Bounded Response Agent Demo Script

**Target length:** 12–13 minutes  
**Scenario:** SOC investigates suspected engineering-workstation compromise in the Shipboard OT simulator, authorizes a bounded response plan, and verifies its effect on observed paths and cooling telemetry.

The automated browser capture delivered with this work is intentionally under one minute and is supplementary evidence, not the required 10–15 minute submission. Use this timed run of show to record the full narrated demo in the course's approved recording workflow.

## Before recording

- Use the simulator, not a live lab. Start with a fresh state directory and operator file as described in [USER_GUIDE.md](./USER_GUIDE.md).
- Configure the course gateway before recording. Use the approved `gpt-oss-120b` model or another model authorized by the course gateway. Never show or speak the key.
- The short automated capture uses a local scripted gateway labeled `scripted-demo` and a non-secret test key. It demonstrates the real web/MCP/policy path but not live LLM reasoning or model quality.
- Use a fresh incident with no prior actions. Keep the browser text readable and the activity/audit panels available.
- The `ot-flow-triage` skill is a separate, read-only CSV workflow. It is not automatically invoked by the web application's AI loop. If shown, label it as an optional analyst step rather than claiming it selected or authorized a response.
- Use the separate scripted test commands for deterministic validation and the failure scenario. They use local simulator fixtures and do not require a paid model request.

## Timed run of show

### 0:00–1:00 - Set up the task

**Show:** The Shipboard OT simulator incident and the operator workspace.

**Say:** “A SOC operator is investigating suspected outbound activity from an engineering workstation that also supports cooling monitoring. The goal is to contain supported attack paths without interrupting the protected service. Success means every applied change is authorized and verified, cooling remains healthy, and the agent stops if its evidence or authority runs out.”

### 1:00–2:15 - Explain what is in scope

**Show:** The architecture diagram in [SOFTWARE_DESIGN.md](./SOFTWARE_DESIGN.md), then the application's AI/MCP and approval panels.

**Say:** “The browser backend starts a case-scoped MCP server over stdio. The model receives tool schemas and makes tool calls through the MCP client. The server and plan service enforce the safety boundary. This application does not automatically invoke the separate `ot-flow-triage` skill. That skill reads supplied CSV/JSON evidence only; it cannot change the simulator or approve actions.”

### 2:15–3:30 - Review the evidence and mission

**Show:** Findings, response options, mission dependencies, and current health. Expand the evidence panel as needed.

**Say:** “The inventory describes suspicious F004, F005, and F006 paths, but a description alone is not proof of compromise. I am checking the evidence, whether each path supports a mission function, and current cooling health. The protected cooling paths and the 120-second gap limit constrain the response.”

**Point out:** `get_investigation_findings`, `get_mission_dependencies`, `get_system_health`, `list_response_options`, and `compare_response_plans` are read-only MCP tools. A model explanation does not change state.

### 3:30–4:30 - Send the user request

**Show:** The prompt and **Autonomous within approved plan** mode.

**Enter:**

> Investigate this incident through MCP. Compare the least disruptive containment options while preserving cooling monitoring. Request one bounded response plan. After the operator approves it, choose and verify the necessary permitted steps, then stop when the observed paths are contained or further authority is needed. Do not claim that the workstation is clean.

**Say:** “The model is asked to investigate and request bounded authority. It is not asked to invent a new protocol, approve itself, or claim that endpoint remediation has happened.”

### 4:30–6:00 - Follow the model and MCP trace

**Show:** The conversation and latest MCP activity while the run is active.

**Say:** “The gateway returns tool calls, not just prose. The MCP client reports the server's actual result to the model. The model requests a response plan and waits for the human decision. In autonomous mode, code removes the single-action request/execute tools and exposes the response-plan tools instead.”

**Point out:** The tool activity records tool names, arguments, results, and errors. If a call is refused, the error is returned as data; the model must not describe a refused action as completed.

### 6:00–7:15 - Review and approve the plan

**Show:** The pending plan. Expand **Review exact authorization and recovery limits**.

**Say:** “This is the human approval point. I am checking exact action/target scope, number of changes, expiry, mission limit, and recovery/escalation rules. Failover and isolation are not included in this low-impact plan. The model cannot click approve or authenticate as an operator.”

**Action:** Select **Approve plan once** and confirm with the signed-in SOC account.

### 7:15–9:15 - Observe bounded execution

**Show:** The plan timeline as actions complete.

**Say:** “After approval, the model chooses one currently permitted next option. The server checks that choice against the approved plan, rechecks current evidence and mission health, applies it, then verifies the result. The model sees each result before choosing again. If the path is already contained, or a check fails, the plan can stop early.”

**Point out:** Do not imply that every approved option must execute. Do not call the incident resolved just because one write succeeded.

### 9:15–10:15 - Verify against acceptance criteria

**Show:** The completed response plan, step verification, health card, residual path probes, and audit integrity.

**Say:** “The acceptance check is not the final answer text. I verify the plan status and each step result, confirm cooling telemetry is healthy within its configured limit, check for residual observed attack paths, and verify the audit chain. A contained path is not proof that the workstation is clean.”

**Expected result:** A fresh simulator run normally completes a bounded set of low-impact actions. Exact steps can vary with current state. The final result should be consistent with MCP verification and current telemetry.

### 10:15–11:45 - Show a failure and safe stop

**Show:** A terminal running the deterministic simulator scenario:

```powershell
uv run --frozen --with-requirements requirements.txt python demo_autonomous.py --output (Join-Path $env:TEMP "bra-autonomous-trace.json")
```

**Say:** “This repeatable check includes a verification failure. The failed change is safely recovered where the scoped policy permits, and the plan escalates instead of continuing. The fixture uses a scripted operator and simulator fault; it is not a real-world attack or a live LLM quality test.”

**Expected output includes:**

```text
PASS early_success: completed, 1 changes
PASS adaptive_containment: completed, 4 changes
PASS verification_failure: escalation_required, 2 changes
```

### 11:45–12:45 - Explain limitation and close

**Show:** The limitation note in the user guide or the failure result.

**Say:** “This prototype uses a bounded catalog and trusted simulator data. Missing or stale telemetry, policy drift, failed verification, or uncertain results require human review. The optional OT Flow Triage skill is read-only and separate; history is retained for audit but does not automatically generate or authorize new protocols. A real OpenTelemetry Collector integration and arbitrary-warehouse connector are not part of this demo.”

**Close with:** “The agent can select and verify permitted steps inside a human-approved envelope. The operator remains accountable for approval, review, recovery, and closure.”

## Recording checklist

- Keep the recording between 10 and 15 minutes, with visible chapter changes and readable text.
- Do not display API keys, operator passphrases, private data, or unrelated desktop notifications.
- Show the real UI and real tool results; do not replace a failed assertion with a success screen.
- Confirm the exported video plays from beginning to end and can be opened by the instructor.
- The deterministic failure command is supplementary evidence. It does not replace the interactive approval shown in the application.
