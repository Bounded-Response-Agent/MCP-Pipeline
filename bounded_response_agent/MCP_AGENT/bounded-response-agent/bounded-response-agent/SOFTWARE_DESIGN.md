# Bounded Response Agent Software Design

## Purpose and scope

The agentic capability documented here is the simulator-first bounded response workflow in the local web application. A SOC operator asks the assistant to investigate an incident and propose containment. The LLM selects MCP tools and permitted next steps; application code enforces the environment, policy, approvals, action scope, verification, and audit.

The repository also contains the `ot-flow-triage` skill. It is a separate, manually invoked, read-only workflow for supplied CSV/JSON scenario evidence. The web application's `BrowserAgent` does not load or select that skill automatically. Do not describe the skill as a runtime dependency of the autonomous response workflow.

## Architecture

<!-- mermaid-checked: no \n, no em-dash/en-dash, no {} in labels, subgraphs are id["label"], arrows are -->|"label"|, all subgraphs closed by end, ids unique -->
```mermaid
flowchart LR
    Operator["SOC operator"] -->|"prompt and approval"| Browser["Local browser console"]
    Browser -->|"HTTP and session cookie"| Web["Starlette web backend"]
    Web -->|"case scoped session"| Workspace["CaseWorkspace and MCP client"]
    Workspace -->|"stdio"| Server["Bounded Response MCP server"]
    Workspace -->|"chat and tool schemas"| Agent["BrowserAgent tool loop"]
    Agent -->|"completion request"| Gateway["OpenAI compatible course gateway"]
    Gateway -->|"text or tool call"| Agent
    Agent -->|"MCP tool call"| Workspace
    Server -->|"policy checks and actions"| Logic["Scenario and response plans"]
    Logic -->|"read and write"| CaseState[("Case state and audit")]
    Server -->|"read trusted inputs"| Profile[("Simulator profile")]
    Server -->|"optional authorized calls"| Lab["Isolated Podman lab"]
    Web -->|"authenticated human decision"| Plans["Approval and plan services"]
    Plans -->|"decision and execution records"| CaseState
    Analyst["Analyst"] -->|"manual prompt"| Skill["ot-flow-triage skill"]
    Skill -->|"read only review"| FlowData[("Scenario CSV and JSON")]
```

### Component inventory

| Component | Implementation | Responsibility |
| --- | --- | --- |
| Local browser console | `web/index.html`, `web/console.js` | Presents the incident, AI conversation, MCP activity, approval controls, verification results, and audit state. |
| Web backend | `web_console.py` (Starlette) | Authenticates local users, scopes requests to the active incident, hosts the AI run, and routes human decisions. |
| Case catalog/workspace | `case_workspace.py` | Loads trusted simulator profiles, creates a separate state directory and MCP client session per case, and launches the MCP server over stdio. |
| Browser agent | `browser_agent.py` | Holds the session-only model key, builds each conversation run, calls the configured gateway, and persists conversation events. |
| MCP client/tool loop | `client.py` | Discovers MCP tools, converts schemas to OpenAI-compatible function definitions, calls tools requested by the LLM, and returns tool errors/results to the model. |
| MCP server | `server.py` | Exposes read-only evidence, planning, approval, execution, verification, rollback, and audit tools. |
| Scenario and policy | `response_logic.py`, `profiles.py` | Supplies findings, assets, flows, mission constraints, policy checks, impact calculations, and simulator/live-lab adapters. |
| Approval and plan services | `approvals.py`, `response_plans.py` | Persist human decisions, enforce plan scope and expiry, recheck current conditions, execute approved actions, and verify or safely recover them. |
| Conversation and event history | `conversation.py`, case state directory | Retains case-specific conversation turns and the recorded tool calls/results. |
| Optional lab integrations | `lab_backend.py`, `lab/` | Connects only to the configured dedicated Podman lab, which contains Suricata, OPA, firewall, Keycloak, and Prometheus components. |
| OT Flow Triage skill | `.github/skills/ot-flow-triage/SKILL.md` | Guides a human/assistant through read-only CSV analysis; it is not invoked by the web application's model loop. |

### Technology and external services

| Layer | Technology | Version/configuration | Purpose |
| --- | --- | --- | --- |
| Runtime | Python | 3.10 or later | Web app, tool host, MCP server, and simulator. |
| MCP | `mcp` Python package | `2.2.0` in `requirements.txt` | stdio client/server communication and tool discovery. |
| Web | Starlette and Uvicorn | Resolved through the Python runtime requirements | Local browser application and JSON endpoints. |
| Model API | OpenAI-compatible chat completions | Course gateway `https://128.171.10.83:9443/v1`; browser default model `gpt-oss-120b` | Produces assistant text and structured tool calls. The browser allows a configured model ID supported by the gateway. |
| Local persistence | JSON files and case-scoped directories | `BRA_STATE_DIR`, `BRA_OPERATOR_FILE` | Stores approvals, plans, audit records, workflow state, and operator password hashes. The gateway key is session-only. |
| Live lab (optional) | Podman containers and five service integrations | Configured lab files; not required for simulator use | A closed, dedicated test environment for live integration exercises. |

The application does not currently use an OpenTelemetry Collector. The optional lab uses its configured service integrations directly. `external_environment.py` is an opt-in REST adapter and is not wired into the current web/MCP execution path. The current system does not connect to arbitrary warehouses or map arbitrary external codebases.

## Representative request flow

1. The SOC operator opens a simulator incident, takes ownership, selects a response mode, and sends a prompt.
2. The backend checks the authenticated session and incident scope. `BrowserAgent` appends the mode-specific instructions and current conversation history.
3. The MCP client discovers the tools available for that mode and maps their JSON schemas to the gateway's function-tool format.
4. The LLM chooses evidence/planning calls and requests a bounded response plan. MCP returns a pending plan with its exact targets, change budget, expiry, mission limit, and recovery/escalation rules.
5. The UI presents the plan. A signed-in, authorized human reviews the scope and authenticates a decision. Plan approval is handled by the web backend, not by an LLM tool.
6. The LLM waits for the decision, reads the current permitted `next_options`, chooses one option, and calls `execute_plan_action`.
7. The plan service rechecks scope, expiry, evidence, policy, and health before applying each action. It reads back outcomes, records them in the audit log, reassesses the remaining paths, and returns the updated plan to the model.
8. The model either selects another permitted step or returns a final explanation. The UI shows the tool trace, plan timeline, outcome probes, cooling health, and audit integrity.

## Workflow control and authority

### Decisions made by the LLM

- Which read-only evidence and planning tools to call.
- Which permitted `next_options` action/target to try after approval.
- Whether to continue with another permitted step or stop based on the returned plan status.
- How to explain the observed result to the user.

The LLM does not approve a plan, expand its scope, override a policy result, or independently establish that an action succeeded. Tool content is treated as data. The final explanation is constrained by actual tool results.

### Decisions enforced by application code

- The UI mode controls which mutation tools are provided to the model. Recommend-only is read-only. The browser's autonomous mode exposes plan-level request/wait/execute tools and excludes single-action mutation and rollback tools.
- A run may execute only a plan it requested in that run. Each action must match the plan's currently offered choices.
- Plan approval is authenticated in a separate human channel, bound to the operator identity and required role. The model has no plan-approval tool.
- The approved plan has exact action/target scope, a bounded change count, a 15-minute expiry, and current evidence/policy/environment bindings. The service rechecks these before each change.
- Failover and endpoint isolation are outside the low-impact autonomous envelope and require separate authorization.
- Failed verification uses only safe, scoped recovery where available and then stops for review. Uncertain outcomes, stale telemetry, unhealthy mission service, changed policy/evidence, expiry, or exhausted authority cause a hold/escalation.
- Audit events record proposals, decisions, executions, and verification/recovery. The UI offers an audit-chain integrity check.

The `ot-flow-triage` skill has its own controls: it is read-only, treats supplied files as evidence rather than instructions, distinguishes facts from inference, and prohibits unsafe response recommendations without independently verified prerequisites and human approval.

## MCP tool contracts

The MCP server exposes the following tools. “Tool error” means an MCP error result; `client.py` returns that result to the model, while the UI also surfaces relevant failures in status/activity. Tools backed by scenario `ResponseError` raise MCP `ToolError`. Range and input validation errors are also returned as tool errors.

| MCP tool | Inputs | Successful output | Important failure/authority behavior |
| --- | --- | --- | --- |
| `get_investigation_findings` | Optional `case_id` | Findings, evidence, confidence, and affected entities | Read-only; unknown case or scenario errors are returned as tool errors. |
| `get_response_policy` | Optional `action` | Action rules, impact rank, approval role, preconditions, forbidden cases, and recovery | Read-only; invalid action is rejected by scenario logic. |
| `lookup_device` | `hostname` | Device IP, role, zone, criticality, and protection flag | Read-only; unknown device is rejected. |
| `lookup_account` | `account` | Account type, privilege, host/function binding, and revocation eligibility | Read-only; unknown account is rejected. |
| `get_network_flows` | Optional `host` | Matching flow inventory records | Read-only; filters to flows starting or ending at the host. |
| `get_system_health` | Optional `system` | Health readings, normal ranges, and status | Read-only; missing health remains unavailable, not healthy. |
| `get_events` | Optional `host`, `source`, `severity`, `action`, `since`; `limit` 1-200 | Filtered event timeline | Read-only; invalid filters or limits return an error. |
| `get_mission_dependencies` | Optional `function_id` | Mission function dependencies, primary/backup roles, safety flags, gap limits, readiness | Read-only; must not infer readiness from inventory labels alone. |
| `analyze_mission_impact` | `action`; optional `target`, `assume_done` | Projected disruption and mission gap | Read-only projection; no action is applied. |
| `simulate_response` | `action`; optional `target`, `assume_done` | Policy/precondition/evidence verdict and projected impact | Dry run only; never creates approval or executes. |
| `evaluate_response_request` | `action`; optional `target`, `assume_done` | Rejected, human-review, or read-only approved outcome | Gate only; never approves or executes a state change. |
| `evaluate_investigation_response` | Optional `case_id`, `assume_done` | Response evaluation derived from current findings | Server derives target candidates; caller cannot supply arbitrary prompt-only evidence. |
| `list_response_options` | Optional `case_id`, `assume_done` | Ranked candidate options and uncovered threat paths | Read-only simulations; blocked options are not authorizations. |
| `get_environment_mode` | None | Current simulator/live-lab mode and profile | Read-only status. |
| `compare_response_plans` | None | Candidate plans compared by coverage and disruption | Read-only projection; not an approval. |
| `observe_response_outcomes` | None | Threat probes and mission/cooling observations | Reads current state; unavailable or unhealthy telemetry must not be reported as success. |
| `request_operator_approval` | `action`, `rationale`; optional `target`, `assume_done` | Pending or refused single-action approval | Creates pending authority only; never decides or executes. |
| `get_approval_status` | `approval_id` | Status, role, decision, and expiry | Read-only; invalid ID is an error. |
| `wait_for_approval` | `approval_id`; `timeout_seconds` 1-300 | Decided status or still-pending status after timeout | Read-only; timeout does not imply approval. |
| `list_approvals` | Optional status | Approval records | Read-only. |
| `execute_approved_action` | `approval_id` | Execution result and verification | Rejects pending, denied, expired, stale, or out-of-scope authority. |
| `verify_system_state` | `execution_id` | Current execution verification | Read-only verification; does not make an unverified action successful. |
| `rollback_action` | `execution_id` | Scoped rollback/recovery result | Requires separate authorized recovery checks; omitted from browser AI tool list. |
| `request_response_plan` | `rationale`; `max_changes` (default 4) | Pending plan with exact action/target scope and limits | Creates pending plan only; human decision is required. |
| `get_response_plan` | `plan_id` | Plan status, steps, and currently permitted `next_options` | Reassesses evidence, health, and plan validity. |
| `wait_for_response_plan` | `plan_id`; `timeout_seconds` 1-300 | Updated pending/decided plan | A pending result after timeout requires continued waiting or human action. |
| `execute_plan_action` | `plan_id`, `action`, `target` | Updated plan and verified step result | Rejects plan IDs not requested by the current run, unapproved plans, out-of-scope choices, and stale conditions. |
| `list_response_plans` | None | Stored plan records and decisions | Read-only. |
| `get_audit_log` | `limit` 1-200; optional `event` | Recent audit entries | Read-only; invalid limit is an error. |
| `verify_audit_log` | None | Integrity result and first detected issue, if any | Read-only; a failed check requires operator review. |

## Consequential design choices

- **Model choice:** the web UI defaults to `gpt-oss-120b` on the course gateway. This is the repository's configured default, not a model-quality conclusion: there is no recorded comparative benchmark. The gateway key is held in memory for the app session and is not written to the conversation. The CLI has separate environment-variable overrides and fallback candidates.
- **Tool exposure:** the agent uses MCP-discovered JSON schemas instead of hard-coding tool signatures into the LLM prompt. Read-only and mutation tools are filtered by mode. The server remains the final authority even if a model requests an invalid tool or argument.
- **Human approval:** the operator approves a reviewed envelope once, not every step. The server still bounds each selected action and rechecks it immediately before execution. Higher-impact operations remain separate human decisions.
- **Skills:** `ot-flow-triage` is a compact, separately invoked prompt workflow for manual scenario-file review. It is not embedded in `BrowserAgent`; this avoids implying that CSV analysis automatically authorizes a live change.
- **History:** conversation, plans, approvals, and audit records support review and recovery. No new attack-response protocols are automatically learned from history or enabled without human authorization.
- **Environment isolation:** the simulator is the default reproducible path. The live lab is a dedicated environment. No general-purpose connector or OpenTelemetry Collector adapter is wired into the main response path.

## Recorded demo and version metadata

The supplemental browser recording was captured against a fresh Shipboard simulator case (`CASE-2026-1012-001`) using **Autonomous within approved plan**. The mode, four-change plan budget, and human approval boundary are enforced by the application; the actual step count was four. Its exact request is in `USER_GUIDE.md`.

| Item | Recorded value |
| --- | --- |
| Model identifier | `scripted-demo` |
| Model/provider | Local deterministic OpenAI-compatible test gateway; not a live LLM and not evidence of model reasoning quality |
| Gateway URL | Loopback URL with an ephemeral port, patched into `BrowserAgent` for the capture; no external gateway request was made |
| Gateway key | Synthetic test value; not a credential and not included in the submission |
| Mode and limits | Autonomous within approved plan; one operator-approved plan, maximum four changes, up to 20 model/tool turns |
| Simulator settings | `BRA_PROFILE=shipboard`, `BRA_WEB_CASE=shipboard:CASE-2026-1012-001`, `BRA_LAB_CONFIG` empty, fresh `BRA_STATE_DIR` and `BRA_OPERATOR_FILE` |
| Runtime | Python 3.14.0 for the recorded local run |
| Live course configuration | The application default is `gpt-oss-120b` at `https://128.171.10.83:9443/v1`; this configuration was **not** used in the recording |
| MCP SDK | `mcp==2.2.0` from `requirements.txt` |
| MCP server implementation | Server name `bounded-response-agent`; no separate server release version is declared in the repository |
| Skill | `ot-flow-triage`; no skill version is declared in its `SKILL.md`. It was not invoked by the recorded web workflow; it remains a separate, read-only analyst workflow. |

The clip is 22.56 seconds and is supplementary evidence only; it does not meet the assignment's 10–15 minute recording requirement. Use `DEMO_SCRIPT.md` to record the full narrated presentation with an authorized course gateway. Never record a real gateway key or operator passphrase.

## Testing, quality assessment, and limitations

The following deterministic checks were run for this documentation and demo work:

| Command | Result |
| --- | --- |
| `python verify_case_workflow.py` | Passed browser/backend/MCP workflow checks for key setup, read-only boundary, single-action approval, both profiles, import validation, case isolation, and approved autonomous plan execution. The scripted gateway intentionally exercises blocked requests too. |
| `python demo_autonomous.py --output <temporary trace>` | Passed `early_success` (1 change), `adaptive_containment` (4 changes), and `verification_failure` (2 attempts, safe recovery, escalation). |
| `python data/v2/validate_data.py` | Passed: 11 devices, 6 accounts, 9 flows, and 2 functions. |
| `python -m unittest -v test_external_environment test_approvals test_response_logic test_response_plans test_incident_workflow` | Passed: 73 tests. |

These are deterministic fixture and policy checks, not a statistical evaluation of real-model answers. The repository does not currently report repeated live-LLM runs, a blind grading rubric, model-to-model comparisons, or measured false-positive/false-negative rates. The scripted gateway confirms tool-loop and authority behavior but cannot establish that a real LLM will always choose the best safe option.

Known limitations include the bounded action catalog, reliance on available and fresh telemetry, local classroom operator accounts rather than organization SSO, no automatic skill invocation in the application, no arbitrary external-system mapping, and no OpenTelemetry Collector path. A user must review incomplete evidence, holds, and escalations instead of treating an LLM explanation as an execution record.
