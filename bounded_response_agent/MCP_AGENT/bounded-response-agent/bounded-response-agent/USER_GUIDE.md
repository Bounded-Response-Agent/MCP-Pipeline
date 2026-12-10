# Bounded Response Agent User Guide

This guide covers the simulator-first agentic response workflow and the separate, optional `ot-flow-triage` skill. The application uses an LLM through an OpenAI-compatible course gateway and a case-scoped MCP server; the skill performs read-only CSV analysis and is not automatically loaded by the application.

## Get started

### Prerequisites

- Windows 10/11 or another supported Python host, Python 3.10 or later, and `uv`.
- The project folder `bounded_response_agent/MCP_AGENT/bounded-response-agent/bounded-response-agent`.
- A course gateway API key and an authorized model ID for the interactive LLM workflow. The default is `gpt-oss-120b` at `https://128.171.10.83:9443/v1`. The course gateway controls which model IDs are available; the repository does not certify other models.
- A modern browser. The MCP server is launched by the application over stdio when an incident is opened; no separate MCP server installation or endpoint is needed.
- Optional: an assistant that can load `.github/skills/ot-flow-triage/SKILL.md` to perform the separate read-only CSV workflow below.

Use the simulator for a classroom demo. Do not select a live lab unless it is a dedicated lab environment that you are authorized to change.

### Install and launch the simulator

Open PowerShell in the project folder. Use a fresh temporary state directory so the demo does not reuse an earlier incident or operator file:

```powershell
$demoRoot = Join-Path $env:TEMP ("bra-demo-" + [guid]::NewGuid().ToString("N"))
$env:BRA_STATE_DIR = Join-Path $demoRoot "state"
$env:BRA_OPERATOR_FILE = Join-Path $demoRoot "operators.local.json"
$env:BRA_LAB_CONFIG = ""
uv run --frozen --with-requirements requirements.txt python web_console.py --port 8765
```

Open `http://127.0.0.1:8765`. On first use, create three different passphrases of at least 12 characters for SOC watch, the service owner, and the reporter. These local classroom credentials are stored outside the code in the configured operator file. Keep them private. Sign in as SOC watch.

The application has three response modes:

| Mode | What the model can do |
| --- | --- |
| Recommend only | Read evidence and explain options; cannot request or execute a change. |
| Approve each action | Request one bounded action; a human must approve it before execution. |
| Autonomous within approved plan | Request one exact, bounded plan; after a human approves that plan, choose and verify permitted steps within its limits. |

### Configure the course gateway

In the incident conversation, open **Settings → Configure course gateway access**. Enter the course gateway model ID (default `gpt-oss-120b`) and your API key, then select **Set up gateway**. The browser UI sends prompts and MCP results to the course gateway. The key is held in the local backend for the session and is not saved with the conversation. Never put credentials in a prompt, sample file, screen recording, or source control.

The browser UI uses the configured model ID and the course gateway endpoint. The separate CLI client defaults to the same gateway and model; it also supports `LLM_BASE_URL` and `LLM_MODEL` overrides and has fallback model candidates. Those overrides do not change the browser UI configuration.

### Recorded run settings and versions

The short supplemental browser capture uses model ID `scripted-demo` against a local deterministic gateway, not a live LLM. It uses **Autonomous within approved plan**, a fresh Shipboard simulator case, and a human-approved plan with a four-change maximum. No real API key is included. To reproduce the live workflow, configure the authorized course model (default `gpt-oss-120b`) and your own key as described above; do not describe the scripted capture as evidence of live-model reasoning.

The MCP Python SDK is pinned to `mcp==2.2.0` in `requirements.txt`. The in-repository server is named `bounded-response-agent` and has no separate release-version field. The optional `ot-flow-triage` skill has no declared version in its `SKILL.md` and is not invoked by the web application's AI workflow. See [SUBMISSION.md](./SUBMISSION.md) for the full capture metadata and sample-input list.

## Run the agentic response workflow

1. Sign in as SOC watch, choose the **Simulator** and the **Shipboard OT** incident for the engineering workstation compromise, then select **Open incident**.
2. Select **Take ownership** and record a short investigation note. Review the findings, mission dependencies, response policy, health telemetry, and response options before requesting containment.
3. In the conversation, select **Autonomous within approved plan** and send:

   > Investigate this incident through MCP. Compare the least disruptive containment options while preserving cooling monitoring. Request one bounded response plan. After the operator approves it, choose and verify the necessary permitted steps, then stop when the observed paths are contained or further authority is needed. Do not claim that the workstation is clean.

4. Open **Review exact authorization and recovery limits** in the pending plan. Check the named actions and targets, the maximum change count, the mission-health limit, expiry, recovery behavior, and escalation conditions.
5. Select **Approve plan once** and authenticate as SOC watch. This is the human approval point; the model cannot approve its own plan.
6. Follow the **Response and approvals** timeline and **Evidence, MCP activity, and audit** panel. The model chooses only from the currently permitted next options. The server rechecks policy, evidence, current health, expiry, and plan scope before each change.
7. Verify the final result before describing it as contained. A successful run has a completed plan, verified results for its steps, healthy cooling telemetry within the configured gap limit, no residual observed attack paths, and an intact audit log. The exact action count can vary with current observations. Containment is not proof that the workstation is clean.

For a step-by-step classroom presentation, including recovery and incident closure, see [CLASS_DEMO.md](./CLASS_DEMO.md).

## Reproduce the deterministic validation

The repository includes deterministic local checks that use a scripted gateway rather than a paid or live LLM request. From the project folder:

```powershell
uv run --frozen --with-requirements requirements.txt python verify_case_workflow.py
uv run --frozen --with-requirements requirements.txt python demo_autonomous.py --output (Join-Path $env:TEMP "bra-autonomous-trace.json")
uv run --frozen --with-requirements requirements.txt python data/v2/validate_data.py
```

The first command exercises the web service, a scripted OpenAI-compatible gateway, MCP tool calls, operator approval, execution, verification, and the autonomous plan workflow. The second runs early-success, adaptive-containment, and verification-failure scenarios through the MCP server and simulator. The third validates the bundled scenario data. A scripted gateway makes the workflow reproducible; it does not measure real-model reasoning quality.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| The page does not load | Confirm the console is still running in PowerShell and open the exact loopback URL and port printed or selected at launch. |
| Sign-in fails | Use the identity that matches the account; passphrases must be distinct and at least 12 characters. For a fresh exercise, use a new temporary `BRA_OPERATOR_FILE` path. |
| Gateway returns an error | Check the model ID, course gateway access, and API key. HTTP 401 indicates a key problem, 403 an account/model access problem, 404 an unavailable model, and 429 a gateway limit. Re-enter the key in Settings; do not paste it into chat. |
| The MCP server cannot open the incident | Confirm the simulator files are present and the terminal running the console has no import or subprocess errors. Reopen the incident after correcting the setup. |
| A plan remains pending | The required human operator has not decided. Review the exact scope and approve or deny it in the application. The agent will not proceed without the decision. |
| The plan stops or escalates | Read the tool result and audit entry. Stale or unhealthy telemetry, changed policy/evidence, a failed verification, expiry, or an uncertain result requires review; do not bypass the hold. |
| Data does not match the running app | The application loads the Shipboard OT simulator profile from `data/v2`. A CSV supplied separately to the `ot-flow-triage` skill is only read-only evidence and does not replace or modify the application's active profile or policy. |

## Known limitations and safety boundaries

- The web application is a local classroom workflow. The simulator is the safest reproducible target; the live lab is a separate, dedicated Podman environment.
- The model proposes and selects among server-provided tools and options. Application code enforces the active mode, scoped approvals, policy, preconditions, action limits, verification, and audit. A model explanation is not proof of execution.
- The observer can only assess available findings, events, and telemetry. Missing or stale data must be treated as uncertainty and may stop a plan.
- The built-in response catalog and policy constrain the actions. The system does not autonomously invent and execute new response protocols.
- The bundled deterministic tests do not compare output quality across real LLMs or across repeated live-model runs.
- The `ot-flow-triage` skill is a separate, read-only workflow. It does not connect to a network, change system state, or automatically participate in the web application's AI conversation.

## Optional read-only OT Flow Triage skill

This section explains how to use the `ot-flow-triage` skill to review the Bounded Response Agent v2 flow inventory. It is intended for defensive classroom exercises and authorized incident review.

### What you need

- The flow inventory, usually `data/v2/flows.csv`.
- For stronger context, the related `data/v2` files: `findings.json`, `events.csv`, `devices.csv`, `accounts.csv`, `functions.csv`, `dependencies.csv`, `health.csv`, and `policy.json`.
- An assistant that can load the skill at `.github/skills/ot-flow-triage/SKILL.md`.

The application loads its trusted Shipboard OT simulator profile from `data/v2` through `profiles.py`. The profile inputs include `findings.json`, `devices.csv`, `accounts.csv`, `flows.csv`, `functions.csv`, `dependencies.csv`, `health.csv`, `events.csv`, `policy.json`, and `profile.json`. A CSV supplied separately to the read-only skill does not replace the active profile. `scenario_ground_truth.json` is test-only and must not be used to guide an investigation.

## Ask for a review

Provide the flow CSV and ask for a read-only assessment. For example:

> Review `data/v2/flows.csv` as defensive OT incident triage. Use the related findings, mission dependencies, health, and policy files if available. Separate supplied facts from inference, identify mission-critical paths, list evidence needed to validate concerns, and do not execute or recommend unapproved changes.

If you have only the flow file, say so. The skill should describe uncertainty rather than inventing event history, device ownership, or whether a connection succeeded.

## Read the columns

| Column | Meaning |
| --- | --- |
| `flow_id` | Identifier used to correlate a flow with other scenario evidence |
| `src_host`, `dst_host` | Source and named destination; a blank destination name can be intentional |
| `dst_ip`, `dst_port`, `protocol` | Destination network details as recorded in the inventory |
| `purpose` | Human-provided description, not independent proof |
| `status` | Inventory state such as `active` or `standby`; it does not prove a live connection |
| `mission_critical` | Whether the scenario marks the flow as critical to a mission function |
| `function_id` | Related mission function, when one is identified |

## Current sample: what merits attention

The supplied sample contains nine flows: eight marked `active` and one `standby`.

| Flow(s) | What the inventory says | Triage note |
| --- | --- | --- |
| F004 | `ws-eng01` to `198.51.100.77:443` over HTTPS; described as suspected command-and-control and exfiltration | Validate with independent firewall, EDR, and transfer evidence. The destination host field is blank. The IP is from a documentation-only range, so do not treat it as a live indicator. |
| F005 | `ws-eng01` to `ws-eng02:445` over SMB; described as suspected lateral movement | Correlate with endpoint and network records; the description alone does not show that the attempt succeeded. |
| F006 | `ws-eng01` to `jump01:3389` over RDP; described as suspected lateral movement | Correlate with identity, endpoint, and jump-host records to establish whether a session occurred and what it accessed. |
| F001, F002 | Active cooling telemetry polling and historian traffic, both marked mission-critical for `cooling_monitoring` | Preserve these paths. The associated policy forbids blocking a mission-critical flow. Confirm service health from fresh telemetry. |
| F008 | Standby cooling telemetry path from `backup-mon01`, also marked mission-critical | Standby status is not proof of readiness. Confirm backup health, synchronization, and a successful poll before relying on failover. |
| F003, F007, F009 | Kerberos authentication, engineering historian access, and operations dashboards | The inventory does not label these as suspicious. Check supporting evidence and approved baselines before drawing conclusions. |

These are inventory observations, not live verification. Use the supplied findings and event records to corroborate suspicious descriptions; record what remains unknown.

## Safety and response boundaries

- Keep the cooling-monitoring function available. In this sample, `ws-eng01` is the primary asset, and its function has a 120-second maximum tolerable telemetry gap. The listed backup is marked ready, but readiness must be rechecked against current health and policy preconditions.
- Do not infer that isolation is safe merely because suspicious flows exist. The sample policy requires verified failover and healthy telemetry before endpoint isolation, and safety-related changes require the designated human approval.
- Do not treat this skill's findings as approval to block a flow, isolate an endpoint, disable an account, or alter a control.
- For actual response, use the application's documented approval and verification workflow. Review [README.md](./README.md) for the application overview and [CLASS_DEMO.md](./CLASS_DEMO.md) for the classroom walkthrough.
- If live telemetry is stale, a precondition fails, or a proposed change could interrupt a protected function, pause and escalate to the responsible OT supervisor.

## Expected output

A useful report states a qualified assessment, cites relevant flow IDs, distinguishes evidence from inference, identifies mission dependencies and uncertainty, and lists read-only checks to perform next. It does not claim containment, successful access, or service health without supporting observations.
