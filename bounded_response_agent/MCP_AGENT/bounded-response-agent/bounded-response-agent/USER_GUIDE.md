# OT Flow Triage User Guide

This guide explains how to use the `ot-flow-triage` skill to review the Bounded Response Agent v2 flow inventory. It is intended for defensive classroom exercises and authorized incident review.

## What you need

- The flow inventory, usually `data/v2/flows.csv`.
- For stronger context, the related `data/v2` files: `findings.json`, `events.csv`, `devices.csv`, `accounts.csv`, `functions.csv`, `dependencies.csv`, `health.csv`, and `policy.json`.
- An assistant that can load the skill at `.github/skills/ot-flow-triage/SKILL.md`.

The v2 files are active simulator scenario data. The shipboard profile loads `data/v2` by default; the enterprise profile loads `data/enterprise`. The server reads the selected files when it starts, so edits to a CSV do not update a running session. This is simulated inventory and telemetry, not a live network feed. `scenario_ground_truth.json` is test-only and must not be used to guide an investigation.

## Ask for a review

Provide the flow CSV and ask for a read-only assessment. For example:

> Review `data/v2/flows.csv` as defensive OT incident triage. Use the related findings, mission dependencies, health, and policy files if available. Separate supplied facts from inference, identify mission-critical paths, list evidence needed to validate concerns, and do not execute or recommend unapproved changes.

If you have only the flow file, say so. The skill should describe uncertainty rather than inventing event history, device ownership, or whether a connection succeeded.

## Evidence-grounded incident brief

When connected to the Bounded Response Agent MCP server, ask for a recommendation brief or call `get_recommendation_brief`. It assembles the current case findings, related and mission-critical flows, matching event records, mission dependencies, health snapshots, source timestamps, open questions, and policy-gated response options. It does not run active hostile-path probes or execute actions, though policy simulation may query health telemetry. The timestamps indicate when records were generated; they do not prove that scenario health or event data is current. Event matches use source, destination, and destination port because the event records do not include protocol; a match is correlation, not proof of cause.

Use the brief as evidence for the assistant's explanation, not as approval to act. A `HUMAN_REVIEW` result still needs the required operator, and a `REJECTED` result must not be executed. Check the timestamps and open questions before relying on scenario health or event data.

## Upload a flow CSV or SOC handoff in the console

Sign in as the SOC operator, choose a simulator environment, and open **Review an uploaded file for the simulator**. Select a `.csv` flow inventory or `.json` SOC handoff and choose **Preview file**. The console compares CSV rows with that simulator profile and reports exact matches, differences, unknown flow IDs, and trusted mission-critical dependencies. JSON previews validate the handoff's fields and inventory references.

The preview is read-only: it does not overwrite profile files, create a case, check a live network, or initiate a response. Review the result, then choose **Confirm and create case** if it is appropriate. A CSV-created case records each row as an assessment, not a threat finding; uploaded purpose labels and status values are not proof of compromise. CSV uploads are limited to 1 MB and 1,000 rows for preview, and one case can contain at most 12 uploaded rows. Larger CSVs can still be previewed, but must be split before creating cases.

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
