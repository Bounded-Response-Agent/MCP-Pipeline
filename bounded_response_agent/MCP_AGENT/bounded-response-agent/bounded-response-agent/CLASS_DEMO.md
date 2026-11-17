# Class demo: one concern through safe response and closure

This walkthrough uses the existing **Shipboard OT** exercise. The workstation findings are classroom SOC investigation data. Staff reports are separate statements, not verified evidence. **Simulator** changes simulated state; **live lab** changes dedicated Podman containers through the five real integrations. Neither mode connects to an arbitrary organization's systems.

## Prepare before presenting

1. Extract the entire updated desktop ZIP and open **Bounded Response Agent.exe**. Choose **Simulator** for the shortest setup, or a fresh **New shipboard lab** to demonstrate the real integrations.
2. On first use create three different passphrases of at least 12 characters. Keep them available privately: **reporter**, **soc-watch**, and **ot-watch**. Existing two-account installations can sign in as SOC and add the reporter account from **Switch incident**.
3. Check your gateway connection and valid API key before presenting. Sign in as SOC, open the intended case, and configure the key under conversation **Settings**. The key stays in the backend's memory for the app session; signing out does not terminate an authorized response. Do not display the key.
4. Use an incident with no earlier containment actions. To repeat a simulator exercise without deleting history, import **data/v2/sample-soc-handoff.json** under **Open an incident**, changing its case ID to a new unique value. Then link the staff report to that imported case. Do not use simulator imports to represent live findings.

## 1. Reporter: raise a concern

Sign in as **reporter**. Select **Shipboard OT** and **ws-eng01**. Enter:

**Title:** Unexpected engineering workstation behavior

**Description:** I noticed unfamiliar outbound connections from my engineering workstation. Please check it without interrupting cooling monitoring.

Select **Submit concern**. Show the saved report reference and **Submitted** status. This person has no investigation or containment controls. Sign out.

## 2. SOC: review and investigate

Sign in as **soc-watch**. In **Open an incident → Staff reports**, review the statement and choose the intended engineering workstation case. Add a review note, such as: “Reviewed against the separate SOC investigation findings.” Select **Link report**, then **Open linked incident**.

For a live lab, first use **Check Suricata alerts** and inspect the supporting live evidence. The staff report alone is insufficient.

Select **Take ownership** and record your review. Explain that the workstation also supports cooling monitoring, so immediate isolation could interrupt an important function.

## 3. AI and MCP: respond within approved limits

Choose **Autonomous within approved plan** and send:

> Investigate this incident through MCP. Compare the least disruptive containment options while preserving cooling monitoring. Request one bounded response plan. After the operator approves it, choose the necessary permitted steps, verify each result, and stop when the observed paths are contained or further authority is needed. Keep your explanation brief.

Review **exact authorization and recovery limits**: actions, named targets, maximum changes, mission-health limit, expiration, and recovery conditions. Select **Approve plan once**, using the signed-in SOC account's passphrase.

Show the agent's recorded steps and verification. The initial shipboard case normally needs four scoped changes. Cooling should remain healthy, and observed residual paths should reach zero. Failover and isolation remain outside this SOC plan and require separate higher-level approval.

Do not mark containment before the run finishes. If evidence, authority, or telemetry is unavailable, show the explanation and stop for review rather than forcing the demonstration forward.

## 4. SOC: record containment and recovery work

Select **Mark contained**. Record the verified result and remaining risk, for example:

> Observed paths are blocked and cooling remains healthy. The workstation is still suspect; retain controls pending forensic review.

Select **Start recovery** and expand **Recovery, reports, and case history**. Complete the SOC task using **Record result**. Describe only work actually done. For a classroom example:

> Reviewed the simulator findings and retained restrictions. Forensic investigation remains a documented follow-up; no workstation cleaning was performed by the application.

Sign out.

## 5. Service owner: confirm continued operation

Sign in as **ot-watch**. Open the same case if needed. Complete the assigned service check with **Record result**. Then select **Confirm service operation** and record what you checked. The application also checks current telemetry and containment.

The service owner cannot submit SOC workflow decisions or run the AI containment controls. Sign out.

## 6. SOC: close and communicate

Sign in as **soc-watch**. Select **Close incident** and enter:

- A closing summary.
- Remaining risk and follow-up.
- Who owns the retained controls and when they will review them.
- A non-sensitive update for the reporter.

Closure requires completed tasks, current healthy telemetry, blocked observed paths, no unfinished response authority or AI run, intact audit, and a service-owner confirmation for the current state made within 15 minutes. Closing does not remove containment or prove malware eradication. New containment or rollback requires reopening the case.

Finally, sign in as **reporter** and show the **Closed** status and operator-written update. The reporter can follow the outcome without seeing internal findings or controls.

## What the audience should understand

A concern enters the system, SOC reviews independent evidence, a human grants limited authority, and the AI selects and verifies permitted changes through MCP. Recovery and closure remain accountable human decisions. The protected service remains available, and the record distinguishes observed containment from unresolved compromise.
