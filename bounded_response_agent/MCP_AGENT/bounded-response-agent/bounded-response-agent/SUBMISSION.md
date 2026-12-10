# Bounded Response Agent submission

**GitHub repository:** [Bounded-Response-Agent/MCP-Pipeline](https://github.com/Bounded-Response-Agent/MCP-Pipeline)

This index groups the course deliverables, reproduction inputs, and the settings used for the supplemental browser capture. The current workspace changes have not been committed or pushed; the GitHub link identifies the source repository, while the files in this workspace contain the latest edits.

## Deliverables

- [User guide](./USER_GUIDE.md) - setup, launch, workflow, troubleshooting, and optional read-only skill.
- [Software design document](./SOFTWARE_DESIGN.md) - architecture, MCP tool contracts, authority boundaries, testing, and run metadata.
- [Demo presenter run sheet](./DEMO_SCRIPT.md) - timed narration for the required 10-15 minute recording.
- Supplemental recording: `bounded-response-demo.webm` is attached to the chat and included in the submission archive under `recording/`. It is 22.56 seconds, so it is **not** a substitute for the required full-length recording.

The short capture uses a local deterministic gateway, not a live LLM. Use the presenter run sheet and an authorized course gateway to record the full demonstration. Playback was not independently confirmed in the integrated browser; the file has a WebM/VP8 header and a 22.56-second duration.

## Sample inputs

The recorded workflow uses the trusted Shipboard OT simulator case `CASE-2026-1012-001`. Its sample inputs are already in the repository under [`data/v2/`](./data/v2/):

| Input | Purpose |
| --- | --- |
| [`profile.json`](./data/v2/profile.json) | Shipboard simulator profile metadata |
| [`findings.json`](./data/v2/findings.json) | Incident claims and supporting evidence |
| [`devices.csv`](./data/v2/devices.csv) | Device inventory |
| [`accounts.csv`](./data/v2/accounts.csv) | User and service-account inventory |
| [`flows.csv`](./data/v2/flows.csv) | Suspicious and mission-critical network paths |
| [`functions.csv`](./data/v2/functions.csv) | Protected mission functions and gap limits |
| [`dependencies.csv`](./data/v2/dependencies.csv) | Device, flow, and account dependencies |
| [`health.csv`](./data/v2/health.csv) | Simulator health observations |
| [`events.csv`](./data/v2/events.csv) | Scenario event timeline |
| [`policy.json`](./data/v2/policy.json) | Allowed actions, approval rules, and preconditions |

`scenario_ground_truth.json` is test-only; do not use it as investigation input. [`data/enterprise/sample-soc-handoff.json`](./data/enterprise/sample-soc-handoff.json) is an optional import example and is not used by the recorded Shipboard workflow. Operator accounts are provisioned locally at first launch; no passphrases or API keys are part of the sample inputs.

## Recorded model, settings, and versions

| Item | Value |
| --- | --- |
| Model identifier in the clip | `scripted-demo` |
| Model used | Local deterministic OpenAI-compatible test gateway; no external model request |
| Gateway endpoint in the clip | Loopback URL with an ephemeral port, patched into `BrowserAgent` at startup |
| Response mode | Autonomous within approved plan |
| Plan limit | Four maximum changes; human operator approved the exact plan |
| Agent loop | Up to 20 turns; OpenAI-compatible request uses `max_tokens=2048` |
| Simulator | Shipboard OT, case `CASE-2026-1012-001`; fresh isolated state and operator files; live lab disabled |
| Runtime for capture | Python 3.14.0 |
| Live model default for a separately recorded course run | `gpt-oss-120b` at `https://128.171.10.83:9443/v1`; not used in the clip |
| MCP SDK | `mcp==2.2.0` |
| In-repository MCP server | `bounded-response-agent`; no separate server release version is declared |
| Skill | `ot-flow-triage`; no version is declared in `SKILL.md`, and the skill was not invoked by the recorded web workflow |

For a reproducible interactive run with a live model, supply an authorized course gateway key locally as directed in [USER_GUIDE.md](./USER_GUIDE.md). Do not commit credentials or present the scripted capture as evidence of live-model reasoning quality.

## Deterministic reproduction checks

From the project directory, the following commands validate the bundled scenario and scripted workflow without a paid model request:

```powershell
uv run --frozen --with-requirements requirements.txt python verify_case_workflow.py
uv run --frozen --with-requirements requirements.txt python demo_autonomous.py --output (Join-Path $env:TEMP "bra-autonomous-trace.json")
uv run --frozen --with-requirements requirements.txt python data/v2/validate_data.py
```
