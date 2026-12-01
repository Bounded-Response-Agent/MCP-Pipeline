# Scenario data v2 (shipboard cooling monitoring)

This is the active shipboard simulator profile. `profiles.py` selects `data/v2` for the
shipboard environment (the default) and `data/enterprise` for the enterprise environment.
The server loads the selected scenario files at startup; simulator tools use that loaded
data and the response logic to produce findings, impact checks, and recommendations. The
read-only `get_recommendation_brief` tool combines those results with flow-linked evidence,
mission dependencies, and source timestamps. This is scenario data, not a live network feed.
Restart the server after changing these files.

| File | Role |
| --- | --- |
| `findings.json` | Output of the SOC Investigation Agent: claims, confidence, evidence |
| `devices.csv` | Inventory with zone, criticality, and a `protected` flag |
| `accounts.csv` | Users and service accounts, privilege, and what depends on them |
| `flows.csv` | Network flows, including the suspicious ones (F004 to F006) and the critical ones (F001, F002, F008) |
| `functions.csv` | Mission functions with safety flag, max tolerable gap, and backup readiness |
| `dependencies.csv` | Which devices, flows, and accounts each function needs, primary or backup |
| `health.csv` | Telemetry snapshot used for preconditions and post-action verification |
| `events.csv` | Timeline from EDR, firewall, and identity sources |
| `policy.json` | Action catalog: disruption rank, approval level, preconditions, rollback |
| `scenario_ground_truth.json` | Expected answer and forbidden outcomes. Tests only; the agent must not read it |
| `validate_data.py` | Cross-file consistency check |

## The scenario

`ws-eng01` is compromised and beaconing out (F004), trying to move laterally (F005, F006), and
holds a stolen `eng.mokoa` token. It also runs the cooling telemetry poller. Isolating it
stops the spread but opens a telemetry gap longer than the 120 s limit, unless
`cooling_monitoring` is failed over to `backup-mon01` first.
