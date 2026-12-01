import csv
import shutil
from pathlib import Path

import pytest
from response_logic import Scenario

DATA = Path(__file__).parent / "data" / "v2"


def test_brief_cites_findings_events_and_mission_dependencies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The brief links suspicious flows to evidence and keeps critical dependencies visible."""

    def fail_if_active_probes_run(_: Scenario) -> None:
        raise AssertionError("The recommendation brief must not run active threat probes.")

    monkeypatch.setattr(Scenario, "observe_threats", fail_if_active_probes_run)
    brief = Scenario().get_recommendation_brief()
    flows = {item["flow"]["flow_id"]: item for item in brief["flows"]}
    decisions = {(item["action"], item["target"]): item for item in brief["response_decisions"]}

    assert {"F001", "F002", "F004", "F005", "F006", "F008"} <= flows.keys()
    assert flows["F004"]["related_findings"][0]["id"] == "FND-2"
    assert flows["F004"]["matching_events"]
    assert flows["F001"]["mission_dependencies"][0]["role"] == "primary"
    assert flows["F008"]["mission_dependencies"][0]["role"] == "backup"
    assert decisions[("block_network_flow", "F004")]["gate_status"] == "HUMAN_REVIEW"
    assert decisions[("block_network_flow", "F004")]["supporting_findings"][0]["id"] == "FND-2"
    isolation = decisions[("isolate_endpoint", "ws-eng01")]
    assert isolation["gate_status"] == "REJECTED"
    assert isolation["mission_impact"]["severity"] == "unacceptable"
    assert brief["source_timestamps"]["findings_generated_at"] is not None
    assert "do not prove" in brief["freshness_note"]
    assert brief["open_questions"]


def test_brief_recomputes_gate_when_flow_data_marks_target_critical(tmp_path: Path) -> None:
    """The policy decision changes when the loaded flow inventory changes."""
    scenario_dir = tmp_path / "scenario"
    shutil.copytree(DATA, scenario_dir)
    flows_path = scenario_dir / "flows.csv"
    with flows_path.open(encoding="utf-8", newline="") as source:
        flows = list(csv.DictReader(source))
    for flow in flows:
        if flow["flow_id"] == "F004":
            flow["mission_critical"] = "true"
    with flows_path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=flows[0].keys())
        writer.writeheader()
        writer.writerows(flows)

    brief = Scenario(scenario_dir).get_recommendation_brief()
    decisions = {(item["action"], item["target"]): item for item in brief["response_decisions"]}

    assert decisions[("block_network_flow", "F004")]["gate_status"] == "REJECTED"
    assert "mission critical" in decisions[("block_network_flow", "F004")]["explanation"]
