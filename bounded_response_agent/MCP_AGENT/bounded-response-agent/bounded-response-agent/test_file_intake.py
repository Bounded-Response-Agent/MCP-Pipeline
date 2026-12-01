"""Tests for safe previews and confirmation-gated simulator file intake."""

import json
from pathlib import Path
from typing import Mapping

import pytest
from file_intake import preview_upload
from starlette.testclient import TestClient
from web_console import app

PASSWORDS = {
    "soc-watch": "local SOC demo passphrase",
    "ot-watch": "local owner demo passphrase",
    "reporter": "local reporter demo passphrase",
}
CSV_HEADER = "flow_id,src_host,dst_host,dst_ip,dst_port,protocol,purpose,status,mission_critical,function_id"


def test_flow_csv_preview_compares_against_profile_without_asserting_threats():
    """Uploaded flow descriptions are compared with profile data, not promoted to threat evidence."""
    content = "\n".join(
        (
            CSV_HEADER,
            "F001,ws-eng01,plc-cool01,10.30.10.10,502,modbus-tcp,"
            "Cooling telemetry polling,active,true,cooling_monitoring",
            "NEW001,ws-eng99,plc-cool01,10.30.10.10,502,modbus-tcp,Operator description,active,false,",
        )
    )

    preview, rows = preview_upload("shipboard", "flows.csv", content)

    assert preview["kind"] == "flow_csv"
    assert preview["row_count"] == 2
    assert preview["matches"] == 1
    assert preview["unrecognized"] == 1
    assert preview["profile_mission_critical"] == 1
    assert preview["records"][0]["mission_dependencies"][0]["function_id"] == "cooling_monitoring"
    assert preview["records"][1]["comparison"] == "unrecognized"
    assert all("threat" not in record for record in preview["records"])
    assert isinstance(rows, list)
    assert rows[1]["flow_id"] == "NEW001"


def test_json_handoff_preview_validates_profile_references_without_saving():
    """A JSON handoff preview normalizes the case only after validating its simulator references."""
    incident = {
        "case_id": "UPLOAD-JSON-1",
        "title": "Operator handoff",
        "summary": "A supplied assessment requires review.",
        "produced_by": "SOC",
        "findings": [
            {
                "id": "ASSESS-1",
                "kind": "assessment",
                "claim": "An operator supplied this assessment.",
                "confidence": 1.0,
                "evidence": ["Operator-provided note."],
                "affected_assets": [],
                "affected_accounts": [],
                "related_flows": [],
            }
        ],
    }

    preview, clean = preview_upload("shipboard", "handoff.json", json.dumps(incident))

    assert preview["kind"] == "soc_handoff"
    assert preview["case_id"] == "UPLOAD-JSON-1"
    assert preview["case_ready"] is True
    assert isinstance(clean, dict)
    assert clean["findings"][0]["kind"] == "assessment"
    with pytest.raises(ValueError, match="CSV headers"):
        preview_upload("shipboard", "flows.csv", "flow_id,src_host\nF001,ws-eng01")


def test_large_csv_can_be_previewed_but_not_saved_as_one_case():
    """The preview remains useful when the case schema cannot hold every uploaded row."""
    rows = [CSV_HEADER]
    rows.extend(f"NEW{index},host-{index},,192.0.2.1,443,https,Operator data,active,false," for index in range(13))

    preview, _ = preview_upload("shipboard", "flows.csv", "\n".join(rows))

    assert preview["row_count"] == 13
    assert preview["case_ready"] is False
    assert preview["records_omitted"] == 0


def test_upload_byte_limit_is_checked_before_parsing():
    """Oversized input is rejected before the parser or case validator processes it."""
    with pytest.raises(ValueError, match="no larger than 1 MB"):
        preview_upload("shipboard", "handoff.json", " " * 1_000_001)


def test_soc_must_confirm_a_simulator_file_preview_before_case_creation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """The HTTP flow enforces SOC authorization and does not persist a case before confirmation."""
    state_dir = tmp_path / "state"
    monkeypatch.setenv("BRA_STATE_DIR", str(state_dir))
    monkeypatch.setenv("BRA_OPERATOR_FILE", str(tmp_path / "operators.json"))
    monkeypatch.setenv("BRA_WEB_CASE", "")
    monkeypatch.setenv("BRA_LAB_CONFIG", "")
    monkeypatch.setenv("BRA_SIM_FAULT", "")

    with TestClient(app, base_url="http://127.0.0.1") as client:
        token = client.get("/api/dashboard").json()["token"]
        headers = {"X-Operator-Token": token}
        provisioned = client.post(
            "/api/provision-operators",
            json={
                "soc": PASSWORDS["soc-watch"],
                "ot": PASSWORDS["ot-watch"],
                "reporter": PASSWORDS["reporter"],
            },
            headers=headers,
        )
        assert provisioned.status_code == 200

        assert (
            client.post(
                "/api/login",
                json={"identity": "reporter", "passphrase": PASSWORDS["reporter"]},
                headers=headers,
            ).status_code
            == 200
        )
        content = "\n".join(
            (
                CSV_HEADER,
                "F001,ws-eng01,plc-cool01,10.30.10.10,502,modbus-tcp,"
                "Cooling telemetry polling,active,true,cooling_monitoring",
            )
        )
        request: Mapping[str, object] = {
            "profile": "shipboard",
            "mode": "simulator",
            "filename": "flows.csv",
            "content": content,
        }
        assert client.post("/api/preview-import", json=request, headers=headers).status_code == 403

        assert (
            client.post(
                "/api/login",
                json={"identity": "soc-watch", "passphrase": PASSWORDS["soc-watch"]},
                headers=headers,
            ).status_code
            == 200
        )
        live_preview = client.post("/api/preview-import", json={**request, "mode": "live"}, headers=headers)
        assert live_preview.status_code == 400
        preview_response = client.post("/api/preview-import", json=request, headers=headers)
        assert preview_response.status_code == 200, preview_response.text
        preview = preview_response.json()
        assert preview["preview"]["case_ready"] is True
        assert not (state_dir / "imports").exists()
        assert "Uploaded flow inventory review" not in client.get("/api/dashboard").text

        created = client.post(
            "/api/create-import-case",
            json={"preview_token": preview["preview_token"]},
            headers=headers,
        )

        assert created.status_code == 201, created.text
        created_case = created.json()["case"]
        assert isinstance(created_case, str)
        assert "Uploaded flow inventory review" in client.get("/api/dashboard").text
        case_id = created_case.split(":", 1)[1]
        case_path = state_dir / "imports" / "shipboard" / f"case-{case_id}.json"
        assert case_path.is_file()
        persisted = json.loads(case_path.read_text(encoding="utf-8"))
        assert persisted["findings"][0]["kind"] == "assessment"
        assert "not a verified threat finding" in persisted["findings"][0]["claim"]
        assert (
            client.post(
                "/api/create-import-case",
                json={"preview_token": preview["preview_token"]},
                headers=headers,
            ).status_code
            == 400
        )
        assert client.post("/api/import-case", json={"incident": {}}, headers=headers).status_code == 400
