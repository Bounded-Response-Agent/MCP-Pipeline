"""Validation and read-only previews for uploaded simulator intake files."""

import csv
import io
import ipaddress
import json
from pathlib import PurePosixPath
from typing import Any

from profiles import profile_path, validate_case
from response_logic import Scenario

MAX_IMPORT_BYTES = 1_000_000
MAX_FLOW_ROWS = 1_000
MAX_CASE_FLOW_ROWS = 12
PREVIEW_RECORD_LIMIT = 50
FLOW_HEADERS = (
    "flow_id",
    "src_host",
    "dst_host",
    "dst_ip",
    "dst_port",
    "protocol",
    "purpose",
    "status",
    "mission_critical",
    "function_id",
)
FLOW_FIELD_LIMITS = {
    "flow_id": 80,
    "src_host": 80,
    "dst_host": 80,
    "dst_ip": 45,
    "dst_port": 5,
    "protocol": 40,
    "purpose": 240,
    "status": 20,
    "mission_critical": 5,
    "function_id": 80,
}


def _file_name(value: str) -> str:
    if not value.strip():
        raise ValueError("Choose a CSV flow inventory or JSON SOC handoff.")
    name = PurePosixPath(value.strip().replace("\\", "/")).name
    if not name or len(name) > 200:
        raise ValueError("The uploaded file name is invalid.")
    return name


def _validate_content(content: str) -> None:
    if not content:
        raise ValueError("The uploaded file is empty.")
    try:
        size = len(content.encode("utf-8"))
    except UnicodeEncodeError:
        raise ValueError("The uploaded file must contain valid UTF-8 text.") from None
    if size > MAX_IMPORT_BYTES:
        raise ValueError("Uploads must be no larger than 1 MB.")


def _preview_handoff(profile: str, file_name: str, content: str) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        body = json.loads(content.lstrip("\ufeff"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON at line {exc.lineno}, column {exc.colno}.") from None
    clean: dict[str, Any] = validate_case(body, Scenario(profile_path(profile)))
    preview: dict[str, Any] = {
        "kind": "soc_handoff",
        "file_name": file_name,
        "case_id": clean["case_id"],
        "title": clean["title"],
        "summary": clean["summary"],
        "findings": [
            {
                "id": finding["id"],
                "kind": finding["kind"],
                "claim": finding["claim"],
                "related_flows": finding["related_flows"],
            }
            for finding in clean["findings"]
        ],
        "review_notes": [
            "References were checked against the selected simulator inventory.",
            "Preview does not save a case or perform response actions.",
        ],
        "case_ready": True,
    }
    return preview, clean


def _parse_flow_rows(content: str) -> list[dict[str, str]]:
    try:
        reader = csv.DictReader(io.StringIO(content.lstrip("\ufeff"), newline=""))
        headers = reader.fieldnames
        if headers is None or len(headers) != len(set(headers)) or set(headers) != set(FLOW_HEADERS):
            raise ValueError("CSV headers must be exactly: " + ", ".join(FLOW_HEADERS) + ".")
        rows: list[dict[str, str]] = []
        seen: set[str] = set()
        for line, raw in enumerate(reader, start=2):
            if None in raw or any(value is None for value in raw.values()):
                raise ValueError(f"CSV row {line} has a different number of columns than the header.")
            row = {field: raw[field].strip() for field in FLOW_HEADERS}
            for field, limit in FLOW_FIELD_LIMITS.items():
                if len(row[field]) > limit:
                    raise ValueError(f"CSV row {line} has a {field} value longer than {limit} characters.")
            for field in (
                "flow_id",
                "src_host",
                "dst_ip",
                "dst_port",
                "protocol",
                "purpose",
                "status",
                "mission_critical",
            ):
                if not row[field]:
                    raise ValueError(f"CSV row {line} needs a {field} value.")
            if row["flow_id"].casefold() in seen:
                raise ValueError(f"CSV row {line} repeats flow ID {row['flow_id']}.")
            seen.add(row["flow_id"].casefold())
            try:
                row["dst_ip"] = str(ipaddress.ip_address(row["dst_ip"]))
                port = int(row["dst_port"])
            except ValueError:
                raise ValueError(f"CSV row {line} needs a valid destination IP address and port.") from None
            if not 1 <= port <= 65535:
                raise ValueError(f"CSV row {line} destination port must be between 1 and 65535.")
            row["dst_port"] = str(port)
            row["status"] = row["status"].casefold()
            row["mission_critical"] = row["mission_critical"].casefold()
            if row["mission_critical"] not in ("true", "false"):
                raise ValueError(f"CSV row {line} mission_critical must be true or false.")
            rows.append(row)
            if len(rows) > MAX_FLOW_ROWS:
                raise ValueError(f"CSV files can contain no more than {MAX_FLOW_ROWS} flow rows.")
    except csv.Error as exc:
        raise ValueError(f"Could not read the CSV file: {exc}") from None
    if not rows:
        raise ValueError("The CSV file must contain at least one flow row.")
    return rows


def _preview_flows(profile: str, file_name: str, content: str) -> tuple[dict[str, Any], list[dict[str, str]]]:
    rows = _parse_flow_rows(content)
    scenario = Scenario(profile_path(profile))
    records: list[dict[str, Any]] = []
    counts = {"matches": 0, "differs": 0, "unrecognized": 0, "profile_mission_critical": 0}
    for row in rows:
        baseline = scenario.flows.get(row["flow_id"])
        if baseline is None:
            comparison = "unrecognized"
            differences = []
            profile_critical = None
            dependencies = []
            counts["unrecognized"] += 1
        else:
            differences = [
                {"field": field, "uploaded": row[field], "profile": baseline[field]}
                for field in FLOW_HEADERS[1:]
                if row[field] != baseline[field]
            ]
            comparison = "differs" if differences else "matches"
            profile_critical = baseline["mission_critical"].casefold() == "true"
            dependencies = [
                {"function_id": dependency["function_id"], "role": dependency["role"], "note": dependency["note"]}
                for dependency in scenario.dependencies
                if dependency["requires_type"] == "flow" and dependency["requires_id"] == row["flow_id"]
            ]
            counts[comparison] += 1
            if profile_critical:
                counts["profile_mission_critical"] += 1
        records.append(
            {
                "record": row,
                "comparison": comparison,
                "differences": differences,
                "profile_mission_critical": profile_critical,
                "mission_dependencies": dependencies,
            }
        )

    case_ready = len(rows) <= MAX_CASE_FLOW_ROWS
    notes = [
        "Comparison is against the selected simulator profile, not a live network.",
        "Purpose labels and uploaded status values are user-provided data, not proof of compromise.",
        "Mission-critical status from the trusted profile is called out separately from the uploaded file.",
    ]
    if not case_ready:
        notes.append(
            f"Case creation supports up to {MAX_CASE_FLOW_ROWS} flow rows per case; "
            "this upload can be previewed but not saved as one case."
        )
    preview = {
        "kind": "flow_csv",
        "file_name": file_name,
        "row_count": len(rows),
        **counts,
        "records": records[:PREVIEW_RECORD_LIMIT],
        "records_omitted": max(0, len(records) - PREVIEW_RECORD_LIMIT),
        "review_notes": notes,
        "case_ready": case_ready,
    }
    return preview, rows


def preview_upload(
    profile: str, filename: str, content: str
) -> tuple[dict[str, Any], dict[str, Any] | list[dict[str, str]]]:
    file_name = _file_name(filename)
    _validate_content(content)
    suffix = PurePosixPath(file_name).suffix.casefold()
    if suffix == ".json":
        return _preview_handoff(profile, file_name, content)
    if suffix == ".csv":
        return _preview_flows(profile, file_name, content)
    raise ValueError("Choose a .csv flow inventory or .json SOC handoff.")


def flow_rows_to_case(
    profile: str,
    file_name: str,
    case_id: str,
    preview: dict[str, Any],
    rows: list[dict[str, str]],
) -> dict[str, Any]:
    if len(rows) > MAX_CASE_FLOW_ROWS:
        raise ValueError(f"Case creation supports up to {MAX_CASE_FLOW_ROWS} flow rows per case.")
    findings: list[dict[str, Any]] = []
    records = preview["records"]
    for index, row in enumerate(rows):
        record = records[index]
        comparison = record["comparison"]
        finding_id = f"CSV-{index + 1:03}"
        findings.append(
            {
                "id": finding_id,
                "kind": "assessment",
                "claim": (
                    f"Operator-provided flow {row['flow_id']} {comparison} the selected simulator inventory. "
                    "This is not a verified threat finding."
                ),
                "confidence": 1.0,
                "evidence": [
                    f"Uploaded CSV row {index + 2}: source={row['src_host']}; "
                    f"destination host={row['dst_host'] or 'not named'}; "
                    f"destination IP={row['dst_ip']}; port={row['dst_port']}; "
                    f"protocol={row['protocol']}.",
                    f"Uploaded purpose={row['purpose']}; status={row['status']}; "
                    f"mission_critical={row['mission_critical']}; "
                    f"function_id={row['function_id'] or 'not provided'}.",
                    f"Inventory comparison: {comparison}; differing fields: "
                    + (", ".join(change["field"] for change in record["differences"]) or "none identified"),
                    "The uploaded record is not independently verified; its purpose and status "
                    "do not prove compromise or live network state.",
                ],
                "affected_assets": [],
                "affected_accounts": [],
                "related_flows": [],
            }
        )
    summary = (
        f"An operator uploaded {file_name} with {len(rows)} flow rows for review against the "
        f"{profile} simulator inventory: "
        f"{preview['matches']} match, {preview['differs']} differ, and "
        f"{preview['unrecognized']} are not in the inventory. "
        "These records are unverified input and do not establish compromise or authorize response actions."
    )
    return {
        "case_id": case_id,
        "title": "Uploaded flow inventory review",
        "summary": summary,
        "produced_by": "Operator-uploaded flow inventory",
        "findings": findings,
    }
