"""Verify the packaged Windows worker, its MCP protocol, and backend lifecycle."""

import argparse
import asyncio
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import http.cookiejar
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from approvals import ApprovalService
from response_logic import Scenario
from response_plans import ResponsePlans


async def verify_mcp(worker: Path, temporary: Path) -> None:
    state = temporary / "mcp-state"
    env = {"BRA_STATE_DIR": str(state), "BRA_PROFILE": "shipboard",
           "BRA_LAB_CONFIG": "", "BRA_CASE_FILE": ""}
    params = StdioServerParameters(command=str(worker), args=["--mcp-server"], env=env)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            async def call(name, args=None):
                result = await session.call_tool(name, args or {})
                text = " ".join(part.text for part in result.content if hasattr(part, "text"))
                assert not result.is_error, text
                return result.structured_content or json.loads(text)

            tools = {item.name for item in (await session.list_tools()).tools}
            assert {"request_response_plan", "execute_plan_action", "verify_system_state"} <= tools
            plan = await call("request_response_plan", {"rationale": "Verify packaged bounded autonomy."})
            human = ResponsePlans(ApprovalService(Scenario(), state))
            human.decide(plan["plan_id"], "approve", "soc_operator", "Packaged test operator")
            plan = await call("get_response_plan", {"plan_id": plan["plan_id"]})
            while plan["status"] in ("approved", "running"):
                step = plan["next_options"][0]
                plan = await call("execute_plan_action", {"plan_id": plan["plan_id"],
                                                          "action": step["action"], "target": step["target"]})
            assert plan["status"] == "completed" and len(plan["steps"]) == 4, plan
            assert (await call("verify_audit_log"))["ok"]
    print("PASS packaged MCP worker, profiles, one plan approval and four verified changes")


def verify_backend(worker: Path, temporary: Path) -> None:
    token = secrets.token_urlsafe(32)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = {**os.environ, "BRA_STATE_DIR": str(temporary / "web-state"),
           "BRA_OPERATOR_FILE": str(temporary / "operators.json"),
           "BRA_LAB_CONFIG": "", "BRA_WEB_CASE": "", "BRA_DESKTOP_TOKEN": token}
    base = f"http://127.0.0.1:{port}"
    process = subprocess.Popen([str(worker), "--backend", "--port", str(port)], env=env,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    try:
        browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        def call(path, body=None, headers=None):
            request = urllib.request.Request(base + path, json.dumps(body).encode() if body is not None else None,
                                             {"Content-Type": "application/json", **(headers or {})})
            with browser.open(request, timeout=15) as response:
                return json.load(response)

        for _ in range(80):
            try:
                dashboard = call("/api/dashboard")
                break
            except urllib.error.URLError:
                assert process.poll() is None, "The packaged backend exited."
                time.sleep(0.25)
        else:
            raise AssertionError("Packaged backend never became ready.")
        with urllib.request.urlopen(base) as response:
            assert "Incident conversation" in response.read().decode()
        headers = {"X-Operator-Token": dashboard["token"], "X-Case-Scope": ""}
        call("/api/provision-operators", {"soc": "packaged SOC passphrase", "ot": "packaged owner passphrase", "reporter": "packaged reporter passphrase"}, headers)
        call("/api/login", {"identity": "soc-watch", "passphrase": "packaged SOC passphrase"}, headers)
        dashboard = call("/api/dashboard")
        enterprise = next(item for item in dashboard["cases"] if item["profile"] == "enterprise")
        call("/api/select-case", {"case": enterprise["key"]}, headers)
        loaded = call("/api/dashboard")
        assert loaded["outcomes"]["cooling"]["limit_s"] == 30
        assert loaded["active_case"]["health_label"] == "Checkout availability"
        headers["X-Case-Scope"] = loaded["scope"]
        def login(identity, password):
            call("/api/login", {"identity": identity, "passphrase": password}, headers)
        def workflow(operation, **fields):
            return call("/api/workflow", {"operation": operation, **fields}, headers)
        login("reporter", "packaged reporter passphrase")
        assert call("/api/dashboard")["cases"] == []
        report = call("/api/report-submit", {"profile": "enterprise", "asset": "order-app01",
            "title": "Unexpected service activity", "description": "Please investigate unexpected outbound activity on the order-processing host."}, headers)
        login("soc-watch", "packaged SOC passphrase")
        call("/api/report-triage", {"report_id": report["id"], "decision": "link", "case": enterprise["key"],
                                    "note": "Reviewed against independent SOC findings."}, headers)
        workflow("claim", note="Investigating the enterprise incident.")
        for action, target in (("block_network_flow", "WEB004"), ("disable_account", "checkout-support")):
            approval = call("/api/request", {"action": action, "target": target, "rationale": "Contain the observed enterprise path."}, headers)
            call("/api/approve", {"approval_id": approval["approval_id"], "identity": "soc-watch", "passphrase": "packaged SOC passphrase"}, headers)
            result = call("/api/execute", {"approval_id": approval["approval_id"]}, headers)
            assert result["verification"]["verified"]
        workflow("contained", note="Observed paths blocked; checkout remains healthy.", residual_risk="Retain controls pending forensic follow-up.")
        recovering = workflow("start-recovery")
        task = next(item for item in recovering["tasks"] if item["assignee"] == "soc-watch")
        workflow("complete-task", task_id=task["id"], note="Reviewed remaining restrictions. Forensic follow-up remains assigned.")
        login("ot-watch", "packaged owner passphrase")
        task = next(item for item in recovering["tasks"] if item["assignee"] == "ot-watch")
        workflow("complete-task", task_id=task["id"], note="Checked simulated checkout availability.")
        workflow("confirm-service", note="Checkout remains available under containment.")
        login("soc-watch", "packaged SOC passphrase")
        closed = workflow("close", note="Containment verified and reviews recorded.", residual_risk="Forensic follow-up remains assigned.",
                          control_review="SOC watch reviews retained controls tomorrow at 09:00.", reporter_update="Your report was reviewed and protective controls remain in place.")
        assert closed["status"] == "closed"
        login("reporter", "packaged reporter passphrase")
        assert call("/api/reports")["reports"][0]["status"] == "Closed"
        assert call("/api/desktop-status", headers={"X-Desktop-Token": token})["running"] is False
        call("/api/desktop-close", {}, {"X-Desktop-Token": token})
        process.wait(timeout=20)
        assert process.returncode == 0
        print("PASS packaged staff intake, three roles, enterprise containment, guarded closure, reporter update and graceful shutdown")
    finally:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=10)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", type=Path, default=Path("dist/Bounded Response Agent/Response Worker.exe"))
    worker = parser.parse_args().worker.resolve()
    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary)
        asyncio.run(verify_mcp(worker, path))
        verify_backend(worker, path)


if __name__ == "__main__":
    main()
