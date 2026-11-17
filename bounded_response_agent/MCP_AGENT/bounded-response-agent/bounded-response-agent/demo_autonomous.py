"""Capture bounded autonomy through a real MCP stdio session and simulator fixtures."""

import argparse
import asyncio
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from approvals import ApprovalService
from profiles import scenario_from_environment
from response_plans import ResponsePlans


async def exercise(name: str) -> dict[str, Any]:
    trace: dict[str, Any] = {"scenario": name, "events": []}
    with tempfile.TemporaryDirectory() as temporary:
        env = {"BRA_STATE_DIR": temporary, "BRA_PROFILE": "shipboard", "BRA_CASE_FILE": "", "BRA_LAB_CONFIG": "",
               "BRA_SIM_FAULT": "ineffective_F005" if name == "verification_failure" else ""}
        params = StdioServerParameters(command=sys.executable, args=[str(Path(__file__).with_name("server.py"))], env=env)
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()

                async def call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
                    result = await session.call_tool(tool, arguments)
                    text = " ".join(item.text for item in result.content if hasattr(item, "text"))
                    assert not result.is_error, text
                    data = result.structured_content or json.loads(text)
                    trace["events"].append({"tool": tool, "arguments": arguments, "result": data})
                    return data

                plan = await call("request_response_plan", {"rationale": "Contain observed threats with minimal disruption."})
                # Scripted operator fixture. Production decisions require authenticated web/console operators.
                human = ApprovalService(scenario_from_environment(), temporary)
                ResponsePlans(human).decide(plan["plan_id"], "approve", "soc_operator", "Demo operator")
                trace["events"].append({"fixture": "one operator approval", "plan_id": plan["plan_id"]})
                if name == "early_success":
                    # Independent defender fixture contains three paths after plan approval.
                    with human._transaction():
                        human.scenario.runtime["flow_status"]["F005"] = "restricted"
                        human.scenario.runtime["flow_status"]["F006"] = "restricted"
                        human.scenario.runtime["account_enabled"]["eng.mokoa"] = False
                        human._save_environment()
                    trace["events"].append({"fixture": "other defender contained F005, F006 and eng.mokoa"})
                plan = await call("get_response_plan", {"plan_id": plan["plan_id"]})
                while plan["status"] in ("approved", "running"):
                    step = plan["next_options"][0]
                    plan = await call("execute_plan_action", {"plan_id": plan["plan_id"],
                                                              "action": step["action"], "target": step["target"]})
                if name == "early_success":
                    assert plan["status"] == "completed" and len(plan["steps"]) == 1
                elif name == "adaptive_containment":
                    assert plan["status"] == "completed" and len(plan["steps"]) == 4
                else:
                    assert plan["status"] == "escalation_required"
                    assert len(plan["steps"]) == 2 and plan["steps"][-1]["result"]["status"] == "rolled_back"
                    recovery = plan["steps"][-1]["result"]["recovery"]
                    assert recovery["probes"]["F004"]["allowed"] == 0 and recovery["cooling"]["healthy"]
                assert (await call("verify_audit_log", {}))["ok"]
                trace["outcome"] = plan["status"]
                trace["changes"] = len(plan["steps"])
                trace["status"] = "passed"
    return trace


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("autonomous-demo-trace.json"))
    args = parser.parse_args()
    traces = []
    for name in ("early_success", "adaptive_containment", "verification_failure"):
        result = await exercise(name)
        traces.append(result)
        print(f"PASS {name}: {result['outcome']}, {result['changes']} changes")
    args.output.write_text(json.dumps(traces, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    asyncio.run(main())
