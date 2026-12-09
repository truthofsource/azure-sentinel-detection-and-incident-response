"""Render an importable workbook from a verified production settings snapshot."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent



def render(verified, http, operations, hub_workspace, operations_workspace, application_insights):
    checked = datetime.fromisoformat(verified.replace("Z", "+00:00"))
    if checked.utcoffset() != timezone.utc.utcoffset(checked) or checked > datetime.now(timezone.utc):
        raise ValueError("Supply the actual readback time in UTC")
    for resource, kind in ((hub_workspace, "Microsoft.OperationalInsights/workspaces"), (operations_workspace, "Microsoft.OperationalInsights/workspaces"), (application_insights, "Microsoft.Insights/components")):
        if not re.fullmatch(r"/subscriptions/[a-f0-9-]{36}/resourceGroups/[\w().-]+/providers/" + re.escape(kind) + r"/[\w.-]+", resource, re.I):
            raise ValueError("Expected an Azure resource ID for " + kind)
    config = {"operations": operations_workspace, "source": application_insights}
    def read(name):
        return (HERE / (name + ".kql")).read_text(encoding="utf-8-sig").strip().replace("__OPS__", config["operations"]).replace("__SOURCE__", config["source"]).replace("__VERIFIED__", checked.isoformat()).replace("__HTTP__", http).replace("__OPERATIONS__", operations)
    def source(alias, name):
        return f"let {alias}=({read(name)});\n"
    heartbeat = source("Heartbeats", "heartbeats")
    arrivals = source("Arrivals", "arrivals")
    items = [{"type":1,"name":"instructions","content":{"json":"# Production detection pipeline health\nRead **Status** first. Last heartbeat measures collector activity. Last arrival measures selected security traffic and can stay empty on a quiet source. Settings are a timestamped snapshot and expire after 24 hours. Query windows use UTC. The portal may display timestamps in local time. A blank trend means no observations. Pending measures retained batch rows; checkpoint age measures progress lag. The detection and replay exercise is a separate correctness check."}}]
    for title, query in [
        ("Current collector status and seven-day arrivals",heartbeat+arrivals+read("status")),
        ("Hourly collector outcomes and backlog (7 days)",heartbeat+read("delivery-trend")),
        ("Hourly first arrivals, latency and replay (7 days)",arrivals+read("arrival-trend"))]:
        items.append({"type":3,"name":title,"content":{"version":"KqlItem/1.0","title":title,"query":query,"size":0,"queryType":0,"resourceType":"microsoft.operationalinsights/workspaces","crossComponentResources":[hub_workspace],"timeContext":{"durationMs":691200000},"visualization":"table"}})
    return {"version":"Notebook/1.0","items":items,"fallbackResourceIds":[hub_workspace],"isLocked":False}
if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verified-utc",required=True)
    for name in ("http","operations"):
        parser.add_argument("--"+name, choices=("true","false"), required=True, help="Effective scheduled state verified in Azure")
    parser.add_argument("--output",type=Path,default=HERE/"production.workbook.json")
    for resource in ("hub-workspace", "operations-workspace", "application-insights"):
        parser.add_argument("--"+resource, required=True)
    a=parser.parse_args()
    a.output.write_text(json.dumps(render(a.verified_utc,a.http,a.operations,a.hub_workspace,a.operations_workspace,a.application_insights),indent=2)+"\n",encoding="utf-8")
