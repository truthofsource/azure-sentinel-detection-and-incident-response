"""Run workbook and detection queries on inline fictional rows in a test workspace."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import UUID

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "scripts"))
import security_continuous_fixtures as detection

def run(workspace, query):
    with TemporaryDirectory() as folder:
        body = Path(folder) / "query.json"
        body.write_text(json.dumps({"query": query}), encoding="utf-8")
        output = subprocess.check_output([
            sys.executable, "-m", "azure.cli", "rest", "--method", "post",
            "--resource", "https://api.loganalytics.io", "--url",
            f"https://api.loganalytics.azure.com/v1/workspaces/{workspace}/query",
            "--body", "@" + str(body), "--only-show-errors", "-o", "json"
        ], text=True, encoding="utf-8")
    data = json.loads(output)
    if "error" in data:
        raise ValueError(data["error"].get("code", "Query failed"))
    table = data["tables"][0]
    columns = [c["name"] for c in table["columns"]]
    return [dict(zip(columns, row)) for row in table["rows"]]

def main(workspace):
    status = (HERE / "status.kql").read_text(encoding="utf-8-sig")
    status = status.replace("__VERIFIED__", "2020-01-01").replace("datetime(2020-01-01)", "now()-1h")
    status = status.replace("__HTTP__", "true").replace("__OPERATIONS__", "true")
    beats = 'let Heartbeats=print Collector="HTTP", TimeGenerated=ago(1m), Outcome="progress", Pending=long(0), CheckpointAgeSeconds=long(300), Accepted=long(1) | union (print Collector="Operations", TimeGenerated=ago(1m), Outcome="idle", Pending=long(0), CheckpointAgeSeconds=long(300), Accepted=long(0));'
    arrivals = 'let Arrivals=print Collector="HTTP", EventId="fictional-1", EventTime=ago(65m), Arrival=ago(60m) | union (print Collector="HTTP", EventId="fictional-1", EventTime=ago(65m), Arrival=ago(1m));'
    rows = {r["Collector"]:r for r in run(workspace, beats + arrivals + status)}
    assert rows["HTTP"]["Status"] == "Reporting"
    assert (rows["HTTP"]["Rows7d"],rows["HTTP"]["DistinctIDs7d"],rows["HTTP"]["FirstArrivalP95Seconds"]) == (2,1,300)
    assert rows["Operations"]["Status"] == "Reporting" and rows["Operations"]["Rows7d"] == 0
    print("PASS: working heartbeat, quiet source, first-arrival latency and replay accounting")
    missed = run(workspace, beats.replace("ago(1m)", "ago(20m)") + arrivals + status)
    assert len(missed)==2 and all(r["Status"]=="Investigate - missing heartbeat" for r in missed)
    print("PASS: missed heartbeat")
    found = run(workspace, detection.build())
    assert {r["Case"] for r in found} == {case[0] for case in detection.cases()}
    assert all(r["Passed"] is True for r in found)
    for r in sorted(found,key=lambda r:r["Case"]):
        print(f'PASS: {r["Case"]} ({r["Results"]} detection rows)')
if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workspace",type=UUID,help="Nonproduction Log Analytics workspace customer ID")
    main(parser.parse_args().workspace)
