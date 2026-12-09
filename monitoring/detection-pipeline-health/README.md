# Is the detection pipeline healthy?

A quiet security dashboard can mean nobody triggered a rule, or that events stopped arriving. This workbook shows two clocks for each collector: the last working heartbeat and the last event that reached the security workspace.

## Build your own

1. **Map the sources.** Identify the operational workspace that holds AppTraces, the Application Insights component that emits the heartbeats, and the hub workspace that holds the two custom tables. Read the heartbeat and arrival KQL first and match the schemas to your collectors.
2. **Check whether the workers should run.** Read the host power state, collector opt-in flag and timer binding for each collector. Record the UTC time of the check. Set the scheduled value true only when the host and that collector are enabled.
3. **Generate the workbook.** From this folder run the command below with your verified values. The output contains your resource IDs and belongs in your private environment.

       python build_workbook.py --hub-workspace "$HUB_WORKSPACE_ID" --operations-workspace "$OPS_WORKSPACE_ID" --application-insights "$APP_INSIGHTS_ID" --verified-utc "$VERIFIED_UTC" --http "$HTTP_SCHEDULED" --operations "$OPS_SCHEDULED" --output workbook.local.json

4. **Open the preview.** In Azure Monitor → Workbooks choose New and open Advanced editor. Paste the generated JSON and apply it. Readers need query access to both workspaces. Expect two status rows even when the trend tables have no samples.
5. **Exercise the detection logic.** Use a Python environment with the Azure CLI installed and an authenticated account that can query a nonproduction workspace. Run the following from this folder. It evaluates fictional rows in memory and does not ingest them, send notifications or create Sentinel incidents.

       python test_fictional.py "$TEST_WORKSPACE_CUSTOMER_ID"

## What to check as a responder

| Signal | Question to ask |
| --- | --- |
| Latency | How long between original event time and first observed ingestion per event ID? |
| Traffic | How many unique events arrived, and how does that compare with raw rows and reported accepts? |
| Errors | Are batches blocked, failing or waiting for retry? |
| Saturation | Are pending batch size and checkpoint age growing together? These are proxies; upstream queue depth is unknown. |
| Freshness | Is the heartbeat current even if there are no new security events? A settings snapshot older than 24 hours requires another configuration check. |
| Correctness | Does a threshold-crossing set of distinct events match the rule? Does replay add copies without triggering another match? |

If a collector is expected to run and has no heartbeat, inspect its timer and operational telemetry first. If heartbeats continue but accepted rows never arrive, investigate the collection rule and destination. If rows arrive but the detection stays quiet, check distinct IDs, event time and the detection window before changing thresholds.

## Verified behavior and limits

The read-only nonproduction exercise evaluated the same status query as the workbook and twelve cases for the detection rules. A working collector with no traffic stayed **Reporting**. A missed heartbeat was flagged. Replayed copies produced one unique event, and a later replay of an already evaluated group produced zero new detection rows. Only a separately commissioned Sentinel exercise can prove creation and grouping of an actual incident.

During the production readback both timers were paused. The workbook displayed both rows and the seven-day trend queries returned no observations. An active operating baseline and subsequent threshold tuning remain future work. The workbook creates no action group or email channel.

## Observation and tuning

Start a baseline separately for each collector when the owner expects it to run. Record the effective schedule and first working heartbeat. Review seven complete active days of hourly outcomes alongside maintenance and incident records. Exclude planned pauses and distinguish missing telemetry from confirmed quiet intervals. Compare p95 first-arrival delay, retries, checkpoint lag, duplicate rate and unique events. Record the before/after noise and a missed-event check before changing thresholds or notification routing. The current paused configuration has no active-week baseline.
