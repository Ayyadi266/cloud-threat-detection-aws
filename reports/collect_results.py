"""Match recorded attack runs against Wazuh alerts and compute detection delays.

Pulls PFA alerts (rule IDs 100xxx) from the manager, then for each run in
attack-runs.jsonl finds the first alert of each expected rule whose source event
happened inside the run window.

  delay_s    = alert time - scenario start   (what an analyst experiences)
  pipeline_s = alert time - CloudTrail eventTime (delivery and ingestion only)

Usage: python collect_results.py <manager_public_ip>
"""
import collections
import datetime as dt
import json
import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
KEY = os.environ.get("LAB_SSH_KEY", str(pathlib.Path.home() / ".ssh" / "Cloud-lab-key.pem"))


def parse(value):
    value = value.replace("Z", "+00:00")
    if len(value) > 5 and value[-5] in "+-" and value[-3] != ":":
        value = value[:-2] + ":" + value[-2:]
    return dt.datetime.fromisoformat(value)


def fetch(ip):
    command = r"sudo sh -c 'cat /var/ossec/logs/alerts/alerts.json' | grep -E '\"id\":\"100[0-9]{3}\"'"
    out = subprocess.run(["ssh", "-n", "-i", KEY, f"ubuntu@{ip}", command], capture_output=True,
                         text=True, encoding="utf-8", timeout=180).stdout
    alerts = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
    return [a for a in alerts if a["rule"]["id"].startswith("100")]


def clock_offset(ip):
    """Seconds by which the local clock (scenario timestamps) is ahead of the lab."""
    out = subprocess.run(["ssh", "-n", "-i", KEY, f"ubuntu@{ip}", "date +%s.%N; sleep 3; date +%s.%N"],
                         capture_output=True, text=True, timeout=60).stdout.split()
    after = dt.datetime.now(dt.timezone.utc)
    # The last remote timestamp is taken just before the connection closes.
    return round(after.timestamp() - float(out[1]) - 0.3)


def main():
    offset = clock_offset(sys.argv[1]) if len(sys.argv) < 3 else int(sys.argv[2])
    print("local clock offset (s):", offset)
    shift = dt.timedelta(seconds=offset)
    alerts = fetch(sys.argv[1])
    (HERE / "alerts-pfa.jsonl").write_text("".join(json.dumps(a) + "\n" for a in alerts), encoding="utf-8")
    runs = {}
    for line in (HERE / "attack-runs.jsonl").read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        runs[record["id"]] = record  # the latest run of each scenario wins
    results = []
    for run in runs.values():
        low = parse(run["start"]) - shift - dt.timedelta(seconds=5)
        high = parse(run["end"]) - shift + dt.timedelta(seconds=10)
        found = {}
        for alert in sorted(alerts, key=lambda a: parse(a["timestamp"])):
            rule = alert["rule"]["id"]
            canonical = "100" + "1" + rule[-2:]  # 1002xx branches count for 1001xx
            if rule == "100216" or canonical not in run["rules"] or canonical in found:
                continue
            event = alert.get("data", {}).get("aws", {}).get("eventTime")
            seen = parse(alert["timestamp"])
            if not low <= parse(event or alert["timestamp"]) <= high:
                continue
            found[canonical] = {
                "alert_time": seen.astimezone(dt.timezone.utc).isoformat(timespec="seconds"),
                "event_time": event, "delay_s": max(0, round((seen - parse(run["start"]) + shift).total_seconds())),
                "pipeline_s": round((seen - parse(event)).total_seconds()) if event else None}
        results.append({**run, "clock_offset_s": offset, "found": found, "missed": [r for r in run["rules"] if r not in found]})
    (HERE / "attack-results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    for r in results:
        print(r["id"], "found", {k: v["delay_s"] for k, v in r["found"].items()}, "missed", r["missed"])
    print("alerts by rule:", dict(sorted(collections.Counter(a["rule"]["id"] for a in alerts).items())))


if __name__ == "__main__":
    main()
