"""Print the latest Shuffle executions of the playbook-01 workflow."""
import json, os, pathlib, sys, urllib.request
S = pathlib.Path(os.environ.get("PFA_SECRETS", pathlib.Path.home() / "pfa-secrets"))
key = dict(l.split("=", 1) for l in (S / "shuffle.txt").read_text().splitlines() if "=" in l)["apikey"]
wf = json.loads((S / "shuffle-workflow.json").read_text())["workflow_id"]
req = urllib.request.Request(f"http://localhost:5001/api/v1/workflows/{wf}/executions", headers={"Authorization": f"Bearer {key}"})
items = json.load(urllib.request.urlopen(req, timeout=60))
for e in items[: int(sys.argv[1]) if len(sys.argv) > 1 else 3]:
    print(e["status"], "started", e.get("started_at"), "completed", e.get("completed_at"))
    for r in e.get("results") or []:
        print("  ", r["action"]["label"], r["status"], str(r.get("result"))[:420])
