"""Replay the benign alerts of run 1 through the tuned rules (run on the manager)."""
import json, re, subprocess, sys
total = still = 0
for line in open(sys.argv[1], encoding="utf-8"):
    aws = json.loads(line)["data"]["aws"]
    total += 1
    out = subprocess.run(["/var/ossec/bin/wazuh-logtest"], input=json.dumps({"integration": "aws", "aws": aws}) + "\n",
                         capture_output=True, text=True, timeout=60)
    still += bool(re.search(r"id: '100(?!216)\d{3}'", out.stdout + out.stderr))
print(f"benign events replayed: {total}, still alerting after tuning: {still}")
