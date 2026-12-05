"""Create the Shuffle workflow of playbook 01 through the Shuffle API.

webhook -> enrich -> notify and ticket -> (if contain == yes) disable the key

Reads the Shuffle API key and the responder token from the secrets folder
(PFA_SECRETS, default ~/pfa-secrets). Writes a token-free export next to this file.
"""
import json
import os
import pathlib
import urllib.request
import uuid

SECRETS = pathlib.Path(os.environ.get("PFA_SECRETS", pathlib.Path.home() / "pfa-secrets"))
API = "http://localhost:5001/api/v1"
RESPONDER = "http://host.docker.internal:8808"
HERE = pathlib.Path(__file__).resolve().parent

settings = dict(line.split("=", 1) for line in (SECRETS / "shuffle.txt").read_text().splitlines() if "=" in line)
TOKEN = (SECRETS / "responder-token.txt").read_text().strip()


def call(method, path, body=None):
    request = urllib.request.Request(API + path, json.dumps(body).encode() if body is not None else None,
                                     {"Authorization": f"Bearer {settings['apikey']}",
                                      "Content-Type": "application/json"}, method=method)
    with urllib.request.urlopen(request, timeout=120) as response:
        return json.load(response)


http = next(a for a in call("GET", "/apps") if a["name"].lower() == "http")
post = next(a for a in http["actions"] if a["name"] == "POST")


def action(label, route, body, x, start=False):
    values = {"url": RESPONDER + route, "body": body, "verify": "False", "timeout": "90",
              "headers": f"Content-Type: application/json\nX-PFA-Token: {TOKEN}"}
    parameters = [{**p, "value": values.get(p["name"], p.get("value", ""))} for p in post["parameters"]]
    return {"id": str(uuid.uuid4()), "label": label, "name": "POST", "app_name": http["name"],
            "app_id": http["id"], "app_version": http["app_version"], "environment": "Shuffle",
            "parameters": parameters, "isStartNode": start, "is_valid": True,
            "position": {"x": x, "y": 200}}


enrich = action("enrich", "/enrich", "$exec", 300, start=True)
notify = action("notify", "/notify", "$enrich.body", 550)
contain = action("contain", "/contain", "$enrich.body", 800)

workflow = call("POST", "/workflows", {"name": "PB-01 Compromised access key",
                                       "description": "Wazuh alert 100104 to containment"})
trigger_id = str(uuid.uuid4())
trigger = {"id": trigger_id, "label": "wazuh-webhook", "name": "Webhook", "app_name": "Webhook",
           "trigger_type": "WEBHOOK", "type": "TRIGGER", "environment": "Shuffle", "status": "uninitialized",
           "app_version": "1.0.0", "position": {"x": 50, "y": 200},
           "parameters": [{"name": "url", "value": f"{API}/hooks/webhook_{trigger_id}"},
                          {"name": "tmp", "value": f"webhook_{trigger_id}"},
                          {"name": "auth_headers", "value": ""},
                          {"name": "custom_response_body", "value": ""},
                          {"name": "await_response", "value": "v1"}]}


def branch(source, target, condition=None):
    item = {"id": str(uuid.uuid4()), "source_id": source, "destination_id": target, "conditions": []}
    if condition:
        field, value = condition
        item["conditions"] = [{
            "condition": {"id": str(uuid.uuid4()), "name": "condition", "value": "equals"},
            "source": {"id": str(uuid.uuid4()), "name": "source", "value": field, "variant": "STATIC_VALUE"},
            "destination": {"id": str(uuid.uuid4()), "name": "destination", "value": value,
                            "variant": "STATIC_VALUE"}}]
    return item


workflow.update({"actions": [enrich, notify, contain], "triggers": [trigger], "start": enrich["id"],
                 "branches": [branch(trigger_id, enrich["id"]), branch(enrich["id"], notify["id"]),
                              branch(notify["id"], contain["id"], ("$enrich.body.contain", "yes"))]})
call("PUT", f"/workflows/{workflow['id']}", workflow)
call("POST", "/hooks/new", {"name": "wazuh-webhook", "type": "webhook", "id": trigger_id,
                            "workflow": workflow["id"], "start": enrich["id"], "environment": "Shuffle"})
trigger["status"] = "running"
call("PUT", f"/workflows/{workflow['id']}", workflow)

(SECRETS / "shuffle-workflow.json").write_text(json.dumps(
    {"workflow_id": workflow["id"], "webhook": f"webhook_{trigger_id}"}))
export = json.dumps(call("GET", f"/workflows/{workflow['id']}"), indent=2).replace(TOKEN, "<PFA_TOKEN>")
for secret in (settings["apikey"], settings["password"]):
    export = export.replace(secret, "<REDACTED>")
(HERE / "pb-01-workflow.json").write_text(export, encoding="utf-8")
print("workflow", workflow["id"], "webhook", f"webhook_{trigger_id}")
