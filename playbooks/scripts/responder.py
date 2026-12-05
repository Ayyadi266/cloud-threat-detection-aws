"""Local response service used by the Shuffle workflow of playbook 01.

AWS credentials stay on this host; Shuffle only calls three HTTP endpoints:
  POST /enrich   classify the Wazuh alert (local context, optional AbuseIPDB)
  POST /notify   open a ticket file, append a notification, optional Slack webhook
  POST /contain  disable the access key, only for users listed in ALLOWED_USERS

Binds to 127.0.0.1 only (Docker Desktop reaches it as host.docker.internal) and
requires the X-PFA-Token header.

Environment: PFA_TOKEN (required), LAB_WEB_IP, ADMIN_IP,
             ABUSEIPDB_KEY (optional), SLACK_WEBHOOK_URL (optional)
"""
import datetime as dt
import hmac
import ipaddress
import json
import os
import pathlib
import subprocess
import sys
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = pathlib.Path(__file__).resolve().parent
TICKETS = HERE.parents[1] / "reports" / "tickets"
ALLOWED_USERS = {"lab-dev-user"}
TOKEN = os.environ.get("PFA_TOKEN", "")


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def dig(obj, path):
    for part in path.split("."):
        if not isinstance(obj, dict):
            return None
        obj = obj.get(part)
    return obj


def reputation(ip):
    context = {"ip": ip, "known": "external", "abuse_score": None}
    try:
        address = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        context["known"] = "not an IP (AWS service or unknown)"
        return context
    if ip == os.environ.get("ADMIN_IP"):
        context["known"] = "lab admin address"
    elif ip == os.environ.get("LAB_WEB_IP") or address in ipaddress.ip_network("10.42.0.0/16"):
        context["known"] = "lab address"
    key = os.environ.get("ABUSEIPDB_KEY")
    if key and context["known"] == "external":
        query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
        request = urllib.request.Request(f"https://api.abuseipdb.com/api/v2/check?{query}",
                                         headers={"Key": key, "Accept": "application/json"})
        with urllib.request.urlopen(request, timeout=15) as response:
            context["abuse_score"] = json.load(response)["data"]["abuseConfidenceScore"]
    return context


def enrich(payload):
    alert = payload.get("all_fields", payload)
    aws = dig(alert, "data.aws") or {}
    user = dig(aws, "responseElements.accessKey.userName") or dig(aws, "requestParameters.userName")
    key_id = dig(aws, "responseElements.accessKey.accessKeyId")
    rule_id = str(dig(alert, "rule.id") or payload.get("rule_id") or "")
    contain = rule_id == "100104" and user in ALLOWED_USERS and bool(key_id)
    return {
        "alert_id": alert.get("id"), "rule_id": rule_id, "rule": dig(alert, "rule.description"),
        "event_time": aws.get("eventTime"), "alert_time": alert.get("timestamp"),
        "actor": dig(aws, "userIdentity.arn"), "target_user": user, "key_id": key_id,
        "source": reputation(aws.get("sourceIPAddress")),
        "severity": "high" if contain else "review",
        "contain": "yes" if contain else "no",
    }


def notify(info):
    TICKETS.mkdir(parents=True, exist_ok=True)
    ticket = f"PFA-{dt.datetime.now(dt.timezone.utc):%Y%m%d-%H%M%S-%f}"
    record = {"ticket": ticket, "opened": now(), "status": "open", "playbook": "pb-01", "details": info}
    (TICKETS / f"{ticket}.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    message = f"[{ticket}] {info.get('rule')} | user={info.get('target_user')} | action={info.get('contain')}"
    with (TICKETS / "notifications.log").open("a", encoding="utf-8") as handle:
        handle.write(f"{now()} {message}\n")
    channels = ["ticket-file", "notification-log"]
    webhook = os.environ.get("SLACK_WEBHOOK_URL")
    if webhook:
        body = json.dumps({"text": message}).encode()
        urllib.request.urlopen(urllib.request.Request(webhook, body, {"Content-Type": "application/json"}), timeout=15)
        channels.append("slack")
    return {"ticket": ticket, "channels": channels}


def contain(info):
    user, key_id = info.get("target_user"), info.get("key_id")
    if user not in ALLOWED_USERS or not key_id:
        return {"contained": False, "reason": f"refused: {user!r} is not an allowed lab user"}
    result = subprocess.run([sys.executable, str(HERE / "contain_access_key.py"), "--user", user,
                             "--key-id", key_id, "--execute"], capture_output=True, text=True, timeout=60)
    outcome = {"contained": result.returncode == 0, "at": now(), "key_id": key_id,
               "output": (result.stdout + result.stderr).strip()}
    TICKETS.mkdir(parents=True, exist_ok=True)
    with (TICKETS / "containment.log").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(outcome) + "\n")
    return outcome


ROUTES = {"/enrich": enrich, "/notify": notify, "/contain": contain}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if not hmac.compare_digest(self.headers.get("X-PFA-Token", ""), TOKEN):
            return self.reply(401, {"error": "bad token"})
        if self.path not in ROUTES:
            return self.reply(404, {"error": "unknown route"})
        try:
            length = int(self.headers.get("Content-Length", 0))
            self.reply(200, ROUTES[self.path](json.loads(self.rfile.read(length) or b"{}")))
        except Exception as err:
            self.reply(500, {"error": str(err)[:300]})

    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    if len(TOKEN) < 16:
        sys.exit("Set PFA_TOKEN to a random value of at least 16 characters.")
    ThreadingHTTPServer(("127.0.0.1", 8808), Handler).serve_forever()
