"""Replay synthetic events through wazuh-logtest. Run on the manager as root."""
import json
import re
import subprocess


def ct(source, name, **extra):
    aws = {"source": "cloudtrail", "eventSource": source, "eventName": name, "awsRegion": "eu-north-1",
           "eventType": "AwsApiCall", "sourceIPAddress": "203.0.113.9",
           "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111111111111:user/test"}}
    aws.update(extra)
    return json.dumps({"integration": "aws", "aws": aws})


def falco(exe, cmd, parent="bash", container="host"):
    return json.dumps({"rule": "PFA process execution", "priority": "Notice", "output_fields": {
        "proc.exepath": exe, "proc.cmdline": cmd, "proc.pname": parent, "container.id": container}})


ROLE = {"type": "AssumedRole", "arn": "arn:aws:sts::111111111111:assumed-role/lab-web-role/i-0abc"}
ssh = "Dec  5 15:00:0{} web sshd[100{}]: Failed password for invalid user admin from 203.0.113.50 port 5000{} ssh2"
CASES = [
    ("cloud-01", {"100101"}, [ct("signin.amazonaws.com", "ConsoleLogin", responseElements={"ConsoleLogin": "Success"}, additionalEventData={"MFAUsed": "No"})]),
    ("cloud-02", {"100102"}, [ct("ec2.amazonaws.com", "CreateTags", userIdentity={"type": "Root"})]),
    ("cloud-03", {"100103"}, [ct("cloudtrail.amazonaws.com", "StopLogging")]),
    ("cloud-04", {"100104"}, [ct("iam.amazonaws.com", "CreateAccessKey")]),
    ("cloud-05", {"100105"}, [ct("iam.amazonaws.com", "CreateUser")]),
    ("cloud-06", {"100106"}, [ct("iam.amazonaws.com", "AttachUserPolicy", requestParameters={"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})]),
    ("cloud-07", {"100107"}, [ct("s3.amazonaws.com", "PutBucketPolicy")]),
    ("cloud-08", {"100108"}, [ct("s3.amazonaws.com", "GetObject")]),
    ("cloud-09", {"100109"}, [ct("iam.amazonaws.com", "GetAccountAuthorizationDetails")]),
    ("cloud-10", {"100110"}, [ct("ec2.amazonaws.com", "DescribeInstances")]),
    ("cloud-11", {"100111"}, [ct("ec2.amazonaws.com", "CreateTags", awsRegion="ap-south-1")]),
    ("cloud-12", {"100112"}, [ct("ec2.amazonaws.com", "RunInstances", requestParameters={"instanceType": "g4dn.xlarge"})]),
    ("cloud-13", {"100113"}, [ct("s3.amazonaws.com", "ListBuckets", userIdentity=ROLE)]),
    ("cloud-14", {"100114"}, [ct("ec2.amazonaws.com", "AuthorizeSecurityGroupIngress", requestParameters={"ipPermissions": {"items": [{"ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}})]),
    ("cloud-15", {"100115"}, [ct("guardduty.amazonaws.com", "DeleteDetector")]),
    ("host-16", {"100116"}, [ssh.format(i % 10, i, i % 10) for i in range(12)]),
    ("host-17", {"100117", "100217"}, [falco("/tmp/xmrig", "xmrig 1")]),
    ("container-18", {"100118"}, [falco("/bin/sh", "sh -c id", "runc", "abc123")]),
    ("container-19", {"100119"}, [falco("/usr/bin/nsenter", "nsenter --target 1 --mount id", "sh", "abc123")]),
    ("cloud-08 anonymous", {"100208"}, [ct("s3.amazonaws.com", "GetObject", userIdentity={"type": "AWSAccount", "accountId": "anonymous"})]),
    ("negative: AWS service role", set(), [ct("ec2.amazonaws.com", "DescribeSecurityGroups", userIdentity={"type": "AssumedRole", "arn": "arn:aws:sts::1:assumed-role/AWSServiceRoleForResourceExplorer/x"})]),
    ("negative: console notifications", set(), [ct("notifications.amazonaws.com", "ListManagedNotificationEvents", awsRegion="us-east-1")]),
    ("negative: benign shell on host", set(), [falco("/bin/sh", "sh -c ls", "sshd")]),
    ("negative: role used from lab-web", set(), [ct("s3.amazonaws.com", "ListBuckets", userIdentity=ROLE, sourceIPAddress="16.171.234.132")]),
]

passed = 0
for name, expected, events in CASES:
    out = subprocess.run(["/var/ossec/bin/wazuh-logtest"], input="\n".join(events) + "\n",
                         capture_output=True, text=True, timeout=120)
    ids = set(re.findall(r"id: '(\d+)'", out.stdout + out.stderr))
    ours = {i for i in ids if i.startswith("100") and i != "100216"}
    ok = bool(ours & expected) if expected else not ours
    passed += ok
    print(f"{'PASS' if ok else 'FAIL'}  {name:34} expected={sorted(expected)} got={sorted(ids)}")
print(f"{passed}/{len(CASES)} cases passed")
