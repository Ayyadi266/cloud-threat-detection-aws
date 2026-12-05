"""Generate the Wazuh XML equivalent of the 19 Sigma rules in rules/sigma/.

There is no official Sigma backend for Wazuh, so the mapping is explicit here.
Rule ID = 100100 + Sigma number (extra branches of an OR use 1002xx / 1003xx).

Usage: python gen_rules.py [lab_web_public_ip] > pfa_rules.xml
"""
import re
import sys

WEB_IP = sys.argv[1] if len(sys.argv) > 1 else "16.171.234.132"
LEVEL = {"critical": 14, "high": 12, "medium": 8, "low": 5}


def f(name, regex, negate=False):
    neg = ' negate="yes"' if negate else ""
    return f'    <field name="{name}" type="pcre2"{neg}>{regex}</field>'


def ct(source=None, names=None):
    out = [f("aws.source", "^cloudtrail$")]
    if source:
        out.append(f("aws.eventSource", "^" + re.escape(source) + "$"))
    if names:
        out.append(f("aws.eventName", "^(" + "|".join(names) + ")$"))
    return out


def rule(rid, level, desc, mitre, body, parent="<if_sid>80200</if_sid>", attrs=""):
    lines = [f'  <rule id="{rid}" level="{level}"{attrs}>', f"    {parent}", *body,
             f"    <description>{desc}</description>"]
    if mitre:
        lines.append("    <mitre>" + "".join(f"<id>{m}</id>" for m in mitre) + "</mitre>")
    lines.append("  </rule>")
    return "\n".join(lines)


JSON = "<decoded_as>json</decoded_as>"
FALCO = [f("rule", "^PFA process execution$")]
R = []

R.append(rule(100101, 8, "PFA cloud-01: console login without MFA", ["T1078.004"],
    ct("signin.amazonaws.com", ["ConsoleLogin"]) + [f("aws.responseElements.ConsoleLogin", "^Success$"), f("aws.additionalEventData.MFAUsed", "^No$")]))
R.append(rule(100102, 12, "PFA cloud-02: root account activity ($(aws.eventName))", ["T1078.004"],
    ct() + [f("aws.userIdentity.type", "^Root$"), f("aws.eventType", "^AwsServiceEvent$", True)]))
R.append(rule(100103, 14, "PFA cloud-03: CloudTrail tampering ($(aws.eventName))", ["T1562.008"],
    ct("cloudtrail.amazonaws.com", ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"])))
R.append(rule(100104, 8, "PFA cloud-04: access key created", ["T1098.001"],
    ct("iam.amazonaws.com", ["CreateAccessKey"])))
R.append(rule(100105, 8, "PFA cloud-05: IAM user created", ["T1136.003"],
    ct("iam.amazonaws.com", ["CreateUser"])))
R.append(rule(100106, 12, "PFA cloud-06: administrator policy attached", ["T1098.003"],
    ct("iam.amazonaws.com", ["AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy", "PutUserPolicy", "PutRolePolicy"])
    + [f("aws.requestParameters.policyArn", ":policy/(AdministratorAccess|PowerUserAccess)$")]))
R.append(rule(100107, 12, "PFA cloud-07: bucket policy or public access block changed ($(aws.eventName))", ["T1530"],
    ct("s3.amazonaws.com", ["PutBucketPolicy", "PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock"])))
R.append(rule(100207, 12, "PFA cloud-07: bucket ACL grants AllUsers", ["T1530"],
    ct("s3.amazonaws.com", ["PutBucketAcl"]) + ["    <match>AllUsers</match>"]))
R.append(rule(100108, 8, "PFA cloud-08: S3 object read from outside private ranges ($(aws.sourceIPAddress))", ["T1530"],
    ct("s3.amazonaws.com", ["GetObject"]) + [f("aws.userIdentity.type", "^(IAMUser|AssumedRole)$"),
    f("aws.sourceIPAddress", r"^(10\.|192\.168\.|172\.16\.)", True)]))
R.append(rule(100208, 12, "PFA cloud-08: anonymous S3 object read from $(aws.sourceIPAddress)", ["T1530"],
    ct("s3.amazonaws.com", ["GetObject"]) + [f("aws.userIdentity.accountId", "^anonymous$"),
    f("aws.sourceIPAddress", r"^(10\.|192\.168\.|172\.16\.)", True)]))
R.append(rule(100109, 8, "PFA cloud-09: IAM enumeration ($(aws.eventName))", ["T1087.004"],
    ct("iam.amazonaws.com", ["GetAccountAuthorizationDetails", "ListUsers", "ListRoles", "ListAccessKeys", "ListAttachedUserPolicies"])))
R.append(rule(100110, 5, "PFA cloud-10: infrastructure discovery ($(aws.eventName))", ["T1580"],
    ct("ec2.amazonaws.com", ["DescribeInstances", "DescribeSecurityGroups", "DescribeSubnets", "DescribeVpcs", "DescribeRegions"])
    + [f("aws.userIdentity.arn", "(role/lab-admin|assumed-role/AWSServiceRole)", True)]))
R.append(rule(100111, 7, "PFA cloud-11: activity in unused region $(aws.awsRegion)", ["T1535"],
    ct() + [f("aws.awsRegion", "^eu-north-1$", True),
    f("aws.eventSource", r"^(iam|sts|cloudfront|signin|budgets|notifications)\.amazonaws\.com$", True)]))
R.append(rule(100112, 12, "PFA cloud-12: expensive instance type requested ($(aws.requestParameters.instanceType))", ["T1496"],
    ct("ec2.amazonaws.com", ["RunInstances"]) + [f("aws.requestParameters.instanceType", r"^(p2\.|p3\.|p4d\.|g4dn\.|g5\.|c5\.18xlarge|c5\.24xlarge|x1e\.)")]))
R.append(rule(100113, 13, "PFA cloud-13: lab-web role credentials used from $(aws.sourceIPAddress)", ["T1552.005", "T1078.004"],
    ct() + [f("aws.userIdentity.type", "^AssumedRole$"), f("aws.userIdentity.arn", "lab-web-role"),
    f("aws.sourceIPAddress", "^(" + re.escape(WEB_IP) + r"$|10\.42\.)", True),
    f("aws.eventType", "^AwsServiceEvent$", True)]))
R.append(rule(100114, 12, "PFA cloud-14: security group opened to 0.0.0.0/0", ["T1562.007"],
    ct("ec2.amazonaws.com", ["AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"]) + ["    <match>0.0.0.0/0</match>"]))
R.append(rule(100115, 14, "PFA cloud-15: GuardDuty detector deletion", ["T1562.001"],
    ct("guardduty.amazonaws.com", ["DeleteDetector"])))
R.append(rule(100215, 14, "PFA cloud-15: GuardDuty disabled ($(aws.eventName))", ["T1562.001"],
    ct("guardduty.amazonaws.com", ["UpdateDetector", "StopMonitoringMembers", "DisassociateFromMasterAccount"])
    + [f("aws.requestParameters.enable", "^false$")]))
# host-16: tag each failed SSH login, then correlate by source IP.
R.append(rule(100216, 5, "PFA host-16: SSH authentication failure", ["T1110.001"], [], "<if_sid>5710,5716,5760</if_sid>"))
R.append(rule(100116, 12, "PFA host-16: SSH brute force from $(srcip)", ["T1110.001"],
    ["    <same_source_ip />"], "<if_matched_sid>100216</if_matched_sid>", ' frequency="8" timeframe="300"'))
R.append(rule(100117, 12, "PFA host-17: cryptominer binary $(output_fields.proc.exepath)", ["T1496"],
    FALCO + [f("output_fields.proc.exepath", "/(xmrig|minerd|cpuminer)$")], JSON))
R.append(rule(100217, 12, "PFA host-17: cryptominer arguments", ["T1496"],
    FALCO + [f("output_fields.proc.cmdline", r"stratum\+(tcp|ssl)://|--donate-level")], JSON))
R.append(rule(100118, 8, "PFA container-18: shell started in container $(output_fields.container.id)", ["T1609"],
    FALCO + [f("output_fields.container.id", "^host$", True), f("output_fields.proc.exepath", "/(sh|bash|dash)$"),
    f("output_fields.proc.pname", "^(runc|containerd-shim.*|runc:.*)$")], JSON))
R.append(rule(100119, 14, "PFA container-19: nsenter into host namespaces", ["T1611"],
    FALCO + [f("output_fields.proc.exepath", "/nsenter$"), f("output_fields.proc.cmdline", r"(--target[ =]1\b|-t ?1\b|--all)")], JSON))

print('<!-- Generated by gen_rules.py from rules/sigma. Do not edit by hand. -->')
print('<group name="pfa,">')
print("\n\n".join(R))
print("</group>")
