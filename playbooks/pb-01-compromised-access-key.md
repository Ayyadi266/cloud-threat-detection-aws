# Playbook 01: Compromised AWS access key

**Trigger rules:** cloud-04 (access key created), cloud-09 (IAM enumeration), cloud-08 (bulk object download), cloud-13 (instance-role credentials used from outside AWS)
**MITRE:** T1552 (Unsecured Credentials), T1098.001 (Additional Cloud Credentials), T1087.004 (Discovery)
**NIST SP 800-61 phases:** preparation, detection, containment, eradication, recovery, lessons learned

## 1. Preparation
- Lab IAM user `lab-dev-user` exists with a known access key (Terraform output `dev_user`).
- Containment script `scripts/contain_access_key.py` is available. Dry-run is the default.
- Ticket target and notification channel are configured in Shuffle (Slack or e-mail).

## 2. Detection
- Alert arrives in Wazuh with the rule ID and the CloudTrail event.
- Enrichment in Shuffle:
  - Source IP reputation (AbuseIPDB)
  - Is the IP inside the lab VPC (`10.42.0.0/16`)? If yes, lower severity.
  - Which identity made the call, and is it expected?

## 3. Triage (decision point)
| Question | If yes | If no |
|---|---|---|
| Source IP outside the lab VPC? | Continue to containment | Check for an approved admin session |
| Key owner is a service that should not create keys? | Continue | Close as expected activity, document it |
| Recent enumeration (cloud-09) from the same key? | Raise to critical | Keep at high |

## 4. Containment
1. Disable the access key (not delete, so evidence is kept):
   `python scripts/contain_access_key.py --user lab-dev-user --key-id <AKIA...> --execute`
2. Attach an explicit deny policy to the user if other keys exist.
3. Record the time of containment in the ticket.

## 5. Eradication
- Delete the compromised key after evidence is exported.
- Rotate any secret that the key could read (for the lab: the data bucket content).
- Check CloudTrail for new users, roles, or policies created by the key (cloud-05, cloud-06).

## 6. Recovery
- Issue a new key through the normal Terraform flow.
- Confirm that the alert stops firing for the old key and that the new key works.

## 7. Lessons learned
- Did the detection fire within the target delay (5 minutes)?
- Was the key over-privileged (PowerUserAccess)? Recommend least privilege.
- Record results in `reports/attack-test-report.md`.

## Automation summary (Shuffle workflow, implemented)

1. Wazuh rule 100104 posts the alert to the Shuffle webhook.
2. `enrich`: extracts the target user and key, classifies the source IP (AbuseIPDB if a key is configured).
3. `notify`: writes a ticket in `reports/tickets/` and a notification line (Slack if a webhook is configured).
4. `contain`: runs only if the target is `lab-dev-user`; disables the new key with `contain_access_key.py`.

Containment is fully automatic for the lab user only. On a real account, add an analyst approval step.
