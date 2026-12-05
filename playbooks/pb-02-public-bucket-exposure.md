# Playbook 02: Public S3 bucket exposure

**Trigger rules:** cloud-07 (bucket made public), cloud-08 (bulk object download from outside)
**MITRE:** T1530 (Data from Cloud Storage)
**NIST SP 800-61 phases:** preparation, detection, containment, eradication, recovery, lessons learned

## 1. Preparation
- Bucket `lab-data-*` is the designated exposure target (Terraform output `data_bucket`).
- Block-public-access settings are known and documented in the Terraform code.

## 2. Detection
- Alert from cloud-07 names the bucket, the changing identity, and the change type (policy, ACL, or block removed).
- Enrichment: is the bucket tagged `Purpose = lab-only`? Is the change inside the expected deployment window?

## 3. Triage
| Question | If yes | If no |
|---|---|---|
| Bucket contains sensitive data (in the lab: test data is labelled sensitive)? | Critical, contain now | Medium, contain within the hour |
| Object reads (cloud-08) from outside the VPC already seen? | Treat as data exposure, notify | Monitor |

## 4. Containment
Re-enable all four public access block settings on the bucket:

```
aws s3api put-public-access-block --bucket <bucket> --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

Then remove any public policy statement, or delete the policy entirely (`aws s3api delete-bucket-policy`) for the lab.

## 5. Eradication
- Confirm that anonymous access is blocked: request an object without credentials and expect HTTP 403.
- Review the CloudTrail events that changed the policy, and identify the principal.
- If the principal is a lab user, disable its access key (playbook 01).

## 6. Recovery
- Restore the intended bucket policy through Terraform so the drift is removed.
- Run `terraform plan` and confirm no unexpected changes remain.

## 7. Lessons learned
- Should the lab bucket have an SCP-style guard that blocks public policies? Record as a recommendation.
- Record detection delay and false positives in `reports/attack-test-report.md`.

## Automation summary (Shuffle workflow)
1. Receive cloud-07 alert
2. Check the bucket tag and expected change window
3. Apply the public access block (automatic for lab; manual approval for real accounts)
4. Post to Slack, open ticket with the CloudTrail event attached
