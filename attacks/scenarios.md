# Attack scenarios (Phase 4)

All scenarios run only against the lab account; `run_scenario.py` refuses to run otherwise and removes its temporary objects.

| ID | Scenario | MITRE | Expected Wazuh rule | Method |
|---|---|---|---|---|
| S1 | CloudTrail stopped | T1562.008 | 100103 | AWS API with the lab user key |
| S2 | IAM admin backdoor user | T1136.003, T1098.003 | 100104, 100105, 100106 | AWS API |
| S3 | Instance credential theft | T1552.005 | 100113 | IMDSv1 over SSH, credentials used externally |
| S4 | Bucket exposure and object read | T1530 | 100107, 100108, 100208 | AWS API and anonymous HTTP |
| S5 | SSH brute force | T1110.001 | 100116 | Hydra from WSL |
| S6 | Cryptominer process (harmless marker) | T1496 | 100117 | copy of `sleep` named `xmrig` |
| S7 | Shell in container | T1609 | 100118 | `kubectl exec` |
| S8 | Container escape | T1611 | 100119 | `nsenter` from a privileged lab pod |
| S9 | IAM and infrastructure enumeration | T1087.004, T1580 | 100109, 100110 | AWS API |
| S10 | Security group opened to the world | T1562.007 | 100114 | temporary unattached group |
| S11 | Activity in unused region | T1535 | 100111 | dry run in eu-west-1 |
| S12 | GPU instance request | T1496 | 100112 | dry run, nothing launched |
| S13 | GuardDuty deletion attempt | T1562.001 | 100115 | call denied by SCP, still logged |
| S14 | End-to-end response | T1098.001 | 100104 | new key on the lab user, disabled by Shuffle |

Rules cloud-01 (console login without MFA) and cloud-02 (root usage) are tested with synthetic events only: no root credentials or console session were used.
