# Decision log

Each row is a technical or organizational choice. Status "Proposed" means the default we are building against until the supervisor confirms.

| ID | Topic | Decision | Alternatives | Status | Rationale |
|---|---|---|---|---|---|
| D-01 | Cloud provider | AWS, region eu-north-1 | Azure for Students, OpenStack, Proxmox | Done | An organization SCP blocked EC2 describe calls in us-east-1; eu-north-1 is permitted. |
| D-02 | SIEM / detection platform | Wazuh 4.14.11 all-in-one on m7i-flex.large | Elastic Security, OpenSearch | Done | Integrated stack, AWS module, ATT&CK mapping. |
| D-03 | Process and container sensor | Falco (modern eBPF) on both hosts | auditd, Tetragon | Done | One sensor for the host and container process rules. |
| D-04 | Network sensor | Suricata or Zeek, optional | None | Deferred | Only if Phases 2-4 finish early. |
| D-05 | Infrastructure as code | Terraform (cloud), Ansible from WSL (hosts) | CloudFormation, Pulumi | Done | Named in the brief. |
| D-06 | Rule format | Sigma, mapped to Wazuh XML by `platform/wazuh/gen_rules.py` | sigma-cli backend | Done | No official Wazuh backend, so the mapping is explicit and tested. |
| D-07 | Threat intelligence | AbuseIPDB hook in the responder, disabled without an API key | MISP, OTX | Partial | MISP and OTX not deployed. |
| D-08 | Incident response | Shuffle in local Docker, reverse SSH tunnel from the manager; ticket files | TheHive, Cortex, n8n | Done | TheHive and Cortex deferred. |
| D-09 | Notifications | Notification log and ticket file; optional Slack webhook | Telegram, e-mail | Partial | No Slack webhook was provided. |
| D-10 | Machine learning | Not in v1 | Isolation Forest, Elastic ML | Deferred | Optional in the brief. Revisit after Phase 4. |
| D-11 | Report language | French | English | Done | Chosen by the student. |
| D-12 | Team | Mohammed Ayyadi and Soufiane Lahfia (pair) | | Done | |

## Constraints found during deployment

- GuardDuty is denied by an organization service control policy. It is not deployed; only the "disable GuardDuty" rule (cloud-15) is tested, through a denied attempt.
- The AWS account is on the free plan and already held two unrelated EC2 instances. The lab has its own VPC, and the over-privileged lab user is explicitly denied actions on instances outside the project.

## Questions for the supervisor

1. Is Kubernetes (single-node k3s) sufficient for the container scenarios?
2. Is Shuffle with ticket files acceptable without TheHive?
