# Cahier des charges (draft v0.1)

Status: draft, pending supervisor validation (Pr. Jaadouni Hatim).

## 1. Problem

Organizations moving to the cloud widen their attack surface: compromised IAM accounts, public storage buckets, exposed API keys, vulnerable containers, lateral movement, cryptominers, and data exfiltration. Traditional perimeter tools do not cover dynamic, ephemeral infrastructure. Logs must be collected, correlated, and analyzed continuously.

**Research question:** How do we design and deploy a platform that monitors a cloud infrastructure, detects threats in near real-time, and supports incident response?

## 2. Objectives

1. Understand cloud threat models (shared responsibility, IAM, network, storage, containers).
2. Design a monitoring architecture covering collection, storage, analysis, alerting, and visualization.
3. Deploy a deliberately vulnerable cloud target in a controlled lab.
4. Implement detection: rules, correlation, alerts, dashboards.
5. Simulate real attacks and measure detection capability.
6. Automate response (notification, ticket, containment) for a subset of scenarios.

## 3. Scope

### In scope
- Cloud lab: VPC/network, 2-3 VMs, lightweight Kubernetes, object storage bucket, database, IAM users.
- Log sources: cloud-native logs (CloudTrail, VPC Flow Logs, GuardDuty or Azure/GCP equivalents), host agents, container runtime, application logs.
- SIEM stack for storage, indexing, detection, and dashboards.
- At least 15 detection rules, mapped to MITRE ATT&CK for Cloud.
- At least 3 incident response playbooks.
- Attack simulation on the own lab only.

### Out of scope (unless time allows)
- Production systems or third-party accounts.
- Machine learning anomaly detection (optional, valued).
- Multi-cloud deployment (one provider only).
- Full CSPM remediation (audit tools are used for detection only).

## 4. Deliverables

| # | Deliverable | Phase |
|---|---|---|
| 1 | Requirements and state of the art | 0 |
| 2 | Architecture file (diagrams, justified choices) | 0-2 |
| 3 | Infrastructure as code (Terraform, Ansible), versioned on Git | 1 |
| 4 | Working monitoring platform (collection, detection, dashboards) | 2-3 |
| 5 | At least 15 documented rules mapped to ATT&CK for Cloud | 3 |
| 6 | Attack test report (scenarios, results, detection rate, false positives) | 4 |
| 7 | At least 3 incident response playbooks | 5 |
| 8 | Final report, presentation, live demo | 6 |

## 5. Constraints

- Team of 2-3 students.
- Weekly progress meeting with the supervisor (mandatory).
- Cloud cost must stay within budget (alerts set, infrastructure destroyed after each session).
- Academic year 2026-2027.

## 6. Success criteria

- End-to-end demo works: attack, then alert, then ticket, then automatic action.
- At least 15 rules are tested against real attack traffic from the lab.
- Measured detection rate and false positive count are reported per scenario.
- Infrastructure can be rebuilt from the repository alone.
