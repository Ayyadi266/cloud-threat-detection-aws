# Playbook 03: Cryptominer or unauthorized compute

**Trigger rules:** cloud-12 (expensive instance launched), host-17 (miner process), container-18 (shell in container, follow-up), container-19 (escape attempt)
**MITRE:** T1496 (Resource Hijacking), T1609 (Container Administration Command), T1611 (Escape to Host)
**NIST SP 800-61 phases:** preparation, detection, containment, eradication, recovery, lessons learned

## 1. Preparation
- Hosts `lab-web` and `lab-k8s` have the Wazuh agent and, for `lab-k8s`, Falco.
- Budget alert is active (Terraform `aws_budgets_budget`), so cost anomalies are visible.

## 2. Detection
- host-17 (miner process) or cloud-12 (expensive instance) fires.
- Enrichment: the instance ID or host name, CPU usage from CloudWatch, and whether the process runs as root.

## 3. Triage
| Question | If yes | If no |
|---|---|---|
| Miner process confirmed (known binary or stratum string)? | Critical | Investigate further |
| Shell inside a container (container-18) right before the miner? | Attacker entry through the container runtime | Likely a host compromise |
| nsenter escape seen (container-19)? | Critical, host is compromised | Keep at high |

## 4. Containment
1. Isolate the host: change its security group to deny all inbound and outbound traffic except the analyst IP.
2. Kill the miner process if the host must stay up for evidence: `kill -9 <pid>` after saving the process list.
3. For a cloud instance that must be stopped: `aws ec2 stop-instances --instance-ids <id>` (do not terminate, to keep the disk for analysis).

## 5. Eradication
- Find the persistence method: cron jobs, systemd units, and the image used by the container.
- Remove the malicious pod or container and rebuild the workload from the Terraform or Ansible code.
- Rotate credentials that the host could read (its instance role, any tokens in environment variables).

## 6. Recovery
- Reapply the host configuration with Ansible (`site.yml`) on a clean instance.
- Confirm Falco and the Wazuh agent are reporting, and that host-17 no longer fires.

## 7. Lessons learned
- Why was the instance type allowed? Recommend a service quota or an allow list.
- Record the attack in the test report for scenario "cryptominer deployment".

## Automation summary (Shuffle workflow)
1. Receive alert from Wazuh
2. Query CloudWatch for CPU on the instance
3. Post to Slack with the instance ID and the proposed action
4. On analyst approval: isolate the security group, stop the instance, open ticket
