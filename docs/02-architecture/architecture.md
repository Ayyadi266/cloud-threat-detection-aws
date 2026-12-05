# Architecture

## Deployed architecture (eu-north-1)

```mermaid
flowchart LR
  subgraph AWS["AWS account, VPC lab 10.42.0.0/16"]
    WEB["lab-web (t3.micro)<br/>Falco + Wazuh agent"]
    K8S["lab-k8s (t3.small, k3s)<br/>Falco + Wazuh agent"]
    SIEM["lab-wazuh (m7i-flex.large)<br/>manager + indexer + dashboard"]
    CT["CloudTrail (multi-region)"] --> S3T[("S3 trail bucket")]
    DATA[("S3 data bucket, public read")]
    FLOW["VPC Flow Logs"] --> CW["CloudWatch Logs"]
  end
  subgraph PC["Student workstation"]
    SH["Shuffle (Docker)"] --> RESP["responder.py<br/>127.0.0.1:8808"]
  end
  WEB -- 1514/tcp --> SIEM
  K8S -- 1514/tcp --> SIEM
  S3T -- "aws-s3 module, 1 min" --> SIEM
  DATA -. data events .-> CT
  SIEM -- "webhook over reverse SSH tunnel" --> SH
  RESP -- "iam:UpdateAccessKey" --> AWS
```

## Deviations from the brief

- **Kubernetes:** single-node k3s on EC2, not EKS (cost).
- **Database:** not deployed (cost and time).
- **GuardDuty:** denied by an organization SCP.
- **VPC Flow Logs:** collected in CloudWatch but not ingested by Wazuh.
- **TheHive, Cortex, MISP, Suricata, Zeek, Prometheus, Grafana, machine learning:** not deployed.
- **Attack tooling:** direct AWS API, SSH, kubectl and Hydra simulations instead of Stratus Red Team, so that the targets are the lab resources the rules watch.

## Security of the lab itself

- SSH, HTTP and the dashboard accept only the admin IP. Agent ports accept only the VPC.
- Shuffle and the responder listen on localhost only.
- Credentials are kept outside the repository (`~/pfa-secrets`). Terraform state holds the lab user's key and is git-ignored.
- Intentional weaknesses: public-read data bucket, IMDSv1 on lab-web, over-broad role and user, SSH password authentication.
