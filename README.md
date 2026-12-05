# Plateforme de supervision et de détection des menaces dans le Cloud

| | |
|---|---|
| **École** | EMSI Rabat |
| **Classe** | 5IIR - CIIR, groupe 3 |
| **Module** | Sécurité en Cloud |
| **Binôme** | Mohammed AYYADI, Soufiane LAHFIA |
| **Encadrant** | Pr. JAADOUNI Hatim |
| **Année universitaire** | 2026-2027 |

## Présentation

Plateforme déployée sur AWS (eu-north-1) qui collecte les journaux Cloud, hôtes et conteneurs, détecte les menaces avec Wazuh et Falco, et automatise la réponse à une clé d'accès compromise avec Shuffle.

## Résultats (5 décembre 2026)

| Indicateur | Valeur |
|---|---|
| Règles Sigma | 19, associées à MITRE ATT&CK |
| Tests des règles Wazuh | 24 / 24 |
| Campagne 1 | 13 / 13 scénarios, 17 / 17 règles attendues |
| Délai hôtes et conteneurs | 1 à 5 s |
| Délai CloudTrail | 43 à 351 s |
| Faux positifs | 11 / 41 alertes sur 16 min ; après ajustement, 1 des 11 reste en alerte |
| Réponse de bout en bout | clé désactivée environ 353 s après le début du scénario |

## Architecture

```mermaid
flowchart LR
  WEB[lab-web : Falco + agent] --> W[Wazuh]
  K8S[lab-k8s : k3s, Falco + agent] --> W
  CT[CloudTrail vers S3] --> W
  W -- webhook, tunnel SSH --> S[Shuffle]
  S --> R[Service de réponse] -- désactive la clé --> IAM[AWS IAM]
```

## Structure du dépôt

| Dossier | Contenu |
|---|---|
| `docs/` | Cahier des charges, décisions, planning, architecture |
| `infra/terraform/` | Infrastructure AWS |
| `infra/ansible/` | Configuration des hôtes (Falco, agent Wazuh) |
| `platform/wazuh/` | Générateur de règles, règles XML, tests |
| `rules/sigma/` | Règles de détection |
| `playbooks/` | 3 procédures (PB-01 automatisée), scripts, flux Shuffle |
| `attacks/` | Scénarios et script de simulation |
| `reports/` | Résultats, rapport de tests, rapport final |

## Rapport

- LaTeX : `reports/latex/rapport.tex`. Placer les captures dans `reports/latex/figures/` ; un cadre s'affiche tant qu'une image manque.
- Compilation (deux passes) : `pdflatex rapport.tex`, ou import du dossier `reports/latex` dans Overleaf.
- Rapport de tests d'attaque : `reports/attack-test-report.md`.

Noms des captures attendues : `infrastructure-ec2`, `agents-wazuh`, `dashboard-pfa`, `mitre-attack`, `alerte-evasion`, `alerte-anonyme`, `shuffle-workflow`, `shuffle-execution` (format `.png`).

## Déploiement

Prérequis : compte AWS de laboratoire, AWS CLI, Terraform, Ansible (WSL), Docker, Python 3 avec `boto3`.

1. Copier `infra/terraform/terraform.tfvars.example` en `terraform.tfvars` et le remplir, puis `terraform init` et `terraform apply`.
2. Installer Wazuh (installateur officiel tout-en-un) sur l'instance `lab-wazuh`.
3. Copier `infra/ansible/inventory.ini.example` en `inventory.ini`, puis `ansible-playbook -i inventory.ini site.yml -e wazuh_manager=<ip_privee>`.
4. Activer le module `aws-s3` et installer les règles : voir `platform/README.md`.
5. Démarrer Shuffle, puis `playbooks/scripts/start_responder.sh`, `playbooks/scripts/start_tunnel.sh <ip_manager>` et `playbooks/shuffle/setup_workflow.py` (secrets attendus dans `~/pfa-secrets`).
6. Lancer les scénarios : voir `attacks/scenarios.md`.

Après un redéploiement, mettre à jour les adresses et noms propres à la session : l'IP publique de `lab-web` (`gen_rules.py`, règle Sigma 13, `start_responder.sh`), l'IP du manager (`start_tunnel.sh`) et le nom du compartiment de journaux.

## Destruction

```
terraform -chdir=infra/terraform destroy
```

## Règles de sécurité

- Les attaques visent uniquement notre propre laboratoire.
- L'infrastructure est volontairement vulnérable : ne jamais la déployer à côté de données réelles.
- Aucun secret dans Git (`terraform.tfvars`, état Terraform, clés et mots de passe sont exclus).
- Détruire les ressources après usage et surveiller le budget.

## Limites connues

PB-02 et PB-03 ne sont pas automatisées. GuardDuty est interdit par la politique de l'organisation. Base de données, TheHive, MISP, OTX, Suricata, Zeek, Prometheus et Grafana ne sont pas déployés.
