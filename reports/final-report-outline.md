# Conception d'une plateforme de supervision et de détection des menaces dans le Cloud

**Projet de Fin d'Année (5e année) — Ingénierie Cybersécurité et Réseaux (CIR)**
**EMSI Rabat — 5IIR CIIR 3 — Module : Sécurité en Cloud**
**Réalisé par :** Mohammed AYYADI et Soufiane LAHFIA
**Encadré par :** Pr. JAADOUNI Hatim
**Année universitaire :** 2026-2027

---

## Remerciements

Nous remercions le Pr. JAADOUNI Hatim pour son encadrement, ainsi que l'équipe pédagogique de l'EMSI Rabat.

## Résumé

La migration vers le Cloud élargit la surface d'attaque des organisations. Ce projet conçoit et déploie, sur AWS, une plateforme de supervision fondée sur Wazuh et Falco. Elle collecte les journaux CloudTrail et les événements système et conteneurs, applique 19 règles de détection au format Sigma associées à MITRE ATT&CK, et automatise la réponse à un scénario de compromission de clé d'accès avec Shuffle. Lors de la première campagne, les 13 scénarios d'attaque et les 17 règles attendues ont été détectés. La chaîne complète a ensuite désactivé automatiquement une clé d'accès créée par l'attaquant, environ six minutes après sa création.

## Abstract

This project designs and deploys a cloud threat detection platform on AWS using Wazuh and Falco, with 19 Sigma rules mapped to MITRE ATT&CK and a Shuffle response workflow. In the first campaign, all 13 attack scenarios and all 17 expected rules were detected. In an end-to-end test, an attacker-created access key was automatically disabled about six minutes after its creation.

## Table des matières

1. Introduction
2. État de l'art
3. Cahier des charges
4. Architecture
5. Réalisation
6. Simulation d'attaques et résultats
7. Réponse aux incidents
8. Limites et perspectives
9. Conclusion
10. Annexes

---

## 1. Introduction

### 1.1 Contexte

Les entreprises déplacent leurs applications vers le Cloud. De nouveaux risques apparaissent : comptes IAM compromis, stockage exposé publiquement, clés d'API divulguées, conteneurs vulnérables, minage de cryptomonnaie et exfiltration de données. Les défenses périmétriques classiques ne suffisent plus dans un environnement dynamique et éphémère.

### 1.2 Problématique

Comment concevoir et déployer une plateforme capable de superviser une infrastructure Cloud, de détecter les menaces en quasi temps réel et de faciliter la réponse aux incidents ?

### 1.3 Objectifs

- Comprendre les modèles de menaces propres au Cloud.
- Concevoir l'architecture de collecte, d'analyse, d'alerte et de visualisation.
- Déployer par le code une infrastructure cible volontairement vulnérable.
- Écrire des règles de détection, simuler des attaques et mesurer la détection.
- Automatiser une partie de la réponse.

## 2. État de l'art

### 2.1 Responsabilité partagée

Dans le modèle IaaS, le fournisseur sécurise l'infrastructure physique, la virtualisation et ses services de base. Le client reste responsable des identités, des configurations, des systèmes invités, des applications et des données. La plupart des scénarios étudiés ici relèvent de la responsabilité du client.

### 2.2 Menaces principales

| Menace | Exemple dans le laboratoire |
|---|---|
| Identités compromises | Clé d'accès d'un utilisateur trop privilégié |
| Mauvaise configuration du stockage | Compartiment S3 lisible publiquement |
| Vol d'identifiants d'instance | Service de métadonnées en version 1 (IMDSv1) |
| Évasion de conteneur | Pod privilégié partageant l'espace de processus de l'hôte |
| Détournement de ressources | Mineur de cryptomonnaie, instances GPU |
| Neutralisation de la défense | Arrêt de CloudTrail |

Les références de cadrage sont le *Top Threats* de la Cloud Security Alliance et le *Cloud-Native Application Security Top 10* de l'OWASP.

### 2.3 Familles d'outils

| Sigle | Rôle |
|---|---|
| SIEM | Centralise et corrèle les journaux, produit des alertes |
| XDR | Étend détection et réponse à plusieurs couches (postes, réseau, Cloud) |
| CSPM | Contrôle la conformité des configurations Cloud |
| CWPP | Protège les charges de travail (machines, conteneurs) |
| SOAR | Orchestre et automatise la réponse |

### 2.4 Cadres utilisés

- **MITRE ATT&CK** (matrice Cloud et conteneurs) pour décrire les techniques.
- **Sigma** pour écrire des règles indépendantes du SIEM.
- **NIST SP 800-61** pour la réponse à incident, **SP 800-92** pour la gestion des journaux et **SP 800-144** pour la sécurité du Cloud public.

## 3. Cahier des charges

**Dans le périmètre :** un réseau virtuel, des machines, un cluster Kubernetes léger, du stockage objet, des identités IAM, un SIEM, au moins 15 règles, au moins 3 procédures de réponse, des attaques sur le laboratoire uniquement.

**Hors périmètre :** systèmes de production ou tiers, multi-cloud, apprentissage automatique.

**Contraintes :** compte AWS en offre gratuite à crédits, politique de contrôle de services (SCP) d'une organisation, budget limité avec alerte mensuelle de 20 USD.

## 4. Architecture

### 4.1 Vue d'ensemble

```mermaid
flowchart LR
  subgraph AWS["AWS eu-north-1 — VPC 10.42.0.0/16"]
    WEB["lab-web<br/>Falco + agent Wazuh"]
    K8S["lab-k8s (k3s)<br/>Falco + agent Wazuh"]
    SIEM["lab-wazuh<br/>manager, indexer, dashboard"]
    CT["CloudTrail"] --> S3T[("S3 journaux")]
    DATA[("S3 données<br/>lecture publique")]
    FLOW["VPC Flow Logs"] --> CW["CloudWatch"]
  end
  subgraph PC["Poste de travail"]
    SH["Shuffle (Docker)"] --> R["Service de réponse local"]
  end
  WEB -->|1514/tcp| SIEM
  K8S -->|1514/tcp| SIEM
  S3T -->|module aws-s3| SIEM
  DATA -.->|événements de données| CT
  SIEM -->|webhook via tunnel SSH inverse| SH
  R -->|désactivation de clé| IAM["AWS IAM"]
```

### 4.2 Chaîne de détection et de réponse

```mermaid
sequenceDiagram
  participant A as Attaquant (simulé)
  participant C as CloudTrail / S3
  participant W as Wazuh
  participant S as Shuffle
  participant R as Service de réponse
  A->>C: CreateAccessKey (lab-dev-user)
  C->>W: fichier de journaux (quelques minutes)
  W->>S: alerte 100104 (webhook)
  S->>R: enrichissement
  S->>R: ticket et notification
  S->>R: confinement
  R->>C: UpdateAccessKey (Inactive)
```

### 4.3 Choix techniques

| Domaine | Choix | Justification |
|---|---|---|
| Cloud | AWS, eu-north-1 | Journaux natifs riches. La SCP bloquait les appels EC2 de description en us-east-1 |
| SIEM | Wazuh 4.14.11 | Pile intégrée, module AWS, association ATT&CK |
| Capteur processus et conteneurs | Falco (eBPF) | Visibilité sur les exécutions dans l'hôte et les conteneurs |
| Infrastructure par le code | Terraform, Ansible | Reproductibilité |
| Règles | Sigma, puis XML Wazuh | Portabilité et traçabilité |
| SOAR | Shuffle (local) | Léger comparé à TheHive et Cortex |

### 4.4 Écarts par rapport au sujet

- GuardDuty est interdit par la SCP : il n'est pas déployé.
- Kubernetes est un k3s à un nœud, et non EKS (coût).
- Aucune base de données n'a été déployée.
- Les VPC Flow Logs sont collectés dans CloudWatch mais non analysés par Wazuh.
- TheHive, Cortex, MISP, OTX, Suricata, Zeek, Prometheus, Grafana et l'apprentissage automatique ne sont pas déployés. L'enrichissement AbuseIPDB est prévu mais inactif faute de clé d'API.
- Les attaques utilisent l'API AWS, SSH, kubectl et Hydra à la place de Stratus Red Team, afin de viser les ressources surveillées.

## 5. Réalisation

### 5.1 Infrastructure par le code

Terraform crée le réseau, trois instances (web en t3.micro, k3s en t3.small, Wazuh en m7i-flex.large), les rôles IAM, deux compartiments S3, CloudTrail multi-région avec validation des fichiers et événements de données S3, les VPC Flow Logs et un budget. Ansible installe Falco et l'agent Wazuh.

**Faiblesses volontaires :** compartiment lisible publiquement, IMDSv1 sur le serveur web, rôle et utilisateur trop privilégiés, authentification SSH par mot de passe.

**Garde-fous :** accès d'administration limité à une adresse IP, interdiction explicite faite à l'utilisateur vulnérable d'agir sur les instances étrangères au projet, secrets conservés hors du dépôt.

### 5.2 Plateforme

Les agents transmettent les journaux d'authentification et les alertes Falco. Le module `aws-s3` lit les journaux CloudTrail toutes les minutes avec un rôle limité à la lecture du compartiment de journaux.

### 5.3 Règles de détection

Il n'existe pas de convertisseur Sigma officiel vers Wazuh. La correspondance est donc écrite explicitement dans `platform/wazuh/gen_rules.py`, puis vérifiée avec `wazuh-logtest` : **24 cas sur 24 réussis**, dont des cas négatifs. Les règles Sigma restent la description de référence ; les seuils de corrélation (force brute SSH : 8 échecs en 300 secondes) sont définis dans Wazuh.

| N° | Règle | Technique ATT&CK | ID Wazuh | Validation |
|---|---|---|---|---|
| 01 | Connexion console sans MFA | T1078.004 | 100101 | Synthétique |
| 02 | Activité du compte racine | T1078.004 | 100102 | Synthétique |
| 03 | Altération de CloudTrail | T1562.008 | 100103 | Réelle |
| 04 | Création d'une clé d'accès | T1098.001 | 100104 | Réelle |
| 05 | Création d'un utilisateur IAM | T1136.003 | 100105 | Réelle |
| 06 | Attachement d'une politique administrateur | T1098.003 | 100106 | Réelle |
| 07 | Exposition d'un compartiment S3 | T1530 | 100107, 100207 | Réelle (100107) |
| 08 | Lecture d'objets depuis l'extérieur | T1530 | 100108, 100208 | Réelle |
| 09 | Énumération IAM | T1087.004 | 100109 | Réelle |
| 10 | Découverte de l'infrastructure | T1580 | 100110 | Réelle |
| 11 | Activité dans une région inutilisée | T1535 | 100111 | Réelle (appel à blanc) |
| 12 | Demande d'instance GPU | T1496 | 100112 | Réelle (appel à blanc) |
| 13 | Identifiants d'instance utilisés à l'extérieur | T1552.005 | 100113 | Réelle |
| 14 | Groupe de sécurité ouvert à Internet | T1562.007 | 100114 | Réelle |
| 15 | Suppression ou désactivation de GuardDuty | T1562.001 | 100115, 100215 | Tentative refusée par la SCP |
| 16 | Force brute SSH | T1110.001 | 100116 | Réelle |
| 17 | Processus de minage | T1496 | 100117, 100217 | Réelle (marqueur inoffensif) |
| 18 | Shell dans un conteneur | T1609 | 100118 | Réelle |
| 19 | Évasion de conteneur par nsenter | T1611 | 100119 | Réelle |

Au total, **17 des 19 règles** ont été déclenchées par une activité réelle dans le laboratoire.

## 6. Simulation d'attaques et résultats

### 6.1 Méthode

Chaque scénario est horodaté par `attacks/run_scenario.py`. Le délai de détection est l'écart entre le début du scénario et l'alerte Wazuh, corrigé du décalage d'horloge du poste (20 s, précision d'environ une à deux secondes). Les objets temporaires sont supprimés après chaque scénario. Campagne du 5 décembre 2026.

### 6.2 Résultats de la première campagne

| ID | Scénario | Règles attendues | Détecté | Délai (s) |
|---|---|---|---|---|
| S1 | Arrêt de CloudTrail | 100103 | Oui | 219 |
| S2 | Utilisateur administrateur clandestin | 100104, 100105, 100106 | Oui (3/3) | 314 |
| S3 | Vol d'identifiants d'instance | 100113 | Oui | 173 |
| S4 | Exposition et lecture de compartiment | 100107, 100108 | Oui (2/2), lecture anonyme manquée | 163 / 344 |
| S5 | Force brute SSH (Hydra, 20 essais) | 100116 | Oui | 5 |
| S6 | Mineur (marqueur) | 100117 | Oui | 1 |
| S7 | Shell dans un conteneur | 100118 | Oui | 5 |
| S8 | Évasion de conteneur | 100119 | Oui | 2 |
| S9 | Énumération | 100109, 100110 | Oui (2/2) | 216 / 95 |
| S10 | Ouverture d'un groupe de sécurité | 100114 | Oui | 68 |
| S11 | Région inutilisée | 100111 | Oui | 351 |
| S12 | Instance GPU | 100112 | Oui | 43 |
| S13 | Suppression de GuardDuty | 100115 | Oui | 334 |

**Synthèse :** 13/13 scénarios et 17/17 règles attendues détectés. Pour les sources hôte et conteneur (S5 à S8), le délai va de 1 à 5 s. Pour les sources CloudTrail, il va de 43 à 351 s, car il dépend de la livraison des fichiers par AWS. Trois scénarios (S2, S11, S13), ainsi que la seconde règle de S4, dépassent 5 minutes.

Ces taux portent sur des scénarios connus à l'avance, pour lesquels les règles ont été écrites. Ils ne préjugent pas de la détection d'attaques inconnues.

### 6.3 Faux positifs et ajustements

Sur la fenêtre de la première campagne (14:58 à 15:14 UTC, soit 16 minutes), 41 alertes ont été produites par les règles du projet (hors alertes intermédiaires d'échec SSH), dont **11 sans lien avec une attaque (27 %)** :

| Nombre | Règle | Origine | Ajustement |
|---|---|---|---|
| 9 | 100111 | Interrogation des notifications par la console AWS | Service exclu |
| 1 | 100110 | Rôle de service AWS Resource Explorer | Rôles de service AWS exclus |
| 1 | 100109 | Inventaire légitime par l'administrateur | Conservée |

Le rejeu de ces 11 événements sur les règles ajustées n'en laisse qu'**un**. Cette mesure ne remplace pas une observation de 24 heures sur une activité normale, qui reste à faire.

### 6.4 Itération « purple team » : lecture anonyme

S4 a montré qu'une lecture anonyme du compartiment public (HTTP 200) était journalisée par CloudTrail mais ignorée par la règle 08, limitée aux utilisateurs et rôles IAM. La règle a été étendue (100208). Le rejeu de S4 l'a confirmé : la lecture anonyme a déclenché la règle 100208, environ 348 s après le début du scénario.

## 7. Réponse aux incidents

### 7.1 Procédures

Trois procédures suivent le cycle NIST SP 800-61 : clé d'accès compromise, compartiment exposé, minage sur une charge de travail. Seule la première est automatisée ; les deux autres sont des procédures manuelles rédigées.

### 7.2 Automatisation de la procédure 1

Wazuh transmet l'alerte 100104 à Shuffle par un tunnel SSH inverse. Le flux enrichit l'alerte, ouvre un ticket, puis désactive la clé uniquement si elle appartient à `lab-dev-user`. Les identifiants AWS ne sont pas stockés dans Shuffle.

Un test avec une alerte synthétique visant un autre utilisateur a confirmé que le ticket est créé et que le confinement est refusé.

### 7.3 Test de bout en bout

Scénario S14 : un « attaquant » ajoute une clé d'accès à `lab-dev-user`. Résultat réel du 5 décembre 2026 (heures UTC des serveurs) :

| Étape | Heure | Temps écoulé depuis le début |
|---|---|---|
| Création de la clé (CloudTrail) | 15:27:25 | environ 2 s |
| Alerte Wazuh 100104 | 15:32:55 | 332 s |
| Ticket et notification | environ 15:33:08 | environ 345 s |
| Clé désactivée | environ 15:33:16 | environ 353 s |

La réponse automatique prend environ 21 s après l'alerte. L'essentiel du délai vient de la livraison des journaux CloudTrail.

## 8. Limites et perspectives

- La détection Cloud dépend du délai de CloudTrail. EventBridge permettrait de le réduire.
- Observation des faux positifs trop courte.
- Chaque événement ne déclenche qu'une règle dans Wazuh : la plus prioritaire masque les autres.
- La règle 08 alerte à chaque lecture externe ; un seuil volumétrique reste à ajouter.
- La règle 13 contient l'adresse publique du serveur web : elle doit être régénérée après un redéploiement.
- Un redémarrage du manager pendant le traitement d'un fichier CloudTrail peut perdre des événements.
- Le tunnel et Shuffle dépendent du poste de travail.
- Perspectives : GuardDuty si autorisé, analyse des Flow Logs, MISP et OTX, TheHive, détection d'anomalies, état Terraform distant.

## 9. Conclusion

La plateforme couvre la chaîne collecte, détection, alerte et réponse sur une infrastructure AWS déployée par le code. Les détections au niveau hôte sont quasi immédiates, tandis que les détections Cloud prennent de quelques dizaines de secondes à environ six minutes. La campagne a aussi montré l'intérêt de tester les règles par l'attaque : elle a révélé un angle mort sur les lectures anonymes et des sources de bruit, corrigés ensuite.

## 10. Annexes

### A. Arborescence

```
infra/terraform/     main.tf, manager.tf, variables.tf, outputs.tf, versions.tf
infra/ansible/       site.yml, files/pfa_falco_rules.yaml
rules/sigma/         19 règles
platform/wazuh/      gen_rules.py, pfa_rules.xml, test_rules.py, logtest-results.txt
playbooks/           3 procédures, scripts/, shuffle/
attacks/             run_scenario.py, scenarios.md
reports/             résultats et rapports
```

### B. Glossaire

| Terme | Définition |
|---|---|
| CloudTrail | Journal des appels d'API d'un compte AWS |
| IMDS | Service de métadonnées d'une instance EC2 |
| SCP | Politique de contrôle de services d'une organisation AWS |
| MFA | Authentification multifacteur |

### C. Références

Documentation officielle Wazuh, Falco et AWS ; MITRE ATT&CK (attack.mitre.org) ; dépôt SigmaHQ ; NIST SP 800-61, 800-92 et 800-144 ; CIS Benchmarks ; Cloud Security Alliance, *Top Threats to Cloud Computing*.
