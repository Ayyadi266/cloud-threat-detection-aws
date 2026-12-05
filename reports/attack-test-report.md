# Rapport de tests d'attaque

Campagnes du 5 décembre 2026, laboratoire AWS eu-north-1. Généré par `build_report.py` à partir de `attack-results*.json`.

## Synthèse (campagne 1)

| Indicateur | Valeur |
|---|---|
| Scénarios exécutés | 13 |
| Scénarios détectés | 13 / 13 |
| Règles attendues déclenchées | 17 / 17 |
| Délai médian de première alerte | 95 s |
| Délai maximal de première alerte | 351 s |
| Alertes sans lien avec une attaque | 11 / 41 (27 %), fenêtre de 16 min |
| Après ajustement (rejeu des 11 événements) | 1 / 11 encore en alerte |

Le délai est mesuré depuis le début du scénario, corrigé d'un décalage d'horloge de 20 s (précision d'environ 1 à 2 s). Le délai pipeline est l'écart entre l'heure de l'événement CloudTrail et l'alerte.

## Campagne 1

| ID | Scénario | ATT&CK | Début (UTC, corrigé) | Règle | Alerte (UTC, serveur) | Délai (s) | Délai pipeline (s) |
|---|---|---|---|---|---|---|---|
| S1 | Arrêt de CloudTrail | T1562.008 | 15:05:09 | 100103 | 15:08:48 | 219 | 217 |
| S2 | Utilisateur administrateur clandestin | T1136.003, T1098.003 | 15:05:35 | 100104 | 15:10:48 | 314 | 308 |
| S2 | Utilisateur administrateur clandestin | T1136.003, T1098.003 | 15:05:35 | 100105 | 15:10:48 | 314 | 313 |
| S2 | Utilisateur administrateur clandestin | T1136.003, T1098.003 | 15:05:35 | 100106 | 15:10:48 | 314 | 311 |
| S3 | Vol d'identifiants d'instance | T1552.005 | 15:05:55 | 100113 | 15:08:48 | 173 | 169 |
| S4 | Exposition et lecture de compartiment | T1530 | 15:06:05 | 100107 | 15:08:48 | 163 | 157 |
| S4 | Exposition et lecture de compartiment | T1530 | 15:06:05 | 100108 | 15:11:48 | 344 | 335 |
| S5 | Force brute SSH | T1110.001 | 15:06:21 | 100116 | 15:06:25 | 5 | - |
| S6 | Mineur (marqueur) | T1496 | 15:06:49 | 100117 | 15:06:49 | 1 | - |
| S7 | Shell dans un conteneur | T1609 | 15:06:57 | 100118 | 15:07:01 | 5 | - |
| S8 | Évasion de conteneur | T1611 | 15:07:06 | 100119 | 15:07:07 | 2 | - |
| S9 | Énumération IAM et infrastructure | T1087.004, T1580 | 15:07:13 | 100109 | 15:10:48 | 216 | 198 |
| S9 | Énumération IAM et infrastructure | T1087.004, T1580 | 15:07:13 | 100110 | 15:08:48 | 95 | 75 |
| S10 | Groupe de sécurité ouvert | T1562.007 | 15:07:40 | 100114 | 15:08:48 | 68 | 61 |
| S11 | Région inutilisée | T1535 | 15:07:57 | 100111 | 15:13:47 | 351 | 349 |
| S12 | Demande d'instance GPU | T1496 | 15:08:05 | 100112 | 15:08:48 | 43 | 40 |
| S13 | Suppression de GuardDuty | T1562.001 | 15:08:14 | 100115 | 15:13:47 | 334 | 330 |

## Campagne 2 : rejeu après ajustement et réponse de bout en bout

| ID | Scénario | ATT&CK | Début (UTC, corrigé) | Règle | Alerte (UTC, serveur) | Délai (s) | Délai pipeline (s) |
|---|---|---|---|---|---|---|---|
| S4 | Exposition et lecture de compartiment | T1530 | 15:27:07 | 100107 | 15:32:55 | 348 | 341 |
| S4 | Exposition et lecture de compartiment | T1530 | 15:27:07 | 100108 | 15:32:55 | 348 | 339 |
| S14 | Réponse de bout en bout | T1098.001 | 15:27:23 | 100104 | 15:32:55 | 332 | 330 |

- **Lecture anonyme (S4) :** non détectée en campagne 1, détectée en campagne 2 par la règle 100208 (événement 15:27:17, alerte 15:32:55 UTC).
- **Réponse (S14) :** alerte après 332 s, clé désactivée par Shuffle environ 353 s après le début, soit environ 21 s après l'alerte.

## Notes sur les scénarios

- **S1** : arrêt avec la clé de l'utilisateur du laboratoire, journalisation relancée après 15 s.
- **S2** : utilisateur administrateur et clé temporaires, créés puis supprimés.
- **S3** : identifiants du rôle lus via IMDSv1 puis utilisés hors d'AWS (ListBuckets).
- **S4** : politique publique réécrite, objet fictif lu avec la clé de test puis anonymement (HTTP 200).
- **S5** : Hydra, 20 essais sur le serveur web du laboratoire.
- **S6** : copie inoffensive de `sleep` nommée `xmrig` sur lab-web.
- **S7** : `kubectl exec` d'un shell dans un pod non privilégié.
- **S8** : `nsenter` depuis un pod privilégié, nom de l'hôte obtenu.
- **S9** : extraction des autorisations IAM et découverte des instances.
- **S10** : groupe de sécurité non rattaché ouvert à 0.0.0.0/0 puis supprimé.
- **S11** : appel à blanc dans eu-west-1, aucune ressource créée.
- **S12** : g4dn.xlarge en appel à blanc, rien n'est lancé.
- **S13** : tentative DeleteDetector refusée par la SCP.
- **S14** : nouvelle clé désactivée automatiquement.

## Faux positifs

| Nombre | Règle | Origine | Traitement |
|---|---|---|---|
| 9 | 100111 | `notifications.amazonaws.com` (console AWS) | Service exclu |
| 1 | 100110 | Rôle de service AWS Resource Explorer | Rôles de service exclus |
| 1 | 100109 | `ListUsers` par l'administrateur | Conservée |

En campagne 2, 21 alertes 100109 sur `ListAccessKeys` ont été produites par le script de test lui-même, qui interrogeait l'état de la clé toutes les 10 s. La règle se comporte comme écrite, mais un seuil serait nécessaire pour un outil d'inventaire légitime.

## Limites

- Les règles ont été écrites pour des scénarios connus : le taux de détection ne mesure pas la détection d'attaques inconnues.
- Pas d'observation de 24 h sur une activité normale.
- Les règles cloud-01 et cloud-02 ne sont validées que par événements synthétiques ; cloud-15 par une tentative refusée par la SCP.
