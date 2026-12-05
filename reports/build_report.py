"""Generate attack-test-report.md (French) from the recorded run results."""
import datetime as dt
import json
import pathlib

NAMES = {"S1": "Arrêt de CloudTrail", "S2": "Utilisateur administrateur clandestin",
         "S3": "Vol d'identifiants d'instance", "S4": "Exposition et lecture de compartiment",
         "S5": "Force brute SSH", "S6": "Mineur (marqueur)", "S7": "Shell dans un conteneur",
         "S8": "Évasion de conteneur", "S9": "Énumération IAM et infrastructure",
         "S10": "Groupe de sécurité ouvert", "S11": "Région inutilisée", "S12": "Demande d'instance GPU",
         "S13": "Suppression de GuardDuty", "S14": "Réponse de bout en bout"}
NOTES = {"S1": "arrêt avec la clé de l'utilisateur du laboratoire, journalisation relancée après 15 s",
         "S2": "utilisateur administrateur et clé temporaires, créés puis supprimés",
         "S3": "identifiants du rôle lus via IMDSv1 puis utilisés hors d'AWS (ListBuckets)",
         "S4": "politique publique réécrite, objet fictif lu avec la clé de test puis anonymement (HTTP 200)",
         "S5": "Hydra, 20 essais sur le serveur web du laboratoire",
         "S6": "copie inoffensive de `sleep` nommée `xmrig` sur lab-web",
         "S7": "`kubectl exec` d'un shell dans un pod non privilégié",
         "S8": "`nsenter` depuis un pod privilégié, nom de l'hôte obtenu",
         "S9": "extraction des autorisations IAM et découverte des instances",
         "S10": "groupe de sécurité non rattaché ouvert à 0.0.0.0/0 puis supprimé",
         "S11": "appel à blanc dans eu-west-1, aucune ressource créée",
         "S12": "g4dn.xlarge en appel à blanc, rien n'est lancé",
         "S13": "tentative DeleteDetector refusée par la SCP",
         "S14": "nouvelle clé désactivée automatiquement"}


def start(run):
    value = dt.datetime.fromisoformat(run["start"]) - dt.timedelta(seconds=run["clock_offset_s"])
    return value.strftime("%H:%M:%S")

H = pathlib.Path(__file__).resolve().parent
run1 = json.loads((H / "attack-results-run1.json").read_text(encoding="utf-8"))
latest = {r["id"]: r for r in json.loads((H / "attack-results.json").read_text(encoding="utf-8"))}
run2 = [latest["S4"], latest["S14"]]


def table(runs):
    out = ["| ID | Scénario | ATT&CK | Début (UTC, corrigé) | Règle | Alerte (UTC, serveur) | Délai (s) | Délai pipeline (s) |",
           "|---|---|---|---|---|---|---|---|"]
    for r in sorted(runs, key=lambda x: int(x["id"][1:])):
        for rule, f in sorted(r["found"].items()):
            pipe = f["pipeline_s"] if f["pipeline_s"] is not None else "-"
            out.append(f"| {r['id']} | {NAMES[r['id']]} | {r['mitre']} | {start(r)} | {rule} | {f['alert_time'][11:19]} | {f['delay_s']} | {pipe} |")
        for rule in r["missed"]:
            out.append(f"| {r['id']} | {NAMES[r['id']]} | {r['mitre']} | {start(r)} | {rule} | **non détectée** | - | - |")
    return "\n".join(out)


expected = sum(len(r["rules"]) for r in run1)
found = sum(len(r["found"]) for r in run1)
first = sorted(min(f["delay_s"] for f in r["found"].values()) for r in run1 if r["found"])
text = f"""# Rapport de tests d'attaque

Campagnes du 5 décembre 2026, laboratoire AWS eu-north-1. Généré par `build_report.py` à partir de `attack-results*.json`.

## Synthèse (campagne 1)

| Indicateur | Valeur |
|---|---|
| Scénarios exécutés | {len(run1)} |
| Scénarios détectés | {sum(1 for r in run1 if r['found'])} / {len(run1)} |
| Règles attendues déclenchées | {found} / {expected} |
| Délai médian de première alerte | {first[len(first) // 2]} s |
| Délai maximal de première alerte | {first[-1]} s |
| Alertes sans lien avec une attaque | 11 / 41 (27 %), fenêtre de 16 min |
| Après ajustement (rejeu des 11 événements) | 1 / 11 encore en alerte |

Le délai est mesuré depuis le début du scénario, corrigé d'un décalage d'horloge de 20 s (précision d'environ 1 à 2 s). Le délai pipeline est l'écart entre l'heure de l'événement CloudTrail et l'alerte.

## Campagne 1

{table(run1)}

## Campagne 2 : rejeu après ajustement et réponse de bout en bout

{table(run2)}

- **Lecture anonyme (S4) :** non détectée en campagne 1, détectée en campagne 2 par la règle 100208 (événement 15:27:17, alerte 15:32:55 UTC).
- **Réponse (S14) :** alerte après 332 s, clé désactivée par Shuffle environ 353 s après le début, soit environ 21 s après l'alerte.

## Notes sur les scénarios

""" + "\n".join(f"- **{k}** : {v}." for k, v in NOTES.items()) + """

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
"""
(H / "attack-test-report.md").write_text(text, encoding="utf-8", newline="\n")
print("campaign 1:", found, "/", expected, "median", first[len(first) // 2], "max", first[-1])
