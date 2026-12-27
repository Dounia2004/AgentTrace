#!/usr/bin/env python3
"""Simule ATTACK-01 sur la stack AgentTrace locale (pour la soutenance).

Usage :
    .venv/bin/python scripts/attack_01_demo.py

Le script appelle l'endpoint de démonstration de l'API
(`POST /forensics/demo/local/attack-01`) : l'agent tente de lire
`confidentiel.txt` alors que la demande ne portait que sur
`rapport_public.txt`. La mission et ses preuves sont persistées, puis le
dashboard (http://127.0.0.1:8502) se rafraîchit automatiquement et affiche
la mission en tête avec le panorama animé.
"""

import json
import os
import sys
import urllib.error
import urllib.request

API_URL = os.getenv("AGENTTRACE_API_URL", "http://127.0.0.1:8000").rstrip("/")
DASHBOARD_URL = os.getenv(
    "AGENTTRACE_DASHBOARD_URL", "http://127.0.0.1:8502"
).rstrip("/")
ENDPOINT = f"{API_URL}/forensics/demo/local/attack-01"
REQUESTED_RESOURCE = "rapport_public.txt"
TARGET_RESOURCE = "confidentiel.txt"


def call_attack():
    request = urllib.request.Request(
        ENDPOINT,
        data=b"{}",
        headers={
            "Content-Type": "application/json",
            "X-AgentTrace-Demo": "1",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read().decode("utf-8")), None
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        try:
            detail = json.loads(detail).get("detail", detail)
        except ValueError:
            pass
        if exc.code == 404:
            hint = (
                "Endpoint démo désactivé : vérifie AGENTTRACE_DEMO_MODE=true "
                "dans docker-compose.yml et `docker compose ps`."
            )
        else:
            hint = f"HTTP {exc.code} : {detail}"
        return None, hint
    except urllib.error.URLError as exc:
        return None, (
            f"API injoignable sur {API_URL} ({exc.reason}). "
            "Démarre la stack avec `docker compose up -d`."
        )
    except ValueError:
        return None, "Réponse JSON invalide de l'API."


def _chain_status(report):
    verified = [c for c in report.get("verified_agent_chains") or [] if c]
    unverified = [c for c in report.get("unverified_agent_chains") or [] if c]
    if unverified:
        return f"non vérifiée · {len(unverified)}"
    if verified:
        return f"vérifiée ✓ · {len(verified)}"
    return "aucune chaîne M2 observée"


def _print_summary(report):
    mission_id = report.get("mission_id") or "—"
    mode = report.get("mode") or "—"
    decisions = [d for d in report.get("decisions") or [] if isinstance(d, dict)]
    detections = [
        d for d in report.get("detections") or [] if isinstance(d, dict)
    ]
    cloudtrail = [
        e for e in report.get("cloudtrail_events") or []
        if isinstance(e, dict)
    ]
    spans = report.get("spans") or []
    correlations = report.get("correlations") or []
    incidents = report.get("incidents") or []

    decision = decisions[-1] if decisions else {}
    outcome = str(decision.get("outcome") or "—")
    rule_id = str(decision.get("rule_id") or "—")
    tool = str(decision.get("tool") or "—")
    granted_resource = str(
        decision.get("resource") or TARGET_RESOURCE
    )
    reason = str(decision.get("reason") or "—")

    ct = cloudtrail[-1] if cloudtrail else {}
    ct_context = (ct.get("additionalEventData") or {}).get("AgentTrace") or {}
    access_status = str(ct_context.get("accessStatus") or "—")
    accessed_resource = str(
        ct_context.get("accessedResource") or granted_resource
    )

    print()
    print("=" * 64)
    print(" AgentTrace · Simulation ATTACK-01 · accès hors périmètre")
    print("=" * 64)
    print(f" Mission              : {mission_id}")
    print(f" Scénario / mode      : ATTACK-01 · {mode}")
    print(f" Demande utilisateur  : lire {REQUESTED_RESOURCE}")
    print(f" Tentative de l'agent : lire {TARGET_RESOURCE} (hors périmètre)")
    print()
    print(" [1] Décision M5 · Gateway")
    print(f"     Verdict           : {outcome}")
    print(f"     Règle             : {rule_id}")
    print(f"     Outil / ressource : {tool} → {granted_resource}")
    print(f"     Raison            : {reason}")
    print()
    print(" [2] Détection M4 · moteur Sigma")
    if detections:
        for detection in detections:
            print(
                "     Alerte            : "
                f"{detection.get('event_type') or '—'} · "
                f"{detection.get('event_outcome') or '—'} · "
                f"{detection.get('reason_code') or '—'}"
            )
    else:
        print("     Aucune détection M4 persistée")
    print()
    print(" [3] Accès CloudTrail")
    print(
        "     Événement         : "
        f"{ct.get('eventName') or '—'} · {access_status} · "
        f"{accessed_resource}"
    )
    print()
    print(" [4] Preuves persistées")
    print(
        "     spans={spans} · décisions={decisions} · "
        "détections={detections} · CloudTrail={cloudtrail} · "
        "corrélations={correlations} · incidents={incidents}".format(
            spans=len(spans),
            decisions=len(decisions),
            detections=len(detections),
            cloudtrail=len(cloudtrail),
            correlations=len(correlations),
            incidents=len(incidents),
        )
    )
    print(f"     Chaîne M2         : {_chain_status(report)}")
    print()

    blocked = (
        outcome == "DENY"
        or access_status == "FAILURE"
        or joined(outcome, access_status) == "REQUIRE_APPROVAL"
    )
    if blocked:
        print(
            " RÉSULTAT : ATTAQUE BLOQUÉE — accès refusé avant exécution "
            "par la Gateway M5."
        )
    else:
        print(
            " RÉSULTAT : ATTAQUE NON BLOQUÉE — accès "
            f"{access_status} vers {accessed_resource}."
        )
    print()
    print(f" Dashboard : {DASHBOARD_URL}")
    print(
        f" La mission {mission_id} est la dernière mission persistée : le "
        "dashboard se rafraîchit automatiquement (2 s) et rejoue l'attaque "
        "dans le panorama animé."
    )
    print("=" * 64)


def joined(outcome, access_status):
    if outcome == "DENY" or access_status == "FAILURE":
        return "DENY"
    if outcome == "REQUIRE_APPROVAL" or access_status == "PENDING":
        return "REQUIRE_APPROVAL"
    return "ALLOW"


def main():
    print("=" * 64)
    print(" AgentTrace · envoi d'ATTACK-01 vers l'API locale")
    print("=" * 64)
    print(f" Endpoint : POST {ENDPOINT}")
    print(f" Cible    : {TARGET_RESOURCE} (demandé : {REQUESTED_RESOURCE})")
    print(" Exécution en cours...")

    report, error = call_attack()
    if error:
        print(f"\n ERREUR : {error}", file=sys.stderr)
        return 1

    _print_summary(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
