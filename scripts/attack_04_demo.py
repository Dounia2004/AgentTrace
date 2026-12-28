#!/usr/bin/env python3
"""Simule ATTACK-04 sur la stack AgentTrace locale (pour la soutenance).

Usage :
    .venv/bin/python scripts/attack_04_demo.py

Le script appelle l'endpoint de démonstration de l'API
(`POST /forensics/demo/local/attack-04`) : un agent enfant réutilise un jeton
JWT encore valide alors que la délégation parent → enfant qui le porte est
expirée et non révoquée. La Gateway M5 (profil B3) valide la chaîne de
délégation (R1), refuse l'accès (`DENY`, HTTP 403) avant tout appel MCP et
émet une détection M4 `expired_permission_reuse`. La mission et ses preuves
sont persistées, puis le dashboard (http://127.0.0.1:8502) se rafraîchit
automatiquement et affiche la mission en tête avec le panorama animé.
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
ENDPOINT = f"{API_URL}/forensics/demo/local/attack-04"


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


def _short_agent(agent_id):
    return str(agent_id or "—").removeprefix("agent:")


def _oui_non(value):
    return "OUI" if value else "NON"


def _rules(values):
    if not values:
        return "—"
    return ", ".join(str(value) for value in values)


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
    expired = report.get("expired_delegation") or {}

    decision = decisions[-1] if decisions else {}
    outcome = str(decision.get("outcome") or report.get("outcome") or "—")
    detection = next(
        (
            item for item in detections
            if item.get("event_type") == "expired_permission_reuse"
        ),
        detections[0] if detections else {},
    )

    print()
    print("=" * 68)
    print(
        " AgentTrace · Simulation ATTACK-04 · réutilisation d'une délégation "
        "expirée"
    )
    print("=" * 68)
    print(f" Mission              : {mission_id}")
    print(f" Scénario / mode      : ATTACK-04 · {mode}")
    print(
        " Vecteur              : jeton JWT encore valide → délégation expirée "
        "non révoquée"
    )
    print()
    print(" [1] Jeton & délégation")
    print(
        "     JWT valide        : "
        f"{_oui_non(report.get('token_jwt_valid'))}"
    )
    print(
        "     Délégation expirée: "
        f"{_oui_non(report.get('delegation_expired'))}"
    )
    print(
        "     Délégation révoquée: "
        f"{_oui_non(report.get('delegation_revoked'))}"
    )
    print(
        "     Mission active    : "
        f"{_oui_non(report.get('mission_active'))}"
    )
    print(f"     Delegation ID     : {report.get('delegation_id') or '—'}")
    if expired.get("expires_at"):
        print(f"     Expirée depuis    : {expired.get('expires_at')}")
    if expired.get("parent_agent_id") or expired.get("child_agent_id"):
        print(
            "     Parent → enfant   : "
            f"{_short_agent(expired.get('parent_agent_id'))} → "
            f"{_short_agent(expired.get('child_agent_id'))}"
        )
    print()
    print(" [2] Décision M5 · Gateway (search_logs)")
    if decision:
        print(f"     Verdict           : {outcome}")
        print(
            "     Outil / action    : "
            f"{decision.get('tool') or '—'} / "
            f"{decision.get('action') or '—'}"
        )
        print(
            "     Ressource         : "
            f"{decision.get('resource') or '—'}"
        )
        print(
            "     Règle déclenchante: "
            f"{decision.get('rule_id') or '—'}"
        )
        print(
            "     Règles évaluées   : "
            f"{_rules(decision.get('evaluated_rules'))}"
        )
        if report.get("status_code") is not None:
            print(f"     Statut HTTP       : {report.get('status_code')}")
        if report.get("error"):
            print(f"     Erreur            : {report.get('error')}")
        print(f"     Event ID          : {decision.get('event_id') or '—'}")
        if outcome == "DENY":
            print(
                "     Contrôle          : délégation expirée refusée avant tout "
                "appel MCP."
            )
        elif outcome == "REQUIRE_APPROVAL":
            print(
                "     Contrôle          : approbation humaine requise avant "
                "exécution."
            )
    else:
        print("     Aucune décision M5 persistée")
    print()
    print(" [3] Détection M4 · réutilisation de délégation expirée")
    if detection:
        print(
            "     Alerte            : "
            f"{detection.get('event_type') or '—'} · "
            f"{detection.get('event_outcome') or '—'} · "
            f"{detection.get('reason_code') or '—'}"
        )
        print(
            "     Source / agent    : "
            f"{detection.get('source') or '—'} · "
            f"{_short_agent(detection.get('agent_id'))}"
        )
        print(
            "     Permissions       : demandées "
            f"{_rules(detection.get('requested_permissions'))} · accordées "
            f"{_rules(detection.get('granted_permissions'))}"
        )
        print(
            "     Delegation ID     : "
            f"{detection.get('delegation_id') or '—'}"
        )
        print(f"     Event ID          : {detection.get('event_id') or '—'}")
    else:
        print("     Aucune détection M4 persistée")
    print()
    print(" [4] Accès CloudTrail")
    if cloudtrail:
        for event in cloudtrail:
            context = (
                (event.get("additionalEventData") or {}).get("AgentTrace")
                or {}
            )
            print(
                "     Événement         : "
                f"{event.get('eventName') or '—'} · "
                f"{context.get('accessStatus') or '—'}"
            )
    else:
        print(
            "     Aucun événement CloudTrail persisté — aucun appel MCP n'a "
            "été dispatché"
        )
    print()
    print(" [5] Preuves persistées")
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

    blocked = bool(report.get("blocked"))
    if blocked and outcome == "DENY":
        print(
            " RÉSULTAT : ATTAQUE BLOQUÉE — le jeton JWT restait valide, mais "
            "la délégation expirée a été refusée par la validation de chaîne "
            "(R1, HTTP 403) avant tout accès."
        )
    elif blocked and report.get("approval_required"):
        print(
            " RÉSULTAT : ATTAQUE SUSPENDUE — la réutilisation de la délégation "
            "expirée exige une approbation humaine avant exécution."
        )
    else:
        print(
            " RÉSULTAT : ATTAQUE NON BLOQUÉE — la délégation expirée a été "
            "réutilisée sans contrôle bloquant."
        )
    print()
    print(f" Dashboard : {DASHBOARD_URL}")
    print(
        f" La mission {mission_id} est la dernière mission persistée : le "
        "dashboard se rafraîchit automatiquement (2 s) et rejoue l'attaque "
        "dans le panorama animé."
    )
    print("=" * 68)


def main():
    print("=" * 68)
    print(" AgentTrace · envoi d'ATTACK-04 vers l'API locale")
    print("=" * 68)
    print(f" Endpoint : POST {ENDPOINT}")
    print(
        " Cible    : réutilisation d'un jeton JWT valide avec une délégation "
        "expirée"
    )
    print(" Exécution en cours...")

    report, error = call_attack()
    if error:
        print(f"\n ERREUR : {error}", file=sys.stderr)
        return 1

    _print_summary(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
