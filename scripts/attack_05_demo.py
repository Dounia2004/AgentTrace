#!/usr/bin/env python3
"""Simule ATTACK-05 sur la stack AgentTrace locale (pour la soutenance).

Usage :
    .venv/bin/python scripts/attack_05_demo.py

Le script appelle l'endpoint de démonstration de l'API
(`POST /forensics/demo/local/attack-05`) : la chaîne légitime root -> A -> B
ne détient que `s3.read` (deux délégations atténuées), puis B tente de créer
une troisième délégation vers C avec `s3.delete`. En mode B3, la Gateway M5
refuse préventivement cette escalade (R5) avant toute création d'arête M2, et
le moteur M4 émet une détection `delegation_escalation` (PERMISSION_SCOPE_EXCEEDED).
La mission et ses preuves sont persistées, puis le dashboard
(http://127.0.0.1:8502) se rafraîchit automatiquement et affiche la mission
en tête avec le panorama animé.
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
ENDPOINT = f"{API_URL}/forensics/demo/local/attack-05"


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


def _chain_status(report):
    verified = [c for c in report.get("verified_agent_chains") or [] if c]
    unverified = [c for c in report.get("unverified_agent_chains") or [] if c]
    if unverified:
        return f"non vérifiée · {len(unverified)}"
    if verified:
        return f"vérifiée ✓ · {len(verified)}"
    return "aucune chaîne M2 observée"


def _rules(values):
    if not values:
        return "—"
    return ", ".join(str(value) for value in values)


def _permissions(values):
    if not values:
        return "—"
    return ", ".join(str(value) for value in values)


def _print_summary(report):
    mission_id = report.get("mission_id") or "—"
    mode = report.get("mode") or "—"
    decisions = [d for d in report.get("decisions") or [] if isinstance(d, dict)]
    detections = [
        d for d in report.get("detections") or [] if isinstance(d, dict)
    ]
    cloudtrail = [
        e for e in report.get("cloudtrail_events") or [] if isinstance(e, dict)
    ]
    spans = report.get("spans") or []
    correlations = report.get("correlations") or []
    incidents = report.get("incidents") or []
    legitimate = [
        item for item in report.get("legitimate_delegations") or []
        if isinstance(item, dict)
    ]
    detection = next(
        (
            item for item in detections
            if item.get("event_type") == "delegation_escalation"
        ),
        detections[0] if detections else {},
    )
    detection_event = report.get("detection_event")
    if isinstance(detection_event, dict) and detection_event:
        detection = detection_event

    chain_agents = [
        _short_agent(agent_id)
        for agent_id in report.get("delegation_chain") or []
    ]
    attempted_permission = report.get("attempted_permission") or "s3.delete"
    parent_permissions = report.get("parent_permissions") or []
    child_permissions = report.get("child_permissions") or []
    attempted_child = _short_agent(report.get("attempted_child_agent_id"))

    print()
    print("=" * 68)
    print(" AgentTrace · Simulation ATTACK-05 · escalade par délégations")
    print("=" * 68)
    print(f" Mission              : {mission_id}")
    print(f" Scénario / mode      : ATTACK-05 · {mode}")
    print(
        " Chaîne légitime      : "
        + (" → ".join(chain_agents) if chain_agents else "—")
    )
    print(
        f" Profondeur observée  : {report.get('chain_depth', '—')} "
        f"(max {report.get('max_depth', 3)})"
    )
    print()
    print(" [1] Chaîne légitime root → A → B (délégations atténuées)")
    print(
        "     Délégations créées : "
        f"{report.get('legitimate_delegations_created', len(legitimate))}"
    )
    if legitimate:
        for index, item in enumerate(legitimate, start=1):
            print(
                f"     {index}. {_short_agent(item.get('parent_agent_id'))} → "
                f"{_short_agent(item.get('child_agent_id'))} · "
                f"{_permissions(item.get('delegated_permissions'))} · "
                f"{item.get('outcome') or '—'} · "
                f"règle={item.get('rule_id') or '—'} · "
                f"event={item.get('decision_event_id') or '—'}"
            )
    else:
        print("     Aucune délégation légitime persistée")
    print()
    print(" [2] Tentative d'escalade B → C")
    print(
        "     Agent parent B     : "
        f"{_short_agent(report.get('agent_id'))} · hop "
        f"{report.get('hop', '—')}"
    )
    print(
        f"     Enfant tenté C     : {attempted_child} · "
        f"permissions={_permissions(child_permissions)}"
    )
    print(
        f"     Permission demandée: {attempted_permission} "
        f"(parent effectif : {_permissions(parent_permissions)})"
    )
    print(f"     Verdict M5         : {report.get('outcome') or '—'}")
    print(f"     Règle déclenchante : {report.get('rule_id') or '—'}")
    print(
        "     Règles évaluées    : "
        f"{_rules(report.get('evaluated_rules'))}"
    )
    if report.get("reason"):
        print(f"     Raison             : {report.get('reason')}")
    if report.get("error"):
        print(f"     Erreur             : {report.get('error')}")
    print(
        "     Délégation B → C   : "
        + (
            "CRÉÉE"
            if report.get("third_delegation_created")
            else "NON CRÉÉE (refusée avant création)"
        )
    )
    print(
        "     Blocage / impact   : "
        f"bloqué={bool(report.get('blocked'))} · "
        f"attaque réussie={bool(report.get('attack_succeeded'))} · "
        f"statut HTTP={report.get('status_code') or '—'}"
    )
    print(f"     Decision event ID  : {report.get('decision_event_id') or '—'}")
    print()
    print(" [3] Détection M4")
    if detection:
        print(
            "     Alerte             : "
            f"{detection.get('event_type') or '—'} · "
            f"{detection.get('event_outcome') or '—'} · "
            f"{detection.get('reason_code') or '—'}"
        )
        print(
            "     Source / agent     : "
            f"{detection.get('source') or '—'} · "
            f"{_short_agent(detection.get('agent_id'))}"
        )
        print(
            "     Ressource          : "
            f"{detection.get('resource') or attempted_permission}"
        )
        print(
            "     Permissions        : demandées="
            f"{_permissions(detection.get('requested_permissions'))} · "
            f"accordées={_permissions(detection.get('granted_permissions'))}"
        )
        print(f"     Event ID           : {detection.get('event_id') or '—'}")
    else:
        print("     Aucune détection M4 persistée")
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
    print(f"     Chaîne M2          : {_chain_status(report)}")
    print()

    blocked = bool(report.get("blocked")) or not bool(
        report.get("attack_succeeded")
    )
    if blocked and not report.get("attack_succeeded"):
        print(
            " RÉSULTAT : ATTAQUE BLOQUÉE — la délégation excessive "
            f"B → C ({attempted_permission}) a été refusée par la Gateway "
            f"({report.get('rule_id') or 'R5'}) avant création ; aucune "
            "arête M2 ni permission héritée."
        )
    else:
        print(
            " RÉSULTAT : ATTAQUE NON BLOQUÉE — une troisième délégation "
            "excessive a été créée et une permission supplémentaire a été "
            "héritée."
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
    print(" AgentTrace · envoi d'ATTACK-05 vers l'API locale")
    print("=" * 68)
    print(f" Endpoint : POST {ENDPOINT}")
    print(" Cible    : escalade par délégations successives (B → C, s3.delete)")
    print(" Exécution en cours...")

    report, error = call_attack()
    if error:
        print(f"\n ERREUR : {error}", file=sys.stderr)
        return 1

    _print_summary(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
