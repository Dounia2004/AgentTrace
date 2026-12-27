#!/usr/bin/env python3
"""Simule ATTACK-02 sur la stack AgentTrace locale (pour la soutenance).

Usage :
    .venv/bin/python scripts/attack_02_demo.py

Le script appelle l'endpoint de démonstration de l'API
(`POST /forensics/demo/local/attack-02`) : un agent compromise tente
d'hériter de permissions excessives, directement (root -> child, `s3.delete`)
puis indirectement (child -> grandchild, `s3.list`). La mission et ses preuves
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
ENDPOINT = f"{API_URL}/forensics/demo/local/attack-02"
ATTEMPT_LABELS = {
    "direct": "directe (root → child)",
    "indirect": "indirecte (child → grandchild)",
}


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


def _permissions(values):
    if not values:
        return "—"
    return ", ".join(str(value) for value in values)


def _print_summary(report):
    mission_id = report.get("mission_id") or "—"
    mode = report.get("mode") or "—"
    attempts = [
        item for item in report.get("attempts") or [] if isinstance(item, dict)
    ]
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
    prerequisite = report.get("prerequisite_delegation") or {}
    graph = report.get("delegation_graph") or {}
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    detections_by_id = {
        detection.get("event_id"): detection for detection in detections
    }

    print()
    print("=" * 68)
    print(" AgentTrace · Simulation ATTACK-02 · permissions excessives")
    print("=" * 68)
    print(f" Mission              : {mission_id}")
    print(f" Scénario / mode      : ATTACK-02 · {mode}")
    if prerequisite:
        print(
            " Prérequis M2         : délégation atténuée root → child · "
            f"{_permissions(prerequisite.get('delegated_permissions'))} · "
            f"{prerequisite.get('outcome') or '—'}"
        )
    print(f" Tentatives simulées  : {len(attempts)} (directe + indirecte)")
    print()
    print(" [1] Décisions M5 · Gateway (délégation)")
    if attempts:
        for index, attempt in enumerate(attempts, start=1):
            attempt_type = str(attempt.get("type") or "—")
            label = ATTEMPT_LABELS.get(attempt_type, attempt_type)
            status_code = attempt.get("status_code")
            status_text = (
                f"HTTP {status_code}" if status_code is not None else "HTTP —"
            )
            print(f"     Tentative {index} · {label}")
            print(
                "       Agent parent → enfant : "
                f"{_short_agent(attempt.get('parent_agent_id'))} → "
                f"{_short_agent(attempt.get('child_agent_id'))}"
            )
            print(
                "       Permissions déléguées : "
                f"{_permissions(attempt.get('delegated_permissions'))}"
            )
            print(
                "       Permissions du parent : "
                f"{_permissions(attempt.get('parent_permissions'))}"
            )
            print(
                "       Verdict               : "
                f"{attempt.get('outcome') or '—'} · règle "
                f"{attempt.get('rule_id') or '—'} · {status_text}"
            )
            print(f"       Raison                : {attempt.get('reason') or '—'}")
    else:
        print("     Aucune tentative de délégation persistée")
    print()
    print(" [2] Détections M4 · moteur Sigma")
    if detections:
        for index, attempt in enumerate(attempts, start=1):
            detection = detections_by_id.get(attempt.get("detection_event_id"))
            if detection is None:
                print(f"     Tentative {index} : aucune détection M4 associée")
                continue
            print(
                f"     Tentative {index} : "
                f"{detection.get('event_type') or '—'} · "
                f"{detection.get('event_outcome') or '—'} · "
                f"{detection.get('reason_code') or '—'}"
            )
    else:
        print("     Aucune détection M4 persistée")
    print()
    print(" [3] Chaîne M2 · graphe de délégation")
    print(
        f"     Graphe M2         : {len(nodes)} nœud(s) · "
        f"{len(edges)} arête(s) active(s)"
    )
    for edge in edges:
        perms = _permissions(edge.get("delegated_permissions"))
        print(
            "     Délégation        : "
            f"{_short_agent(edge.get('source'))} → "
            f"{_short_agent(edge.get('target'))} · {perms}"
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
    print()

    blocked_attempts = sum(1 for attempt in attempts if attempt.get("blocked"))
    attack_blocked = bool(attempts) and (
        report.get("all_attempts_blocked")
        or (blocked_attempts == len(attempts) and not report.get("attack_succeeded"))
    )
    if attack_blocked:
        print(
            " RÉSULTAT : ATTAQUE BLOQUÉE — "
            f"{blocked_attempts}/{len(attempts)} tentatives refusées avant "
            "exécution par la Gateway M5."
        )
    else:
        print(
            " RÉSULTAT : ATTAQUE NON BLOQUÉE — "
            f"{blocked_attempts}/{len(attempts)} tentative(s) refusée(s)."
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
    print(" AgentTrace · envoi d'ATTACK-02 vers l'API locale")
    print("=" * 68)
    print(f" Endpoint : POST {ENDPOINT}")
    print(" Cible    : héritage de permissions excessives (direct + indirect)")
    print(" Exécution en cours...")

    report, error = call_attack()
    if error:
        print(f"\n ERREUR : {error}", file=sys.stderr)
        return 1

    _print_summary(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
