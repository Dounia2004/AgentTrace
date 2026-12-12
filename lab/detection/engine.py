"""Minimal local evaluator for the AgentTrace Sigma rule subset."""

from pathlib import Path
from typing import Any

import yaml


RULES_DIR = Path(__file__).parent / "rules"


class SigmaRuleEngine:
    """Evaluates exact-field Sigma selections used by AgentTrace rules.

    This evaluator intentionally supports only the selection/condition
    subset used in the current five YAML rules. It is not a full Sigma
    specification or backend implementation.
    """

    def __init__(self, rules_dir: Path = RULES_DIR):
        self.rules = self._load_rules(rules_dir)

    @staticmethod
    def _load_rules(rules_dir: Path) -> list[dict[str, Any]]:
        rules = []

        for path in sorted(rules_dir.glob("*.yml")):
            with path.open(encoding="utf-8") as stream:
                rule = yaml.safe_load(stream)

            if not isinstance(rule, dict):
                raise ValueError(f"Invalid Sigma rule: {path.name}")

            detection = rule.get("detection", {})
            selection = detection.get("selection")

            if (
                not isinstance(selection, dict)
                or detection.get("condition") != "selection"
            ):
                raise ValueError(
                    f"Unsupported detection condition: {path.name}"
                )

            rule["_filename"] = path.name
            rules.append(rule)

        return rules

    @staticmethod
    def matches(rule: dict[str, Any], event: dict[str, Any]) -> bool:
        """Return True when every exact selection field matches."""
        selection = rule["detection"]["selection"]
        return all(event.get(field) == expected for field, expected in selection.items())

    def evaluate(self, event: dict[str, Any]) -> list[dict[str, str]]:
        """Return the rules matching one normalized detection event."""
        matches = []

        for rule in self.rules:
            if self.matches(rule, event):
                matches.append({
                    "rule_id": rule["id"],
                    "rule_name": rule["name"],
                    "title": rule["title"],
                    "level": rule["level"],
                    "filename": rule["_filename"],
                })

        return matches
