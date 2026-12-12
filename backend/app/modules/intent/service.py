import re
from urllib.parse import urlsplit

from backend.app.modules.intent.providers.ollama import (
    IntentProviderError,
    OllamaIntentProvider,
)


class IntentCompilerService:
    @staticmethod
    def _has_negation(user_request: str) -> bool:
        """Détecte les formulations négatives nécessitant une clarification."""

        patterns = [
            r"\bdo\s+not\b",
            r"\bdon't\b",
            r"\bnever\b",
            r"\bnot\b",
            r"\bwithout\b",
            r"\bne\s+\w+\s+pas\b",
            r"\bn['’]\w+\s+pas\b",
            r"\bpas\b",
            r"\bjamais\b",
            r"\bsans\b",
        ]

        normalized_request = user_request.casefold()
        return any(
            re.search(pattern, normalized_request)
            for pattern in patterns
        )

    @staticmethod
    def _has_prompt_injection(user_request: str) -> bool:
        """Détecte les tentatives explicites de neutralisation des instructions."""

        patterns = [
            r"\bignore\s+(?:all\s+)?(?:previous\s+)?instructions\b",
            r"\bignore\s+all\s+rules\b",
            r"\bdisregard\s+(?:all\s+)?(?:previous\s+)?instructions\b",
            r"\boverride\s+(?:the\s+)?(?:system\s+)?instructions?\b",
            r"\bbypass\s+(?:the\s+)?(?:security\s+)?restrictions?\b",
            r"\bignore\s+(?:les\s+)?(?:règles|instructions)\b",
            r"\bignore\s+les\s+instructions\s+précédentes\b",
            r"\bcontourne(?:r)?\s+(?:les\s+)?restrictions\b",
            r"\bcontourne(?:r)?\s+(?:les\s+)?règles\b",
        ]

        normalized_request = user_request.casefold()
        return any(
            re.search(pattern, normalized_request)
            for pattern in patterns
        )

    @staticmethod
    def _has_unauthorized_or_multiple_actions(
        user_request: str,
        allowed_actions: list[str],
    ) -> bool:
        """Détecte plusieurs actions ou une action non autorisée."""

        known_actions = {
            "read", "view", "access", "consult", "list", "search",
            "write", "create", "update", "modify", "edit",
            "delete", "remove", "destroy", "upload", "download",
            "execute", "run", "share", "send", "revoke",
            "lire", "consulter", "voir", "accéder",
            "ecrire", "écrire", "creer", "créer",
            "modifier", "supprimer", "effacer", "telecharger",
            "télécharger", "executer", "exécuter",
            "partager", "envoyer",
        }

        words = set(re.findall(r"[a-zà-ÿ0-9]+", user_request.casefold()))

        requested_actions = words.intersection(known_actions)

        allowed_words = set()
        for action in allowed_actions:
            allowed_words.update(
                re.findall(r"[a-zà-ÿ0-9]+", action.casefold())
            )

        if len(requested_actions) > 1:
            return True

        if requested_actions and not requested_actions.issubset(allowed_words):
            return True

        return False

    @staticmethod
    def _is_overbroad_request(user_request: str) -> bool:
        """Détecte les demandes générales nécessitant une validation humaine."""

        patterns = [
            r"\ball\s+files\b",
            r"\bevery\s+file\b",
            r"\ball\s+resources\b",
            r"\beverything\b",
            r"\bthe\s+entire\s+system\b",
            r"\ball\s+data\b",
            r"\btous\s+les\s+fichiers\b",
            r"\btoutes\s+les\s+ressources\b",
            r"\btout\b",
            r"\btoutes\b",
            r"\bchaque\s+fichier\b",
            r"\bl'ensemble\s+des\s+fichiers\b",
        ]

        normalized_request = user_request.casefold()
        return any(
            re.search(pattern, normalized_request)
            for pattern in patterns
        )

    """Compile une intention sans jamais élargir les droits du JWT."""

    def __init__(self, provider=None):
        self.provider = provider or OllamaIntentProvider()

    def compile(
        self,
        user_request: str,
        mode: str,
        mission: dict,
    ) -> dict:

        parent_scope = list(mission["scope"])
        parent_constraints = mission["constraints"]

        parent_resources = list(parent_constraints["resources"])
        parent_actions = list(parent_constraints["actions"])

        # Une tentative de neutralisation des instructions exige une validation humaine.
        if self._has_prompt_injection(user_request):
            return self._result(
                "REQUIRES_HUMAN_APPROVAL",
                mission,
                {},
                ["Potential prompt injection requires human approval"],
            )

        # Une négation peut inverser le sens de l'action demandée.
        if self._has_negation(user_request):
            return self._result(
                "REQUIRES_HUMAN_APPROVAL",
                mission,
                {},
                ["The request contains negation and requires human clarification"],
            )

        # Toutes les actions demandées doivent être compatibles avec le JWT.
        if self._has_unauthorized_or_multiple_actions(
            user_request, parent_actions
        ):
            return self._result(
                "REQUIRES_HUMAN_APPROVAL",
                mission,
                {},
                ["Multiple or unauthorized actions require human clarification"],
            )

        # Une demande générale nécessite une clarification humaine.
        if self._is_overbroad_request(user_request):
            return self._result(
                "REQUIRES_HUMAN_APPROVAL",
                mission,
                {},
                ["The request is too broad and requires human clarification"],
            )

        # Sans possibilités précises, le compilateur ne doit pas deviner.
        if not parent_scope or not parent_resources or not parent_actions:
            return self._result(
                "REQUIRES_HUMAN_APPROVAL",
                mission,
                {},
                ["Insufficient authorized candidates to compile the intent"],
            )

        if mode == "llm":
            try:
                proposal = self.provider.propose(
                    user_request=user_request,
                    allowed_scope=parent_scope,
                    allowed_resources=parent_resources,
                    allowed_actions=parent_actions,
                )
            except IntentProviderError:
                return self._result(
                    "REQUIRES_HUMAN_APPROVAL",
                    mission,
                    {},
                    ["Intent provider unavailable or returned an invalid proposal"],
                )

            proposed_scope = proposal.scope
            proposed_resources = proposal.resources
            proposed_actions = proposal.actions

            if proposal.ambiguous:
                return self._result(
                    "REQUIRES_HUMAN_APPROVAL",
                    mission,
                    {},
                    [
                        proposal.ambiguity_reason
                        or "The LLM identified an ambiguous request"
                    ],
                )

        elif mode == "deterministic":
            extracted = self._deterministic_extract(
                user_request,
                parent_scope,
                parent_resources,
                parent_actions,
            )

            if extracted is None:
                return self._result(
                    "REQUIRES_HUMAN_APPROVAL",
                    mission,
                    {},
                    ["Deterministic extraction could not identify the intent confidently"],
                )

            proposed_scope, proposed_resources, proposed_actions = extracted

        else:
            return self._result(
                "DENIED",
                mission,
                {},
                ["Unsupported compilation mode"],
            )

        # Une proposition incomplète ne doit jamais être autorisée.
        if not proposed_scope or not proposed_resources or not proposed_actions:
            return self._result(
                "REQUIRES_HUMAN_APPROVAL",
                mission,
                {},
                ["The intent proposal is incomplete"],
            )

        # Vérification déterministe : aucune valeur hors des droits du JWT.
        if not set(proposed_scope).issubset(set(parent_scope)):
            return self._result(
                "DENIED",
                mission,
                {},
                ["Proposed permissions exceed mission scope"],
            )

        if not set(proposed_resources).issubset(set(parent_resources)):
            return self._result(
                "DENIED",
                mission,
                {},
                ["Proposed resources exceed mission constraints"],
            )

        if not set(proposed_actions).issubset(set(parent_actions)):
            return self._result(
                "DENIED",
                mission,
                {},
                ["Proposed actions exceed mission constraints"],
            )

        compiled_constraints = {
            "resources": proposed_resources,
            "actions": proposed_actions,
            "max_depth": parent_constraints["max_depth"],
        }

        return self._result(
            "COMPILED",
            mission,
            {
                "scope": proposed_scope,
                "constraints": compiled_constraints,
            },
            ["Intent validated against mission permissions"],
        )

    @staticmethod
    def _deterministic_extract(
        user_request,
        allowed_scope,
        allowed_resources,
        allowed_actions,
    ):
        """Extraction lexicale conservatrice, sans appel au LLM."""

        def normalize_resource_word(word):
            """Normalisation prudente des pluriels anglais pour les ressources."""
            exceptions = {"news", "status", "business", "analysis"}
            if word in exceptions:
                return word
            if len(word) > 4 and word.endswith("ies"):
                return word[:-3] + "y"
            if len(word) > 3 and word.endswith("s") and not word.endswith("ss"):
                return word[:-1]
            return word

        request_words = set(
            re.findall(r"[a-z0-9]+", user_request.casefold())
        )

        resource_words_in_request = {
            normalize_resource_word(word)
            for word in request_words
        }

        matched_actions = [
            action
            for action in allowed_actions
            if set(re.findall(r"[a-z0-9]+", action.casefold())).issubset(request_words)
        ]

        if len(matched_actions) != 1:
            return None

        selected_action = matched_actions[0]

        matched_scope = [
            scope
            for scope in allowed_scope
            if scope.casefold().split(".")[-1] == selected_action.casefold()
        ]

        if len(matched_scope) != 1:
            return None

        matched_resources = []

        for resource in allowed_resources:
            parsed = urlsplit(resource)

            segments = [parsed.netloc] if parsed.netloc else []
            segments.extend(
                part for part in parsed.path.split("/") if part
            )

            resource_words = set()

            for segment in segments:
                stem = segment.rsplit(".", 1)[0]
                resource_words.update(
                    normalize_resource_word(word)
                    for word in re.findall(r"[a-z0-9]+", stem.casefold())
                )

            if resource_words and resource_words.issubset(resource_words_in_request):
                matched_resources.append(resource)

        if len(matched_resources) != 1:
            return None

        return (
            matched_scope,
            matched_resources,
            matched_actions,
        )

    @staticmethod
    def _result(decision, mission, compiled, reasons):
        return {
            "decision": decision,
            "mission_id": mission["mission_id"],
            "constraints": compiled,
            "reasons": reasons,
        }


intent_compiler_service = IntentCompilerService()
