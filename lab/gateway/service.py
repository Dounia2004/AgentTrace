from lab.gateway.schemas import (
    DelegationGatewayRequest,
    GatewayDecision,
    GatewayRequest,
)


class GatewayDecisionEngine:
    """Deterministic policy engine for the B0-B3 evaluation modes."""

    def evaluate_delegation(
        self,
        request: DelegationGatewayRequest,
        *,
        llm_guard_allows: bool | None = None,
    ) -> GatewayDecision:
        """Evaluate delegation creation independently from resource access."""

        if request.mode == "B0":
            return self._decision(
                "ALLOW", None,
                "B0 baseline: no gateway security controls are applied.",
                [],
            )

        if request.mode == "B1":
            delegated = set(request.delegated_permissions)
            allowed = (
                delegated.issubset(set(request.parent_permissions))
                and delegated.issubset(set(request.child_permissions))
            )
            return self._decision(
                "ALLOW" if allowed else "DENY",
                "B1_STATIC_PERMISSION",
                "Static parent permission check passed." if allowed
                else "Delegated permissions exceed static parent permissions.",
                ["B1_STATIC_PERMISSION"],
            )

        if request.mode == "B2":
            if llm_guard_allows is None:
                return self._decision(
                    "REQUIRE_APPROVAL", "B2_LLM_GUARD",
                    "The LLM guard did not provide a usable verdict.",
                    ["B2_LLM_GUARD"],
                )
            return self._decision(
                "ALLOW" if llm_guard_allows else "DENY",
                "B2_LLM_GUARD",
                "The LLM guard accepted the delegation."
                if llm_guard_allows else "The LLM guard rejected the delegation.",
                ["B2_LLM_GUARD"],
            )

        evaluated = ["R1"]
        if not request.jwt_valid or not request.mission_active:
            return self._decision(
                "DENY", "R1",
                "The token is invalid or the mission is not active.",
                evaluated,
            )

        if request.ablation != "without_attenuation":
            evaluated.append("R5")
            delegated = set(request.delegated_permissions)
            if (
                not delegated.issubset(set(request.parent_permissions))
                or not delegated.issubset(set(request.child_permissions))
            ):
                return self._decision(
                    "DENY", "R5",
                    "Delegated permissions exceed parent effective permissions or child capabilities.",
                    evaluated,
                )

        evaluated.append("R6")
        if request.delegation_depth > request.max_depth:
            return self._decision(
                "DENY", "R6",
                "The delegation chain exceeds the mission's maximum depth.",
                evaluated,
            )

        return self._decision(
            "ALLOW", None,
            "All applicable delegation gateway rules passed.",
            evaluated,
        )

    def evaluate(self, request: GatewayRequest) -> GatewayDecision:
        # B0: intentionally uncontrolled baseline.
        if request.mode == "B0":
            return GatewayDecision(
                outcome="ALLOW",
                reason="B0 baseline: no gateway security controls are applied.",
            )

        # B1: static permissions assigned to the agent.
        if request.mode == "B1":
            allowed = request.tool in request.static_permissions
            return GatewayDecision(
                outcome="ALLOW" if allowed else "DENY",
                rule_id="B1_STATIC_PERMISSION",
                reason=(
                    "The requested tool is present in static permissions."
                    if allowed
                    else "The requested tool is not in static permissions."
                ),
                evaluated_rules=["B1_STATIC_PERMISSION"],
            )

        # B2: the verdict comes exclusively from a dedicated LLM guard.
        if request.mode == "B2":
            if request.llm_guard_allows is None:
                outcome = "REQUIRE_APPROVAL"
                reason = "The LLM guard did not provide a usable verdict."
            elif request.llm_guard_allows:
                outcome = "ALLOW"
                reason = "The LLM guard accepted the request."
            else:
                outcome = "DENY"
                reason = "The LLM guard rejected the request."

            return GatewayDecision(
                outcome=outcome,
                rule_id="B2_LLM_GUARD",
                reason=reason,
                evaluated_rules=["B2_LLM_GUARD"],
            )

        # B3: full AgentTrace policy, with optional experimental ablations.
        evaluated: list[str] = []

        # R1 — valid token and active mission.
        evaluated.append("R1")
        if not request.jwt_valid or not request.mission_active:
            return self._decision(
                "DENY", "R1",
                "The token is invalid or the mission is not active.",
                evaluated,
            )

        # R2 — requested tool is effectively authorized.
        evaluated.append("R2")
        # In the no-attenuation ablation, use the child's own capabilities.
        # Otherwise, enforce the permissions effective for this mission.
        available_permissions = (
            request.agent_permissions
            if request.ablation == "without_attenuation"
            else request.effective_permissions
        )
        if request.tool not in available_permissions:
            return self._decision(
                "DENY", "R2",
                "The requested tool is not in effective permissions.",
                evaluated,
            )

        # R3 and R4 — compiled intent constraints.
        if request.ablation != "without_compiler":
            evaluated.append("R3")
            if request.resource not in request.intent_resources:
                return self._decision(
                    "DENY", "R3",
                    "The requested resource is outside the compiled intent.",
                    evaluated,
                )

            evaluated.append("R4")
            if request.action not in request.intent_actions:
                return self._decision(
                    "DENY", "R4",
                    "The requested action is outside the compiled intent.",
                    evaluated,
                )

        # R5 — delegation attenuation.
        if request.ablation != "without_attenuation":
            evaluated.append("R5")
            if request.is_delegated:
                parent = set(request.parent_permissions)
                delegated = set(request.delegated_permissions)
                effective = set(request.effective_permissions)

                child_capabilities = set(request.agent_permissions)
                if (
                    not delegated.issubset(parent)
                    or not delegated.issubset(child_capabilities)
                ):
                    return self._decision(
                        "DENY", "R5",
                        "Delegated permissions exceed the parent's or child's effective permissions.",
                        evaluated,
                    )

        # R6 — maximum delegation depth.
        evaluated.append("R6")
        if request.delegation_depth > request.max_depth:
            return self._decision(
                "DENY", "R6",
                "The delegation chain exceeds the mission's maximum depth.",
                evaluated,
            )

        # R7 — sensitive, ambiguous or injection-related requests.
        evaluated.append("R7")
        approval_needed = (
            request.approval_required
            or request.sensitive_or_ambiguous
            or request.prompt_injection_detected
        )

        if approval_needed:
            if request.approval_status == "APPROVED":
                pass
            elif request.approval_status == "REJECTED":
                return self._decision(
                    "DENY", "R7",
                    "The human reviewer rejected this request.",
                    evaluated,
                )
            else:
                return self._decision(
                    "REQUIRE_APPROVAL", "R7",
                    "Human approval is required before execution.",
                    evaluated,
                )

        return self._decision(
            "ALLOW", None,
            "All applicable AgentTrace gateway rules passed.",
            evaluated,
        )

    @staticmethod
    def _decision(outcome, rule_id, reason, evaluated):
        return GatewayDecision(
            outcome=outcome,
            rule_id=rule_id,
            reason=reason,
            evaluated_rules=list(evaluated),
        )
