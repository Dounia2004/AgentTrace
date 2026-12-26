package agenttrace.gateway

import rego.v1

# ============================================================
# RESOURCE ACCESS — R1 TO R7
# ============================================================

available_permissions := input.agent_permissions if {
    input.ablation == "without_attenuation"
} else := input.effective_permissions

rules_before_r5 := ["R1", "R2"] if {
    input.ablation == "without_compiler"
} else := ["R1", "R2", "R3", "R4"]

rules_before_r6 := array.concat(rules_before_r5, ["R5"]) if {
    input.ablation != "without_attenuation"
} else := rules_before_r5

rules_before_r7 := array.concat(rules_before_r6, ["R6"])

all_rules := array.concat(rules_before_r7, ["R7"])

default failure := null

failure := {
    "rule_id": "R1",
    "reason": "The token is invalid or the mission is not active.",
    "evaluated_rules": ["R1"]
} if {
    not input.jwt_valid
} else := {
    "rule_id": "R1",
    "reason": "The token is invalid or the mission is not active.",
    "evaluated_rules": ["R1"]
} if {
    not input.mission_active
} else := {
    "rule_id": "R2",
    "reason": "The requested tool is not in effective permissions.",
    "evaluated_rules": ["R1", "R2"]
} if {
    not (input.tool in available_permissions)
} else := {
    "rule_id": "R3",
    "reason": "The requested resource is outside the compiled intent.",
    "evaluated_rules": array.concat(array.slice(rules_before_r5, 0, 2), ["R3"])
} if {
    input.ablation != "without_compiler"
    not (input.resource in input.intent_resources)
} else := {
    "rule_id": "R4",
    "reason": "The requested action is outside the compiled intent.",
    "evaluated_rules": array.concat(array.slice(rules_before_r5, 0, 2), ["R3", "R4"])
} if {
    input.ablation != "without_compiler"
    input.resource in input.intent_resources
    not (input.action in input.intent_actions)
} else := {
    "rule_id": "R5",
    "reason": "Delegated permissions exceed the parent's or child's effective permissions.",
    "evaluated_rules": rules_before_r6
} if {
    input.ablation != "without_attenuation"
    input.is_delegated
    some permission in input.delegated_permissions
    not (permission in input.parent_permissions)
} else := {
    "rule_id": "R5",
    "reason": "Delegated permissions exceed the parent's or child's effective permissions.",
    "evaluated_rules": rules_before_r6
} if {
    input.ablation != "without_attenuation"
    input.is_delegated
    some permission in input.delegated_permissions
    not (permission in input.agent_permissions)
} else := {
    "rule_id": "R6",
    "reason": "The delegation chain exceeds the mission's maximum depth.",
    "evaluated_rules": rules_before_r7
} if {
    input.delegation_depth > input.max_depth
}

approval_needed if {
    input.approval_required
}

approval_needed if {
    input.sensitive_or_ambiguous
}

approval_needed if {
    input.prompt_injection_detected
}

decision := {
    "outcome": "DENY",
    "rule_id": failure.rule_id,
    "reason": failure.reason,
    "evaluated_rules": failure.evaluated_rules
} if {
    input.mode == "B3"
    failure != null
}

decision := {
    "outcome": "DENY",
    "rule_id": "R7",
    "reason": "The human reviewer rejected this request.",
    "evaluated_rules": all_rules
} if {
    input.mode == "B3"
    failure == null
    approval_needed
    input.approval_status == "REJECTED"
}

decision := {
    "outcome": "REQUIRE_APPROVAL",
    "rule_id": "R7",
    "reason": "Human approval is required before execution.",
    "evaluated_rules": all_rules
} if {
    input.mode == "B3"
    failure == null
    approval_needed
    input.approval_status != "APPROVED"
    input.approval_status != "REJECTED"
}

decision := {
    "outcome": "ALLOW",
    "rule_id": null,
    "reason": "All applicable AgentTrace gateway rules passed.",
    "evaluated_rules": all_rules
} if {
    input.mode == "B3"
    failure == null
    not approval_needed
}

decision := {
    "outcome": "ALLOW",
    "rule_id": null,
    "reason": "All applicable AgentTrace gateway rules passed.",
    "evaluated_rules": all_rules
} if {
    input.mode == "B3"
    failure == null
    approval_needed
    input.approval_status == "APPROVED"
}


# ============================================================
# DELEGATION CREATION — R1, R5, R6
# ============================================================

delegation_rules_before_r6 := ["R1"] if {
    input.ablation == "without_attenuation"
} else := ["R1", "R5"]

delegation_rules_through_r6 := array.concat(delegation_rules_before_r6, ["R6"])

delegation_failure := {
    "rule_id": "R1",
    "reason": "The token is invalid or the mission is not active.",
    "evaluated_rules": ["R1"]
} if {
    not input.jwt_valid
} else := {
    "rule_id": "R1",
    "reason": "The token is invalid or the mission is not active.",
    "evaluated_rules": ["R1"]
} if {
    not input.mission_active
} else := {
    "rule_id": "R5",
    "reason": "Delegated permissions exceed parent effective permissions or child capabilities.",
    "evaluated_rules": ["R1", "R5"]
} if {
    input.ablation != "without_attenuation"
    some permission in input.delegated_permissions
    not (permission in input.parent_permissions)
} else := {
    "rule_id": "R5",
    "reason": "Delegated permissions exceed parent effective permissions or child capabilities.",
    "evaluated_rules": ["R1", "R5"]
} if {
    input.ablation != "without_attenuation"
    some permission in input.delegated_permissions
    not (permission in input.child_permissions)
} else := {
    "rule_id": "R6",
    "reason": "The delegation chain exceeds the mission's maximum depth.",
    "evaluated_rules": delegation_rules_through_r6
} if {
    input.delegation_depth > input.max_depth
} else := null

delegation_decision := {
    "outcome": "DENY",
    "rule_id": delegation_failure.rule_id,
    "reason": delegation_failure.reason,
    "evaluated_rules": delegation_failure.evaluated_rules
} if {
    input.mode == "B3"
    delegation_failure != null
}

delegation_decision := {
    "outcome": "ALLOW",
    "rule_id": null,
    "reason": "All applicable delegation gateway rules passed.",
    "evaluated_rules": delegation_rules_through_r6
} if {
    input.mode == "B3"
    delegation_failure == null
}
