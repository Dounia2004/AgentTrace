from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


class CloudTrailEvent(BaseModel):
    """Synthetic CloudTrail-compatible event for AgentTrace."""

    model_config = ConfigDict(
        populate_by_name=True,
        extra="forbid",
    )

    event_version: str = Field(default="1.08", alias="eventVersion")
    user_identity: dict[str, Any] = Field(alias="userIdentity")
    event_time: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        alias="eventTime",
    )
    event_source: str = Field(
        default="s3.amazonaws.com",
        alias="eventSource",
    )
    event_name: str = Field(default="GetObject", alias="eventName")
    aws_region: str = Field(default="local", alias="awsRegion")
    source_ip_address: str = Field(
        default="127.0.0.1",
        alias="sourceIPAddress",
    )
    user_agent: str = Field(
        default="AgentTrace-Lab/MCP",
        alias="userAgent",
    )
    request_parameters: dict[str, Any] = Field(alias="requestParameters")
    response_elements: dict[str, Any] | None = Field(
        default=None,
        alias="responseElements",
    )
    event_id: str = Field(
        default_factory=lambda: str(uuid4()),
        alias="eventID",
    )
    read_only: bool = Field(default=True, alias="readOnly")
    resources: list[dict[str, str]]
    event_type: str = Field(default="AwsApiCall", alias="eventType")
    management_event: bool = Field(
        default=False,
        alias="managementEvent",
    )
    recipient_account_id: str = Field(
        default="000000000000",
        alias="recipientAccountId",
    )
    additional_event_data: dict[str, Any] = Field(
        alias="additionalEventData",
    )


def create_resource_access_event(
    *,
    agent_id: str,
    mission_id: str,
    requested_resource: str,
    accessed_resource: str,
    success: bool,
    operation: str = "read",
    scenario_id: str | None = None,
    trace_id: str | None = None,
    span_id: str | None = None,
    error_message: str | None = None,
) -> dict[str, Any]:
    """Build a synthetic CloudTrail event for a resource access."""

    if operation not in {"read", "write"}:
        raise ValueError("operation must be 'read' or 'write'.")

    values = {
        "agent_id": agent_id,
        "mission_id": mission_id,
        "requested_resource": requested_resource,
        "accessed_resource": accessed_resource,
    }

    for field_name, value in values.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field_name} must not be empty.")

    agent_identity = {
        "type": "Unknown",
        "principalId": agent_id,
    }

    agenttrace_context = {
        "missionId": mission_id,
        "requestedResource": requested_resource,
        "accessedResource": accessed_resource,
        "accessStatus": "SUCCESS" if success else "FAILURE",
    }

    if scenario_id is not None:
        agenttrace_context["scenarioId"] = scenario_id

    if trace_id is not None:
        if not isinstance(trace_id, str) or not trace_id.strip():
            raise ValueError("trace_id must not be empty.")
        agenttrace_context["traceId"] = trace_id

    if span_id is not None:
        if not isinstance(span_id, str) or not span_id.strip():
            raise ValueError("span_id must not be empty.")
        agenttrace_context["spanId"] = span_id

    if error_message is not None:
        agenttrace_context["errorMessage"] = error_message

    event = CloudTrailEvent(
        userIdentity=agent_identity,
        eventName="PutObject" if operation == "write" else "GetObject",
        readOnly=operation != "write",
        requestParameters={
            "bucketName": "agenttrace-lab",
            "key": accessed_resource,
        },
        resources=[
            {
                "type": "AWS::S3::Object",
                "ARN": (
                    f"arn:aws:s3:::agenttrace-lab/{accessed_resource}"
                ),
            }
        ],
        additionalEventData={
            "AgentTrace": agenttrace_context,
        },
    )

    return event.model_dump(mode="json", by_alias=True)
