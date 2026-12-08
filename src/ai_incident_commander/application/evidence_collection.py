"""Application contracts for read-only incident evidence collection."""

from collections.abc import Awaitable, Callable
from typing import TypedDict

from ai_incident_commander.domain.evidence import Evidence


class IncidentSnapshot(TypedDict):
    """Serialized incident information, not a mutable domain aggregate."""

    incident_id: str
    title: str
    description: str
    status: str
    severity: str
    affected_services: list[str]
    detected_at: str | None
    created_at: str
    updated_at: str
    resolved_at: str | None


type EvidenceCollector = Callable[
    [IncidentSnapshot],
    Awaitable[list[Evidence]],
]


class TransientEvidenceCollectionError(RuntimeError):
    """A read-only evidence source failed transiently and may be retried.

    Source adapters should raise this only for operations known to be safe to
    repeat (for example, a failed read-only metrics request). Permanent errors,
    incorrect evidence and invalid plans must not be wrapped in this exception.
    """
