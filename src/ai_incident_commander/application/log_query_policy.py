"""Deterministic query policy for read-only incident log collection."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from re import fullmatch

from ai_incident_commander.application.evidence_collection import (
    IncidentSnapshot,
)
from ai_incident_commander.application.observability_mcp_contract import (
    MAX_LOG_QUERY_ENTRIES as MAX_LOG_QUERY_ENTRIES,
)
from ai_incident_commander.application.observability_mcp_contract import (
    MAX_LOG_QUERY_WINDOW as MAX_LOG_QUERY_WINDOW,
)

MAX_SERVICES_PER_COLLECTION = 5
_SERVICE_NAME_PATTERN = r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}"


@dataclass(frozen=True, slots=True, kw_only=True)
class LogQueryWindow:
    """A bounded UTC interval with an exclusive upper boundary."""

    start: datetime
    end: datetime

    def __post_init__(self) -> None:
        if not isinstance(self.start, datetime) or not isinstance(self.end, datetime):
            raise ValueError("Log query timestamps must be datetime values.")

        if self.start.utcoffset() != timedelta(0) or self.end.utcoffset() != timedelta(0):
            raise ValueError("Log query timestamps must use UTC.")

        if not self.start < self.end:
            raise ValueError("Log query window must be positive.")

        if self.end - self.start > MAX_LOG_QUERY_WINDOW:
            raise ValueError("Log query window exceeds the maximum duration.")


@dataclass(frozen=True, slots=True, kw_only=True)
class LogQueryPlan:
    """Validated immutable query plan, including reconstructed plans."""

    services: tuple[str, ...]
    window: LogQueryWindow
    limit_per_service: int

    def __post_init__(self) -> None:
        if not isinstance(self.services, tuple):
            raise ValueError("Log query plan services must be an immutable tuple.")

        if not 1 <= len(self.services) <= MAX_SERVICES_PER_COLLECTION:
            raise ValueError("Log query plan service budget is outside the allowed range.")

        if any(
            not isinstance(service, str) or fullmatch(_SERVICE_NAME_PATTERN, service) is None
            for service in self.services
        ):
            raise ValueError("Invalid log query plan service name.")

        if tuple(sorted(set(self.services))) != self.services:
            raise ValueError("Log query plan services must be unique and sorted.")

        if not isinstance(self.window, LogQueryWindow):
            raise ValueError("Invalid log query plan window.")

        if (
            type(self.limit_per_service) is not int
            or not 1 <= self.limit_per_service <= MAX_LOG_QUERY_ENTRIES
        ):
            raise ValueError("Log query plan limit is outside the allowed range.")

    @property
    def max_entries(self) -> int:
        return len(self.services) * self.limit_per_service


@dataclass(frozen=True, slots=True, kw_only=True)
class LogQueryPolicy:
    """Trusted configuration for deterministic incident log queries."""

    lookback: timedelta = timedelta(minutes=15)
    limit_per_service: int = MAX_LOG_QUERY_ENTRIES
    max_services: int = MAX_SERVICES_PER_COLLECTION

    def __post_init__(self) -> None:
        if not isinstance(self.lookback, timedelta):
            raise ValueError("Log query lookback must be a timedelta.")

        if not timedelta(0) < self.lookback <= MAX_LOG_QUERY_WINDOW:
            raise ValueError("Log query lookback is outside the allowed range.")

        if (
            type(self.limit_per_service) is not int
            or not 1 <= self.limit_per_service <= MAX_LOG_QUERY_ENTRIES
        ):
            raise ValueError("Log query limit is outside the allowed range.")

        if (
            type(self.max_services) is not int
            or not 1 <= self.max_services <= MAX_SERVICES_PER_COLLECTION
        ):
            raise ValueError("Log query service budget is outside the allowed range.")

    def window_for(self, incident: IncidentSnapshot) -> LogQueryWindow:
        """Derive a stable window from the incident's recorded timestamps."""
        raw_anchor = incident["detected_at"]

        if raw_anchor is None:
            raw_anchor = incident["created_at"]

        try:
            anchor = datetime.fromisoformat(raw_anchor)
        except (TypeError, ValueError):
            raise ValueError("Invalid incident query anchor.") from None

        if anchor.utcoffset() != timedelta(0):
            raise ValueError("Incident query anchor must use UTC.")

        end = anchor.astimezone(UTC)

        try:
            start = end - self.lookback
        except OverflowError:
            raise ValueError("Log query window exceeds datetime bounds.") from None

        return LogQueryWindow(start=start, end=end)

    def plan_for(self, incident: IncidentSnapshot) -> LogQueryPlan:
        """Validate all requested services before any external I/O."""
        raw_services = incident["affected_services"]
        if not isinstance(raw_services, list) or not raw_services:
            raise ValueError("Log collection requires at least one affected service.")

        services: set[str] = set()
        for service in raw_services:
            if not isinstance(service, str) or fullmatch(_SERVICE_NAME_PATTERN, service) is None:
                raise ValueError("Invalid affected service name.")

            services.add(service)
            if len(services) > self.max_services:
                raise ValueError("Log query service budget exceeded.")

        return LogQueryPlan(
            services=tuple(sorted(services)),
            window=self.window_for(incident),
            limit_per_service=self.limit_per_service,
        )
