"""Coverage of a successfully executed, bounded log collection plan."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID

from ai_incident_commander.application.log_query_policy import LogQueryPlan


@dataclass(frozen=True, slots=True, kw_only=True)
class ServiceLogCoverage:
    """Summary of one validated response, including empty responses."""

    service_name: str
    collected_at: datetime
    entry_count: int
    limit_reached: bool

    def __post_init__(self) -> None:
        if self.collected_at.utcoffset() != timedelta(0):
            raise ValueError("Coverage timestamp must use UTC.")

        if type(self.entry_count) is not int or self.entry_count < 0:
            raise ValueError("Invalid coverage entry count.")

        if type(self.limit_reached) is not bool:
            raise ValueError("Invalid coverage limit flag.")


@dataclass(frozen=True, slots=True, kw_only=True)
class LogCollectionCoverage:
    """Successful coverage of every service in a trusted query plan.

    This is not a guarantee of complete source data. Failed collections
    must raise an error instead of constructing a successful report.
    """

    incident_id: UUID
    collection_id: UUID
    plan: LogQueryPlan
    service_results: tuple[ServiceLogCoverage, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.service_results, tuple):
            raise ValueError("Coverage results must be an immutable tuple.")

        if tuple(item.service_name for item in self.service_results) != self.plan.services:
            raise ValueError("Coverage must match the planned services in order.")

        for item in self.service_results:
            if item.entry_count > self.plan.limit_per_service:
                raise ValueError("Coverage entry count exceeds the query limit.")

            if item.limit_reached != (item.entry_count == self.plan.limit_per_service):
                raise ValueError("Coverage limit flag is inconsistent.")

    @property
    def total_entries(self) -> int:
        return sum(item.entry_count for item in self.service_results)

    @property
    def services_with_limit_reached(self) -> tuple[str, ...]:
        return tuple(item.service_name for item in self.service_results if item.limit_reached)
