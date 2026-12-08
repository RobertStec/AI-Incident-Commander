"""Consistent application result for a successful Observability log collection."""

from collections import Counter
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from uuid import UUID

from ai_incident_commander.application.evidence_collection import IncidentSnapshot
from ai_incident_commander.application.log_collection_coverage import LogCollectionCoverage
from ai_incident_commander.application.observability_evidence_mapper import SOURCE
from ai_incident_commander.domain.evidence import Evidence, EvidenceType


@dataclass(frozen=True, slots=True, kw_only=True)
class LogCollectionResult:
    """Evidence and coverage from the same successful collection attempt."""

    evidence: tuple[Evidence, ...]
    coverage: LogCollectionCoverage

    def __post_init__(self) -> None:
        if not isinstance(self.evidence, tuple):
            raise ValueError("Collection evidence must be an immutable tuple.")

        coverage = self.coverage
        plan = coverage.plan
        by_service = {item.service_name: item for item in coverage.service_results}
        counts: Counter[str] = Counter()
        seen_ids: set[UUID] = set()

        for item in self.evidence:
            if item.incident_id != coverage.incident_id:
                raise ValueError("Evidence belongs to a different incident.")

            if item.evidence_type is not EvidenceType.LOG or item.source != SOURCE:
                raise ValueError("Unexpected collection evidence type or source.")

            if item.evidence_id in seen_ids:
                raise ValueError("Duplicate collection evidence ID.")

            seen_ids.add(item.evidence_id)

            service = item.service_name
            if service is None or service not in by_service:
                raise ValueError("Evidence service is not covered by the collection.")

            service_coverage = by_service[service]

            if item.collected_at != service_coverage.collected_at:
                raise ValueError("Evidence collection timestamp does not match coverage.")

            if item.observed_at is None or not (
                plan.window.start <= item.observed_at < plan.window.end
            ):
                raise ValueError("Evidence observation is outside the query window.")

            metadata = item.metadata

            if metadata.get("collection_id") != str(coverage.collection_id):
                raise ValueError("Evidence belongs to a different collection.")

            if (
                metadata.get("query_start") != plan.window.start.isoformat()
                or metadata.get("query_end") != plan.window.end.isoformat()
            ):
                raise ValueError("Evidence query metadata does not match coverage.")

            if metadata.get("limit_reached") is not service_coverage.limit_reached:
                raise ValueError("Evidence limit flag does not match coverage.")

            counts[service] += 1

        for service, service_coverage in by_service.items():
            if counts[service] != service_coverage.entry_count:
                raise ValueError("Evidence count does not match service coverage.")


type LogEvidenceCollector = Callable[[IncidentSnapshot], Awaitable[LogCollectionResult]]
