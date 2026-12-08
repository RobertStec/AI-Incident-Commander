"""Versioned JSON-compatible snapshots of successful log collections."""

from datetime import UTC, datetime, timedelta
from re import fullmatch
from typing import Literal, TypedDict, cast
from uuid import UUID

from ai_incident_commander.application.log_collection_coverage import (
    LogCollectionCoverage,
    ServiceLogCoverage,
)
from ai_incident_commander.application.log_collection_result import LogCollectionResult
from ai_incident_commander.application.log_query_policy import (
    MAX_SERVICES_PER_COLLECTION,
    LogQueryPlan,
    LogQueryWindow,
)
from ai_incident_commander.application.observability_evidence_mapper import (
    BLANK_LOG_LINE_KEY,
    EMPTY_LOG_SUMMARY,
    SOURCE,
    map_logs_to_evidence,
)
from ai_incident_commander.application.observability_mcp_contract import (
    MAX_LOG_LINE_LENGTH,
    LogsSearchResult,
    SanitizedLogEntry,
)
from ai_incident_commander.domain.evidence import Evidence, EvidenceMetadataValue, EvidenceType
from ai_incident_commander.orchestration.incident_state import (
    EvidenceSnapshot,
    LogCollectionRecordSnapshot,
    snapshot_evidence,
)
from ai_incident_commander.orchestration.incident_state import (
    LogCollectionCoverageSnapshot as LogCollectionCoverageSnapshot,
)
from ai_incident_commander.orchestration.incident_state import (
    LogQueryPlanSnapshot as LogQueryPlanSnapshot,
)
from ai_incident_commander.orchestration.incident_state import (
    ServiceLogCoverageSnapshot as ServiceLogCoverageSnapshot,
)


class LogCollectionSnapshot(TypedDict):
    """Versioned checkpoint representation of evidence and coverage."""

    schema_version: Literal[1]
    coverage: LogCollectionCoverageSnapshot
    evidence: list[EvidenceSnapshot]


def _snapshot_coverage(coverage: LogCollectionCoverage) -> LogCollectionCoverageSnapshot:
    """Serialize coverage once for both snapshot representations."""
    plan = coverage.plan
    return LogCollectionCoverageSnapshot(
        incident_id=str(coverage.incident_id),
        collection_id=str(coverage.collection_id),
        plan=LogQueryPlanSnapshot(
            services=list(plan.services),
            start=plan.window.start.isoformat(),
            end=plan.window.end.isoformat(),
            limit_per_service=plan.limit_per_service,
        ),
        service_results=[
            ServiceLogCoverageSnapshot(
                service_name=item.service_name,
                collected_at=item.collected_at.isoformat(),
                entry_count=item.entry_count,
                limit_reached=item.limit_reached,
            )
            for item in coverage.service_results
        ],
    )


def snapshot_log_collection(
    result: LogCollectionResult,
) -> LogCollectionSnapshot:
    """Serialize a validated result without regenerating its identity."""
    return LogCollectionSnapshot(
        schema_version=1,
        coverage=_snapshot_coverage(result.coverage),
        evidence=[snapshot_evidence(item) for item in result.evidence],
    )


def snapshot_log_collection_record(
    result: LogCollectionResult,
) -> LogCollectionRecordSnapshot:
    """Serialize coverage and ordered evidence IDs without copying log content."""
    return LogCollectionRecordSnapshot(
        schema_version=1,
        coverage=_snapshot_coverage(result.coverage),
        evidence_ids=[str(item.evidence_id) for item in result.evidence],
    )


class InvalidLogCollectionSnapshotError(ValueError):
    """The persisted snapshot cannot be safely reconstructed."""


def _object(value: object, keys: set[str]) -> dict[str, object]:
    if type(value) is not dict or value.keys() != keys:
        raise ValueError("Invalid snapshot object.")
    return cast(dict[str, object], value)


def _array(value: object, *, maximum: int) -> list[object]:
    if type(value) is not list or len(value) > maximum:
        raise ValueError("Invalid snapshot array.")
    return cast(list[object], value)


def _text(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("Invalid snapshot text.")
    return value


def _integer(value: object) -> int:
    if type(value) is not int:
        raise ValueError("Invalid snapshot integer.")
    return value


def _boolean(value: object) -> bool:
    if type(value) is not bool:
        raise ValueError("Invalid snapshot boolean.")
    return value


def _uuid(value: object) -> UUID:
    text = _text(value)
    parsed = UUID(text)
    if str(parsed) != text:
        raise ValueError("Noncanonical snapshot UUID.")
    return parsed


def _utc_datetime(value: object) -> datetime:
    text = _text(value)
    parsed = datetime.fromisoformat(text)
    if parsed.utcoffset() != timedelta(0) or parsed.isoformat() != text:
        raise ValueError("Noncanonical snapshot UTC timestamp.")
    return parsed.astimezone(UTC)


def _restore_coverage(value: object) -> LogCollectionCoverage:
    raw = _object(value, {"incident_id", "collection_id", "plan", "service_results"})
    plan_raw = _object(raw["plan"], {"services", "start", "end", "limit_per_service"})
    plan = LogQueryPlan(
        services=tuple(
            _text(item)
            for item in _array(plan_raw["services"], maximum=MAX_SERVICES_PER_COLLECTION)
        ),
        window=LogQueryWindow(
            start=_utc_datetime(plan_raw["start"]),
            end=_utc_datetime(plan_raw["end"]),
        ),
        limit_per_service=_integer(plan_raw["limit_per_service"]),
    )
    reports: list[ServiceLogCoverage] = []
    for value in _array(raw["service_results"], maximum=len(plan.services)):
        item = _object(value, {"service_name", "collected_at", "entry_count", "limit_reached"})
        reports.append(
            ServiceLogCoverage(
                service_name=_text(item["service_name"]),
                collected_at=_utc_datetime(item["collected_at"]),
                entry_count=_integer(item["entry_count"]),
                limit_reached=_boolean(item["limit_reached"]),
            )
        )
    return LogCollectionCoverage(
        incident_id=_uuid(raw["incident_id"]),
        collection_id=_uuid(raw["collection_id"]),
        plan=plan,
        service_results=tuple(reports),
    )


def _restore_evidence(value: object, *, plan: LogQueryPlan) -> Evidence:
    raw = _object(
        value,
        {
            "evidence_id",
            "incident_id",
            "evidence_type",
            "source",
            "source_reference",
            "summary",
            "service_name",
            "observed_at",
            "collected_at",
            "artifact_reference",
            "content_hash",
            "metadata",
        },
    )
    metadata_keys = {
        "collection_id",
        "timestamp_ns",
        "occurrence",
        "query_start",
        "query_end",
        "limit_reached",
    }
    raw_metadata = raw["metadata"]
    if type(raw_metadata) is dict and BLANK_LOG_LINE_KEY in raw_metadata:
        metadata_keys.add(BLANK_LOG_LINE_KEY)
    metadata = _object(raw_metadata, metadata_keys)
    timestamp_ns = _text(metadata["timestamp_ns"])
    if fullmatch(r"(?:0|[1-9][0-9]{0,20})", timestamp_ns) is None:
        raise ValueError("Invalid observation nanoseconds.")

    observed_at = _utc_datetime(raw["observed_at"])
    epoch = datetime(1970, 1, 1, tzinfo=UTC)
    if epoch + timedelta(microseconds=int(timestamp_ns) // 1_000) != observed_at:
        raise ValueError("Inconsistent observation timestamp.")

    occurrence = _integer(metadata["occurrence"])
    if not 1 <= occurrence <= plan.limit_per_service:
        raise ValueError("Invalid observation occurrence.")

    source_reference = _text(raw["source_reference"])
    if fullmatch(rf"{SOURCE}:v1:[0-9a-f]{{64}}", source_reference) is None:
        raise ValueError("Invalid log source reference.")

    summary = _text(raw["summary"])
    if len(summary) > MAX_LOG_LINE_LENGTH:
        raise ValueError("Snapshot log exceeds maximum length.")
    summary.encode("utf-8")
    if raw["artifact_reference"] is not None:
        raise ValueError("Unexpected log artifact reference.")

    restored_metadata: dict[str, EvidenceMetadataValue] = {
        "collection_id": _text(metadata["collection_id"]),
        "timestamp_ns": timestamp_ns,
        "occurrence": occurrence,
        "query_start": _text(metadata["query_start"]),
        "query_end": _text(metadata["query_end"]),
        "limit_reached": _boolean(metadata["limit_reached"]),
    }
    if BLANK_LOG_LINE_KEY in metadata:
        blank_line = _text(metadata[BLANK_LOG_LINE_KEY])
        if (
            len(blank_line) > MAX_LOG_LINE_LENGTH
            or blank_line.strip()
            or summary != EMPTY_LOG_SUMMARY
        ):
            raise ValueError("Invalid blank log representation.")
        blank_line.encode("utf-8")
        restored_metadata[BLANK_LOG_LINE_KEY] = blank_line

    return Evidence(
        evidence_id=_uuid(raw["evidence_id"]),
        incident_id=_uuid(raw["incident_id"]),
        evidence_type=EvidenceType(_text(raw["evidence_type"])),
        source=_text(raw["source"]),
        source_reference=source_reference,
        summary=summary,
        service_name=_text(raw["service_name"]),
        observed_at=observed_at,
        collected_at=_utc_datetime(raw["collected_at"]),
        artifact_reference=None,
        content_hash=_text(raw["content_hash"]),
        metadata=restored_metadata,
    )


def _validate_replay_identity(result: LogCollectionResult) -> None:
    """Recompute v1 identities from sanitized entries, without external I/O."""
    coverage = result.coverage
    entries: dict[str, list[SanitizedLogEntry]] = {
        service: [] for service in coverage.plan.services
    }
    for item in result.evidence:
        if item.service_name is None:
            raise ValueError("Missing replay service.")
        line = _text(item.metadata.get(BLANK_LOG_LINE_KEY, item.summary))
        timestamp_ns = int(_text(item.metadata["timestamp_ns"]))
        entries[item.service_name].append(SanitizedLogEntry(timestamp_ns=timestamp_ns, line=line))

    expected: dict[UUID, Evidence] = {}
    for report in coverage.service_results:
        # Structure, query bounds and entry counts were checked during restoration.
        logs = LogsSearchResult(
            service_name=report.service_name,
            start=coverage.plan.window.start,
            end=coverage.plan.window.end,
            entries=entries[report.service_name],
            limit_reached=report.limit_reached,
        )
        for item in map_logs_to_evidence(
            logs,
            incident_id=coverage.incident_id,
            collection_id=coverage.collection_id,
            collected_at=report.collected_at,
        ):
            expected[item.evidence_id] = item

    actual = {item.evidence_id: item for item in result.evidence}
    if actual != expected:
        raise ValueError("Log replay identity mismatch.")


def _restore_snapshot_coverage(
    raw: dict[str, object],
    *,
    expected_incident_id: UUID,
) -> LogCollectionCoverage:
    if _integer(raw["schema_version"]) != 1:
        raise ValueError("Unsupported snapshot version.")

    coverage = _restore_coverage(raw["coverage"])
    if coverage.incident_id != expected_incident_id:
        raise ValueError("Snapshot belongs to another incident.")
    return coverage


def _restore_result(
    coverage: LogCollectionCoverage,
    items: list[object],
) -> LogCollectionResult:
    if len(items) != coverage.total_entries:
        raise ValueError("Snapshot evidence count mismatch.")

    result = LogCollectionResult(
        coverage=coverage,
        evidence=tuple(_restore_evidence(item, plan=coverage.plan) for item in items),
    )
    _validate_replay_identity(result)
    return result


def restore_log_collection(
    snapshot: object,
    *,
    expected_incident_id: UUID,
) -> LogCollectionResult:
    """Restore the v1 collector snapshot using strict types and domain invariants."""
    try:
        raw = _object(snapshot, {"schema_version", "coverage", "evidence"})
        coverage = _restore_snapshot_coverage(raw, expected_incident_id=expected_incident_id)
        items = _array(raw["evidence"], maximum=coverage.plan.max_entries)
        return _restore_result(coverage, items)
    except (ValueError, OverflowError):
        raise InvalidLogCollectionSnapshotError("Invalid log collection snapshot.") from None


def _resolve_record_evidence(
    evidence: object,
    *,
    coverage: LogCollectionCoverage,
    evidence_ids: list[UUID],
) -> list[object]:
    """Resolve ordered references against a single incident's shared evidence channel."""
    if type(evidence) is not list:
        raise ValueError("Invalid shared evidence channel.")

    wanted = set(evidence_ids)
    seen: set[UUID] = set()
    selected: dict[UUID, object] = {}
    collection_id = str(coverage.collection_id)

    for value in cast(list[object], evidence):
        if type(value) is not dict:
            raise ValueError("Invalid shared evidence item.")
        item = cast(dict[str, object], value)
        evidence_id = _uuid(item.get("evidence_id"))
        if evidence_id in seen:
            raise ValueError("Duplicate shared evidence ID.")
        seen.add(evidence_id)

        if _uuid(item.get("incident_id")) != coverage.incident_id:
            raise ValueError("Shared evidence belongs to another incident.")

        source = _text(item.get("source"))
        metadata = item.get("metadata")
        if type(metadata) is not dict:
            raise ValueError("Invalid shared evidence metadata.")

        if evidence_id in wanted:
            selected[evidence_id] = value
        elif source == SOURCE and metadata.get("collection_id") == collection_id:
            raise ValueError("Unreferenced evidence from the recorded collection.")

    if selected.keys() != wanted:
        raise ValueError("Missing referenced collection evidence.")

    return [selected[evidence_id] for evidence_id in evidence_ids]


def restore_log_collection_record(
    record: object,
    evidence: object,
    *,
    expected_incident_id: UUID,
) -> LogCollectionResult:
    """Restore a compact v1 record without external I/O or mutating graph state.

    The evidence channel may include other sources and earlier collections for
    the same incident. Only referenced logs undergo full log replay validation.
    """
    try:
        raw = _object(record, {"schema_version", "coverage", "evidence_ids"})
        coverage = _restore_snapshot_coverage(raw, expected_incident_id=expected_incident_id)
        references = _array(raw["evidence_ids"], maximum=coverage.plan.max_entries)
        if len(references) != coverage.total_entries:
            raise ValueError("Snapshot evidence reference count mismatch.")

        evidence_ids = [_uuid(value) for value in references]
        if len(set(evidence_ids)) != len(evidence_ids):
            raise ValueError("Duplicate collection evidence reference.")

        items = _resolve_record_evidence(
            evidence,
            coverage=coverage,
            evidence_ids=evidence_ids,
        )
        return _restore_result(coverage, items)
    except (ValueError, OverflowError):
        raise InvalidLogCollectionSnapshotError("Invalid log collection snapshot.") from None
