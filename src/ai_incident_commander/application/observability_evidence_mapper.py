"""Map validated Observability MCP logs to immutable incident evidence."""

from collections import Counter
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from json import dumps
from uuid import UUID, uuid5

from ai_incident_commander.application.observability_mcp_contract import LogsSearchResult
from ai_incident_commander.domain.evidence import Evidence, EvidenceMetadataValue, EvidenceType

SOURCE = "observability_mcp"
EMPTY_LOG_SUMMARY = "[Empty redacted log entry]"
BLANK_LOG_LINE_KEY = "blank_log_line"
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def map_logs_to_evidence(
    result: LogsSearchResult,
    *,
    incident_id: UUID,
    collection_id: UUID,
    collected_at: datetime,
) -> list[Evidence]:
    """Map an already validated result using an explicit collection identity.

    Replay the same result with the same collection ID and timestamp.
    A fresh retrieval must use a new collection ID.
    """
    if collected_at.utcoffset() != timedelta(0):
        raise ValueError("Collection timestamp must use UTC.")

    collected_at = collected_at.astimezone(UTC)
    occurrences: Counter[str] = Counter()
    evidence: list[Evidence] = []

    for entry in sorted(result.entries, key=lambda item: (item.timestamp_ns, item.line)):
        content_hash = sha256(entry.line.encode("utf-8")).hexdigest()
        identity = dumps(
            [SOURCE, result.service_name, str(entry.timestamp_ns), content_hash],
            separators=(",", ":"),
        )
        fingerprint = sha256(identity.encode("utf-8")).hexdigest()
        source_reference = f"{SOURCE}:v1:{fingerprint}"

        occurrences[source_reference] += 1
        occurrence = occurrences[source_reference]
        evidence_id = uuid5(
            incident_id,
            f"{collection_id}:{source_reference}:{occurrence}",
        )

        metadata: dict[str, EvidenceMetadataValue] = {
            "collection_id": str(collection_id),
            "timestamp_ns": str(entry.timestamp_ns),
            "occurrence": occurrence,
            "query_start": result.start.isoformat(),
            "query_end": result.end.isoformat(),
            "limit_reached": result.limit_reached,
        }
        is_blank = not entry.line.strip()
        if is_blank:
            # Preserve the exact sanitized whitespace for replay hash verification.
            metadata[BLANK_LOG_LINE_KEY] = entry.line

        evidence.append(
            Evidence(
                evidence_id=evidence_id,
                incident_id=incident_id,
                evidence_type=EvidenceType.LOG,
                source=SOURCE,
                source_reference=source_reference,
                service_name=result.service_name,
                summary=EMPTY_LOG_SUMMARY if is_blank else entry.line,
                observed_at=_EPOCH + timedelta(microseconds=entry.timestamp_ns // 1_000),
                collected_at=collected_at,
                content_hash=content_hash,
                metadata=metadata,
            )
        )

    return evidence
