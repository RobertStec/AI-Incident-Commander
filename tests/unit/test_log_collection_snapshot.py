"""Unit tests for versioned log collection snapshots."""

from copy import deepcopy
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from json import dumps, loads
from typing import cast
from uuid import UUID, uuid5

import pytest

from ai_incident_commander.application.log_collection_coverage import (
    LogCollectionCoverage,
    ServiceLogCoverage,
)
from ai_incident_commander.application.log_collection_result import LogCollectionResult
from ai_incident_commander.application.log_query_policy import LogQueryPlan, LogQueryWindow
from ai_incident_commander.application.observability_evidence_mapper import map_logs_to_evidence
from ai_incident_commander.application.observability_mcp_contract import (
    LogsSearchResult,
    SanitizedLogEntry,
    validate_logs_search_result,
)
from ai_incident_commander.domain.evidence import Evidence, EvidenceType
from ai_incident_commander.orchestration import incident_state, log_collection_snapshot
from ai_incident_commander.orchestration.incident_state import (
    EvidenceSnapshot,
    merge_evidence,
    snapshot_evidence,
)
from ai_incident_commander.orchestration.log_collection_snapshot import (
    InvalidLogCollectionSnapshotError,
    restore_log_collection,
    restore_log_collection_record,
    snapshot_log_collection,
    snapshot_log_collection_record,
)

INCIDENT_ID = UUID(int=1)
COLLECTION_ID = UUID(int=2)

END = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
START = END - timedelta(minutes=15)
COLLECTED_AT = END + timedelta(seconds=1)
TIMESTAMP_NS = 1796039700123456789

PLAN = LogQueryPlan(
    services=("checkout", "payments"),
    window=LogQueryWindow(start=START, end=END),
    limit_per_service=2,
)


def _build_result(
    checkout_count: int = 2,
    payments_count: int = 0,
    *,
    line: str = "HTTP 500",
    collection_id: UUID = COLLECTION_ID,
) -> LogCollectionResult:
    evidence: list[Evidence] = []
    reports: list[ServiceLogCoverage] = []

    for index, (service, count) in enumerate(
        zip(
            PLAN.services,
            (checkout_count, payments_count),
            strict=True,
        )
    ):
        collected_at = COLLECTED_AT + timedelta(seconds=index)

        raw = LogsSearchResult(
            service_name=service,
            start=START,
            end=END,
            entries=[
                SanitizedLogEntry(
                    timestamp_ns=TIMESTAMP_NS,
                    line=line,
                )
                for _ in range(count)
            ],
            limit_reached=count == PLAN.limit_per_service,
        )

        validated = validate_logs_search_result(
            raw.model_dump(mode="json"),
            expected_service=service,
            expected_start=START,
            expected_end=END,
            expected_limit=PLAN.limit_per_service,
        )

        evidence.extend(
            map_logs_to_evidence(
                validated,
                incident_id=INCIDENT_ID,
                collection_id=collection_id,
                collected_at=collected_at,
            )
        )

        reports.append(
            ServiceLogCoverage(
                service_name=service,
                collected_at=collected_at,
                entry_count=len(validated.entries),
                limit_reached=validated.limit_reached,
            )
        )

    return LogCollectionResult(
        evidence=tuple(evidence),
        coverage=LogCollectionCoverage(
            incident_id=INCIDENT_ID,
            collection_id=collection_id,
            plan=PLAN,
            service_results=tuple(reports),
        ),
    )


def test_snapshot_preserves_version_identity_and_query_plan() -> None:
    result = _build_result()
    snapshot = snapshot_log_collection(result)

    assert snapshot["schema_version"] == 1
    assert type(snapshot["schema_version"]) is int

    coverage = snapshot["coverage"]

    assert coverage["incident_id"] == str(INCIDENT_ID)
    assert coverage["collection_id"] == str(COLLECTION_ID)

    assert coverage["plan"] == {
        "services": ["checkout", "payments"],
        "start": START.isoformat(),
        "end": END.isoformat(),
        "limit_per_service": 2,
    }


def test_snapshot_preserves_empty_and_limited_service_coverage() -> None:
    snapshot = snapshot_log_collection(_build_result())

    assert snapshot["coverage"]["service_results"] == [
        {
            "service_name": "checkout",
            "collected_at": COLLECTED_AT.isoformat(),
            "entry_count": 2,
            "limit_reached": True,
        },
        {
            "service_name": "payments",
            "collected_at": (COLLECTED_AT + timedelta(seconds=1)).isoformat(),
            "entry_count": 0,
            "limit_reached": False,
        },
    ]


def test_snapshot_preserves_evidence_identity_and_provenance() -> None:
    result = _build_result()
    snapshot = snapshot_log_collection(result)

    assert snapshot["evidence"] == [snapshot_evidence(item) for item in result.evidence]

    first, second = snapshot["evidence"]

    assert first["evidence_id"] != second["evidence_id"]
    assert first["source_reference"] == second["source_reference"]
    assert first["metadata"]["timestamp_ns"] == str(TIMESTAMP_NS)
    assert first["metadata"]["collection_id"] == str(COLLECTION_ID)
    assert first["metadata"]["occurrence"] == 1
    assert second["metadata"]["occurrence"] == 2


def test_snapshot_preserves_all_empty_collection() -> None:
    result = _build_result(0, 0)
    snapshot = snapshot_log_collection(result)

    assert snapshot["evidence"] == []
    assert len(snapshot["coverage"]["service_results"]) == 2

    assert all(
        item["entry_count"] == 0 and item["limit_reached"] is False
        for item in snapshot["coverage"]["service_results"]
    )


def test_snapshot_supports_strict_json_round_trip() -> None:
    snapshot = snapshot_log_collection(_build_result(2, 1))

    encoded = dumps(
        snapshot,
        allow_nan=False,
        ensure_ascii=False,
    )

    assert loads(encoded) == snapshot


def test_snapshot_is_deterministic_and_detached_from_result() -> None:
    result = _build_result()

    first = snapshot_log_collection(result)
    second = snapshot_log_collection(result)

    assert first == second

    first["coverage"]["plan"]["services"].append("inventory")
    first["coverage"]["service_results"][0]["entry_count"] = 0
    first["evidence"][0]["metadata"]["timestamp_ns"] = "modified"
    first["evidence"].clear()

    assert snapshot_log_collection(result) == second

    assert result.coverage.plan.services == ("checkout", "payments")
    assert result.coverage.service_results[0].entry_count == 2
    assert len(result.evidence) == 2
    assert result.evidence[0].metadata["timestamp_ns"] == str(TIMESTAMP_NS)


@pytest.mark.parametrize(("checkout_count", "payments_count"), [(2, 0), (0, 0), (2, 1)])
def test_restore_collection_round_trip(checkout_count: int, payments_count: int) -> None:
    original = _build_result(checkout_count, payments_count)
    payload = loads(dumps(snapshot_log_collection(original), allow_nan=False))

    restored = restore_log_collection(payload, expected_incident_id=INCIDENT_ID)

    assert restored == original
    assert snapshot_log_collection(restored) == payload
    assert restored is not original
    assert restored.coverage is not original.coverage
    if original.evidence:
        assert restored.evidence[0] is not original.evidence[0]


@pytest.mark.parametrize("version", [True, 1.0, "1", 2, None])
def test_restore_rejects_unsupported_version(version: object) -> None:
    payload = cast(dict[str, object], snapshot_log_collection(_build_result()))
    payload["schema_version"] = version

    with pytest.raises(InvalidLogCollectionSnapshotError):
        restore_log_collection(payload, expected_incident_id=INCIDENT_ID)


@pytest.mark.parametrize("payload", [None, [], {}])
def test_restore_rejects_invalid_envelope(payload: object) -> None:
    with pytest.raises(InvalidLogCollectionSnapshotError):
        restore_log_collection(payload, expected_incident_id=INCIDENT_ID)


@pytest.mark.parametrize("checkout_count", [0, 2])
def test_restore_rejects_other_incident(checkout_count: int) -> None:
    payload = snapshot_log_collection(_build_result(checkout_count, 0))

    with pytest.raises(InvalidLogCollectionSnapshotError):
        restore_log_collection(payload, expected_incident_id=UUID(int=99))


def _set_value(payload: object, path: tuple[str | int, ...], value: object) -> None:
    current = payload
    for key in path[:-1]:
        if isinstance(key, int):
            current = cast(list[object], current)[key]
        else:
            current = cast(dict[str, object], current)[key]

    last = path[-1]
    if isinstance(last, int):
        cast(list[object], current)[last] = value
    else:
        cast(dict[str, object], current)[last] = value


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("coverage", "plan", "services"), ["checkout", "checkout"]),
        (("coverage", "plan", "services"), ["payments", "checkout"]),
        (("coverage", "plan", "limit_per_service"), True),
        (("coverage", "plan", "limit_per_service"), 101),
        (("coverage", "plan", "start"), "2026-11-30T11:45:00Z"),
        (("coverage", "plan", "end"), "2026-11-30T12:00:00+01:00"),
        (("coverage", "collection_id"), "invalid-uuid"),
        (("coverage", "service_results"), []),
        (("coverage", "service_results", 0, "entry_count"), "2"),
        (("coverage", "service_results", 0, "limit_reached"), 1),
        (("evidence",), []),
        (("evidence", 0, "evidence_type"), "metric"),
        (("evidence", 0, "source_reference"), "invalid-reference"),
        (("evidence", 0, "incident_id"), str(UUID(int=99))),
        (("evidence", 0, "summary"), "x" * 8193),
        (("evidence", 0, "summary"), "\ud800"),
        (("evidence", 0, "content_hash"), None),
        (("evidence", 0, "metadata", "timestamp_ns"), TIMESTAMP_NS),
        (("evidence", 0, "metadata", "timestamp_ns"), str(TIMESTAMP_NS + 1_000)),
        (("evidence", 0, "metadata", "occurrence"), True),
        (("evidence", 0, "metadata", "occurrence"), 3),
        (("evidence", 0, "metadata", "collection_id"), str(UUID(int=99))),
    ],
)
def test_restore_rejects_invalid_fields(path: tuple[str | int, ...], value: object) -> None:
    payload = snapshot_log_collection(_build_result())
    _set_value(payload, path, value)

    with pytest.raises(InvalidLogCollectionSnapshotError, match="Invalid log collection snapshot"):
        restore_log_collection(payload, expected_incident_id=INCIDENT_ID)


def test_restore_rejects_extra_and_missing_fields() -> None:
    extra = cast(dict[str, object], snapshot_log_collection(_build_result()))
    extra["unexpected"] = "synthetic-canary"
    missing = cast(dict[str, object], snapshot_log_collection(_build_result()))
    del missing["coverage"]

    nested = snapshot_log_collection(_build_result())
    nested["evidence"][0]["metadata"]["unexpected"] = "synthetic-canary"

    for payload in (extra, missing, nested):
        with pytest.raises(InvalidLogCollectionSnapshotError) as exc_info:
            restore_log_collection(payload, expected_incident_id=INCIDENT_ID)
        assert "synthetic-canary" not in str(exc_info.value)


def test_restore_is_detached_from_snapshot() -> None:
    original = _build_result()
    payload = snapshot_log_collection(original)
    restored = restore_log_collection(payload, expected_incident_id=INCIDENT_ID)

    payload["coverage"]["plan"]["services"].clear()
    payload["coverage"]["service_results"][0]["entry_count"] = 0
    payload["evidence"][0]["metadata"]["timestamp_ns"] = "modified"
    payload["evidence"].clear()

    assert restored == original


def test_restore_does_not_expose_invalid_enum_value() -> None:
    payload = snapshot_log_collection(_build_result())
    payload["evidence"][0]["evidence_type"] = "synthetic-sensitive-canary"

    with pytest.raises(InvalidLogCollectionSnapshotError) as exc_info:
        restore_log_collection(payload, expected_incident_id=INCIDENT_ID)

    assert "synthetic-sensitive-canary" not in str(exc_info.value)


@pytest.mark.parametrize("line", ["", " \t\n", "[Empty redacted log entry]", "HTTP 500"])
def test_replay_preserves_blank_and_literal_summary_identity(line: str) -> None:
    original = _build_result(line=line)
    payload = loads(dumps(snapshot_log_collection(original), allow_nan=False))
    restored = restore_log_collection(payload, expected_incident_id=INCIDENT_ID)

    assert restored == original
    for item in restored.evidence:
        assert item.content_hash == sha256(line.encode("utf-8")).hexdigest()
        if line.strip():
            assert "blank_log_line" not in item.metadata
        else:
            assert item.metadata["blank_log_line"] == line


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("evidence", 0, "summary"), "HTTP 200"),
        (("evidence", 0, "summary"), "[Empty redacted log entry]"),
        (("evidence", 0, "content_hash"), "a" * 64),
        (("evidence", 0, "source_reference"), "observability_mcp:v1:" + "a" * 64),
        (("evidence", 0, "evidence_id"), str(UUID(int=99))),
        (("evidence", 0, "metadata", "timestamp_ns"), str(TIMESTAMP_NS + 1)),
        (("evidence", 0, "metadata", "blank_log_line"), ""),
    ],
)
def test_replay_rejects_identity_tampering(path: tuple[str | int, ...], value: object) -> None:
    payload = snapshot_log_collection(_build_result())
    _set_value(payload, path, value)

    with pytest.raises(InvalidLogCollectionSnapshotError):
        restore_log_collection(payload, expected_incident_id=INCIDENT_ID)


@pytest.mark.parametrize("change", ["missing", "changed", "nonblank", "wrong_type", "too_long"])
def test_replay_rejects_invalid_blank_representation(change: str) -> None:
    payload = snapshot_log_collection(_build_result(line=" \t"))
    metadata = payload["evidence"][0]["metadata"]
    if change == "missing":
        del metadata["blank_log_line"]
    else:
        changes: dict[str, str | int] = {
            "changed": " ",
            "nonblank": "HTTP 500",
            "wrong_type": 0,
            "too_long": " " * 8193,
        }
        metadata["blank_log_line"] = changes[change]

    with pytest.raises(InvalidLogCollectionSnapshotError):
        restore_log_collection(payload, expected_incident_id=INCIDENT_ID)


def test_replay_rejects_occurrence_gap_even_with_matching_uuid() -> None:
    payload = snapshot_log_collection(_build_result(1, 0))
    item = payload["evidence"][0]
    item["metadata"]["occurrence"] = 2
    item["evidence_id"] = str(uuid5(INCIDENT_ID, f"{COLLECTION_ID}:{item['source_reference']}:2"))

    with pytest.raises(InvalidLogCollectionSnapshotError):
        restore_log_collection(payload, expected_incident_id=INCIDENT_ID)


def test_replay_rejects_rewritten_identity_with_unchanged_content() -> None:
    payload = snapshot_log_collection(_build_result(1, 0))
    item = payload["evidence"][0]
    content_hash = sha256(b"different content").hexdigest()
    fingerprint = sha256(
        dumps(
            ["observability_mcp", "checkout", str(TIMESTAMP_NS), content_hash],
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    reference = f"observability_mcp:v1:{fingerprint}"
    item["content_hash"] = content_hash
    item["source_reference"] = reference
    item["evidence_id"] = str(uuid5(INCIDENT_ID, f"{COLLECTION_ID}:{reference}:1"))

    with pytest.raises(InvalidLogCollectionSnapshotError):
        restore_log_collection(payload, expected_incident_id=INCIDENT_ID)


def test_replay_merge_is_idempotent_but_fresh_collection_is_distinct() -> None:
    original = snapshot_log_collection(_build_result(2, 1))
    payload = loads(dumps(original, allow_nan=False))
    payload["evidence"].reverse()
    restored = restore_log_collection(payload, expected_incident_id=INCIDENT_ID)
    replayed = snapshot_log_collection(restored)
    first_merge = merge_evidence([], original["evidence"])

    assert merge_evidence(first_merge, replayed["evidence"]) == first_merge
    assert len(first_merge) == 3

    fresh = snapshot_log_collection(_build_result(2, 1, collection_id=UUID(int=3)))
    combined = merge_evidence(first_merge, fresh["evidence"])
    assert len(combined) == 6
    assert {item["source_reference"] for item in combined} == {
        item["source_reference"] for item in first_merge
    }


@pytest.mark.parametrize(("checkout_count", "payments_count"), [(2, 0), (0, 0), (2, 1)])
def test_collection_record_references_evidence_without_copying_content(
    checkout_count: int,
    payments_count: int,
) -> None:
    result = _build_result(checkout_count, payments_count)
    full = snapshot_log_collection(result)
    record = snapshot_log_collection_record(result)

    assert set(record) == {"schema_version", "coverage", "evidence_ids"}
    assert record["schema_version"] == 1
    assert record["coverage"] == full["coverage"]
    assert record["evidence_ids"] == [item["evidence_id"] for item in full["evidence"]]
    assert len(record["evidence_ids"]) == checkout_count + payments_count
    assert loads(dumps(record, allow_nan=False)) == record


def test_collection_record_is_detached_from_result_and_full_snapshot() -> None:
    result = _build_result(2, 1)
    full = snapshot_log_collection(result)
    record = snapshot_log_collection_record(result)
    expected = snapshot_log_collection_record(result)

    record["coverage"]["plan"]["services"].clear()
    record["coverage"]["service_results"][0]["entry_count"] = 0
    record["evidence_ids"].clear()

    assert snapshot_log_collection_record(result) == expected
    assert full["coverage"] == expected["coverage"]
    assert len(full["evidence"]) == 3


def test_collection_record_preserves_evidence_order() -> None:
    result = _build_result(2, 1)
    reversed_result = LogCollectionResult(
        evidence=tuple(reversed(result.evidence)),
        coverage=result.coverage,
    )
    record = snapshot_log_collection_record(reversed_result)

    assert record["evidence_ids"] == [str(item.evidence_id) for item in reversed_result.evidence]


def test_coverage_snapshot_types_remain_available_from_original_module() -> None:
    assert log_collection_snapshot.LogQueryPlanSnapshot is incident_state.LogQueryPlanSnapshot
    assert (
        log_collection_snapshot.ServiceLogCoverageSnapshot
        is incident_state.ServiceLogCoverageSnapshot
    )
    assert (
        log_collection_snapshot.LogCollectionCoverageSnapshot
        is incident_state.LogCollectionCoverageSnapshot
    )


@pytest.mark.parametrize(("checkout_count", "payments_count"), [(2, 0), (0, 0), (2, 1)])
def test_restore_collection_record_round_trip(checkout_count: int, payments_count: int) -> None:
    original = _build_result(checkout_count, payments_count)
    record = loads(dumps(snapshot_log_collection_record(original), allow_nan=False))
    evidence = loads(dumps(snapshot_log_collection(original)["evidence"], allow_nan=False))

    restored = restore_log_collection_record(record, evidence, expected_incident_id=INCIDENT_ID)

    assert restored == original
    assert snapshot_log_collection_record(restored) == record
    assert restored is not original
    assert restored.coverage is not original.coverage


def _metric_snapshot() -> EvidenceSnapshot:
    return snapshot_evidence(
        Evidence(
            evidence_id=UUID(int=42),
            incident_id=INCIDENT_ID,
            evidence_type=EvidenceType.METRIC,
            source="metrics",
            source_reference="metrics:checkout:error_rate",
            summary="Elevated error rate.",
            service_name="checkout",
            observed_at=START,
            collected_at=COLLECTED_AT,
            metadata={"error_rate": 0.15},
        )
    )


@pytest.mark.parametrize("checkout_count", [0, 2])
def test_restore_record_selects_only_its_collection_from_merged_evidence(
    checkout_count: int,
) -> None:
    original = _build_result(checkout_count, 0, line=" \t")
    previous = _build_result(2, 1, collection_id=UUID(int=3))
    record = snapshot_log_collection_record(original)
    shared = merge_evidence(
        snapshot_log_collection(previous)["evidence"],
        [*snapshot_log_collection(original)["evidence"], _metric_snapshot()],
    )
    before = deepcopy(shared)

    restored = restore_log_collection_record(record, shared, expected_incident_id=INCIDENT_ID)

    assert restored == original
    assert shared == before
    assert len(shared) == checkout_count + 4


def test_restore_record_uses_reference_order_not_shared_channel_order() -> None:
    original = _build_result(2, 1)
    record = snapshot_log_collection_record(original)
    shared = list(reversed(snapshot_log_collection(original)["evidence"]))

    restored = restore_log_collection_record(record, shared, expected_incident_id=INCIDENT_ID)

    assert restored.evidence == original.evidence


@pytest.mark.parametrize("version", [True, 1.0, "1", 2, None])
def test_restore_record_rejects_unsupported_version(version: object) -> None:
    original = _build_result()
    record = snapshot_log_collection_record(original)
    _set_value(record, ("schema_version",), version)

    with pytest.raises(InvalidLogCollectionSnapshotError):
        restore_log_collection_record(
            record, snapshot_log_collection(original)["evidence"], expected_incident_id=INCIDENT_ID
        )


@pytest.mark.parametrize("record", [None, [], {}])
def test_restore_record_rejects_invalid_envelope(record: object) -> None:
    with pytest.raises(InvalidLogCollectionSnapshotError):
        restore_log_collection_record(record, [], expected_incident_id=INCIDENT_ID)


@pytest.mark.parametrize("checkout_count", [0, 2])
def test_restore_record_rejects_other_incident(checkout_count: int) -> None:
    original = _build_result(checkout_count, 0)

    with pytest.raises(InvalidLogCollectionSnapshotError):
        restore_log_collection_record(
            snapshot_log_collection_record(original),
            snapshot_log_collection(original)["evidence"],
            expected_incident_id=UUID(int=99),
        )


@pytest.mark.parametrize(
    "change",
    ["not_list", "missing", "too_many", "duplicate", "invalid_uuid", "noncanonical", "unknown"],
)
def test_restore_record_rejects_invalid_references(change: str) -> None:
    original = _build_result()
    record = snapshot_log_collection_record(original)
    shared = snapshot_log_collection(original)["evidence"]
    first, second = record["evidence_ids"]
    changes: dict[str, object] = {
        "not_list": (first, second),
        "missing": [first],
        "too_many": [first, second, first, second, first],
        "duplicate": [first, first],
        "invalid_uuid": [first, "not-a-uuid"],
        "noncanonical": [first, UUID(second).hex],
        "unknown": [first, str(UUID(int=99))],
    }
    _set_value(record, ("evidence_ids",), changes[change])

    with pytest.raises(InvalidLogCollectionSnapshotError):
        restore_log_collection_record(record, shared, expected_incident_id=INCIDENT_ID)


@pytest.mark.parametrize("shared", [None, {}, [None], [{}], ["not-an-evidence-item"]])
def test_restore_record_rejects_invalid_shared_channel(shared: object) -> None:
    record = snapshot_log_collection_record(_build_result(0, 0))

    with pytest.raises(InvalidLogCollectionSnapshotError):
        restore_log_collection_record(record, shared, expected_incident_id=INCIDENT_ID)


@pytest.mark.parametrize("conflicting", [False, True])
def test_restore_record_rejects_duplicate_shared_evidence(conflicting: bool) -> None:
    original = _build_result()
    shared = snapshot_log_collection(original)["evidence"]
    duplicate = deepcopy(shared[0])
    if conflicting:
        duplicate["summary"] = "Conflicting log content."
    shared.append(duplicate)

    with pytest.raises(InvalidLogCollectionSnapshotError):
        restore_log_collection_record(
            snapshot_log_collection_record(original), shared, expected_incident_id=INCIDENT_ID
        )


def test_restore_record_rejects_missing_shared_evidence() -> None:
    original = _build_result()
    shared = snapshot_log_collection(original)["evidence"]
    shared.pop()

    with pytest.raises(InvalidLogCollectionSnapshotError):
        restore_log_collection_record(
            snapshot_log_collection_record(original), shared, expected_incident_id=INCIDENT_ID
        )


@pytest.mark.parametrize("checkout_count", [0, 1])
def test_restore_record_rejects_unreferenced_evidence_from_same_collection(
    checkout_count: int,
) -> None:
    record = snapshot_log_collection_record(_build_result(checkout_count, 0))
    # Even a consistent smaller result must not silently hide additional logs
    # already present for its collection in the shared channel.
    shared = snapshot_log_collection(_build_result(2, 0))["evidence"]

    with pytest.raises(InvalidLogCollectionSnapshotError):
        restore_log_collection_record(record, shared, expected_incident_id=INCIDENT_ID)


def test_restore_record_rejects_foreign_collection_reference() -> None:
    original = _build_result(1, 0)
    foreign = _build_result(1, 0, collection_id=UUID(int=3))
    record = snapshot_log_collection_record(original)
    shared = snapshot_log_collection(foreign)["evidence"]
    record["evidence_ids"] = [shared[0]["evidence_id"]]

    with pytest.raises(InvalidLogCollectionSnapshotError):
        restore_log_collection_record(record, shared, expected_incident_id=INCIDENT_ID)


def test_restore_record_rejects_other_incident_in_shared_channel() -> None:
    original = _build_result(0, 0)
    metric = _metric_snapshot()
    metric["incident_id"] = str(UUID(int=99))

    with pytest.raises(InvalidLogCollectionSnapshotError):
        restore_log_collection_record(
            snapshot_log_collection_record(original), [metric], expected_incident_id=INCIDENT_ID
        )


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ((0, "summary"), "synthetic-sensitive-canary"),
        ((0, "content_hash"), "a" * 64),
        ((0, "metadata", "timestamp_ns"), str(TIMESTAMP_NS + 1)),
        ((0, "source"), "other-source"),
    ],
)
def test_restore_record_preserves_strict_identity_validation(
    path: tuple[str | int, ...],
    value: object,
) -> None:
    original = _build_result()
    shared = snapshot_log_collection(original)["evidence"]
    _set_value(shared, path, value)

    with pytest.raises(InvalidLogCollectionSnapshotError) as exc_info:
        restore_log_collection_record(
            snapshot_log_collection_record(original), shared, expected_incident_id=INCIDENT_ID
        )

    assert str(exc_info.value) == "Invalid log collection snapshot."


def test_restore_record_is_detached_from_inputs() -> None:
    original = _build_result(2, 1)
    record = snapshot_log_collection_record(original)
    shared = snapshot_log_collection(original)["evidence"]
    restored = restore_log_collection_record(record, shared, expected_incident_id=INCIDENT_ID)

    record["evidence_ids"].clear()
    record["coverage"]["plan"]["services"].clear()
    shared[0]["metadata"]["timestamp_ns"] = "changed"
    shared.clear()

    assert restored == original
