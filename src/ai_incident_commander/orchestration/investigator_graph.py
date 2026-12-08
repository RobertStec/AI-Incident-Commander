"""Standalone Investigator subgraph for read-only incident diagnostics.

The subgraph accepts an InvestigatorState in the planning phase. When nested
in the main Incident Graph, the coordinator owns intake and downstream state.
No LLM, MCP transport, standalone checkpointer, or mutating actions are used.
"""

from collections.abc import Awaitable, Callable
from copy import deepcopy
from typing import Literal, TypedDict
from uuid import UUID

from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph
from langgraph.types import RetryPolicy

from ai_incident_commander.application.evidence_collection import (
    EvidenceCollector as EvidenceCollector,
)
from ai_incident_commander.application.evidence_collection import (
    TransientEvidenceCollectionError as TransientEvidenceCollectionError,
)
from ai_incident_commander.application.log_collection_result import (
    LogCollectionResult,
    LogEvidenceCollector,
)
from ai_incident_commander.application.log_query_policy import LogQueryPolicy
from ai_incident_commander.domain.evidence import Evidence
from ai_incident_commander.orchestration.incident_state import (
    EvidenceSnapshot,
    IncidentSnapshot,
    InvestigationPlanSnapshot,
    InvestigationSource,
    InvestigatorState,
    LogCollectionRecordSnapshot,
    WorkflowPhase,
    create_investigation_plan,
    snapshot_evidence,
)
from ai_incident_commander.orchestration.log_collection_snapshot import (
    restore_log_collection_record,
    snapshot_log_collection_record,
)

# Canonical read-only ports and validation errors for diagnostic workflows.
# The parent graph re-exports them to preserve its existing public API.
type InvestigationPlanner = Callable[[IncidentSnapshot], Awaitable[InvestigationPlanSnapshot]]
type InvestigatorGraph = CompiledStateGraph[
    InvestigatorState, None, InvestigatorState, InvestigatorState
]
type CollectorNode = Literal["collect_logs", "collect_metrics"]

# The structured read-only adapter owns failure classification. Do not let a
# caller-supplied policy broaden the set of retryable errors or the attempt budget.
_STRUCTURED_LOG_RETRY_POLICY = RetryPolicy(
    initial_interval=0.5,
    backoff_factor=2.0,
    max_interval=2.0,
    max_attempts=3,
    jitter=True,
    retry_on=TransientEvidenceCollectionError,
)


class EvidenceIncidentMismatchError(ValueError):
    """A collector returned evidence belonging to a different incident."""


class InvestigatorStateUpdate(TypedDict, total=False):
    """Partial updates; evidence is combined by InvestigatorState's reducer."""

    workflow_phase: WorkflowPhase
    investigation_plan: InvestigationPlanSnapshot
    evidence: list[EvidenceSnapshot]
    log_collection: LogCollectionRecordSnapshot


async def baseline_investigation_planner(
    incident: IncidentSnapshot,
) -> InvestigationPlanSnapshot:
    """Select both currently supported read-only observation sources."""
    return create_investigation_plan(
        sources=["logs", "metrics"],
        rationale=f"Collect baseline logs and metrics for incident {incident['incident_id']}.",
    )


def _snapshots_for_incident(
    incident: IncidentSnapshot, items: list[Evidence]
) -> list[EvidenceSnapshot]:
    snapshots: list[EvidenceSnapshot] = []
    for item in items:
        if str(item.incident_id) != incident["incident_id"]:
            raise EvidenceIncidentMismatchError(
                "Collected evidence belongs to a different incident."
            )
        snapshots.append(snapshot_evidence(item))
    return snapshots


def build_investigator_graph(
    *,
    collect_logs: EvidenceCollector | None = None,
    collect_metrics: EvidenceCollector,
    collect_log_result: LogEvidenceCollector | None = None,
    log_query_policy: LogQueryPolicy | None = None,
    investigation_planner: InvestigationPlanner = baseline_investigation_planner,
    collector_retry_policy: RetryPolicy | None = None,
) -> InvestigatorGraph:
    """Compile planning -> selected collectors -> deferred aggregation.

    Input must be in `planning` with no pre-existing plan. The parent graph
    owns the intake transition. Structured logs use a fixed, bounded retry
    policy for explicitly classified transient read failures. The optional
    caller policy applies only to legacy logs and metrics; callers must
    classify those failures narrowly. Planning and aggregation are not retried.

    Supply exactly one log collector. Structured collection additionally
    requires the trusted policy used by that collector. A new investigation
    must not start with a pre-existing collection report.
    """
    if (collect_logs is None) == (collect_log_result is None):
        raise ValueError("Exactly one log collector must be configured.")
    if (collect_log_result is None) != (log_query_policy is None):
        raise ValueError("Structured log collection requires an explicit query policy.")

    async def plan_investigation(state: InvestigatorState) -> InvestigatorStateUpdate:
        if state["workflow_phase"] != "planning":
            raise ValueError("Investigation must be in the planning phase.")
        if state["investigation_plan"] is not None:
            raise ValueError("Investigation plan must be unset before planning.")
        if "log_collection" in state:
            raise ValueError("Log collection report must be unset before planning.")
        proposal = await investigation_planner(deepcopy(state["incident"]))
        plan = create_investigation_plan(
            sources=proposal["sources"], rationale=proposal["rationale"]
        )
        return {
            "investigation_plan": plan,
            "workflow_phase": "collecting_evidence",
        }

    def route_collectors(state: InvestigatorState) -> list[CollectorNode]:
        if state["workflow_phase"] != "collecting_evidence":
            raise ValueError("Routing requires the collecting_evidence phase.")
        plan = state["investigation_plan"]
        if plan is None:
            raise ValueError("Cannot route investigation without a plan.")
        validated_plan = create_investigation_plan(
            sources=plan["sources"], rationale=plan["rationale"]
        )
        destinations: dict[InvestigationSource, CollectorNode] = {
            "logs": "collect_logs",
            "metrics": "collect_metrics",
        }
        return [destinations[source] for source in validated_plan["sources"]]

    async def logs_node(state: InvestigatorState) -> InvestigatorStateUpdate:
        incident = state["incident"]
        if collect_log_result is not None:
            if log_query_policy is None:
                raise ValueError("Missing trusted log query policy.")

            expected_incident_id = UUID(incident["incident_id"])
            if str(expected_incident_id) != incident["incident_id"]:
                raise ValueError("Incident identifier must be canonical.")
            expected_plan = log_query_policy.plan_for(incident)
            result = await collect_log_result(deepcopy(incident))
            if not isinstance(result, LogCollectionResult):
                raise ValueError("Invalid structured log collection result.")
            if result.coverage.incident_id != expected_incident_id:
                raise EvidenceIncidentMismatchError(
                    "Collected evidence belongs to a different incident."
                )
            if result.coverage.plan != expected_plan:
                raise ValueError("Log collection does not match the trusted query plan.")

            evidence = [snapshot_evidence(item) for item in result.evidence]
            record = snapshot_log_collection_record(result)
            # Validate the exact serialized payload before publishing either channel.
            restore_log_collection_record(
                record, evidence, expected_incident_id=expected_incident_id
            )
            return {"evidence": evidence, "log_collection": record}

        if collect_logs is None:
            raise ValueError("Missing legacy log collector.")
        observations = await collect_logs(deepcopy(incident))
        return {"evidence": _snapshots_for_incident(incident, observations)}

    async def metrics_node(state: InvestigatorState) -> InvestigatorStateUpdate:
        incident = state["incident"]
        observations = await collect_metrics(deepcopy(incident))
        return {"evidence": _snapshots_for_incident(incident, observations)}

    def aggregate_evidence(state: InvestigatorState) -> InvestigatorStateUpdate:
        # The evidence reducer has already merged all active collector updates.
        if collect_log_result is not None:
            plan = state["investigation_plan"]
            if plan is None:
                raise ValueError("Cannot aggregate without an investigation plan.")
            if "logs" in plan["sources"]:
                if "log_collection" not in state:
                    raise ValueError("Missing structured log collection report.")
                if log_query_policy is None:
                    raise ValueError("Missing trusted log query policy.")
                restored = restore_log_collection_record(
                    state["log_collection"],
                    state["evidence"],
                    expected_incident_id=UUID(state["incident"]["incident_id"]),
                )
                if restored.coverage.plan != log_query_policy.plan_for(state["incident"]):
                    raise ValueError("Log collection does not match the trusted query plan.")
            elif "log_collection" in state:
                raise ValueError("Unexpected log collection report.")
        return {"workflow_phase": "analyzing"}

    builder: StateGraph[InvestigatorState, None, InvestigatorState, InvestigatorState] = StateGraph(
        InvestigatorState
    )
    builder.add_node("investigation_planner", plan_investigation)
    logs_retry_policy = (
        _STRUCTURED_LOG_RETRY_POLICY if collect_log_result is not None else collector_retry_policy
    )
    builder.add_node("collect_logs", logs_node, retry_policy=logs_retry_policy)
    builder.add_node("collect_metrics", metrics_node, retry_policy=collector_retry_policy)
    builder.add_node("aggregate_evidence", aggregate_evidence, defer=True)

    builder.add_edge(START, "investigation_planner")
    builder.add_conditional_edges(
        "investigation_planner",
        route_collectors,
        ["collect_logs", "collect_metrics"],
    )
    # Separate edges allow a single selected collector; defer waits for both
    # when both are active. List-form waiting edges would require both always.
    builder.add_edge("collect_logs", "aggregate_evidence")
    builder.add_edge("collect_metrics", "aggregate_evidence")
    builder.add_edge("aggregate_evidence", END)
    return builder.compile()
