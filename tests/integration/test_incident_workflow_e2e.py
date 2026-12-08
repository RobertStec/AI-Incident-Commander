"""Live end-to-end verification of the durable read-only incident workflow."""

import asyncio
import json
import os
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

import pytest
from _otlp_probe import PROBE_CANARY, PROBE_SERVICE_NAME
from langchain_core.runnables import RunnableConfig
from langgraph.types import Command

from ai_incident_commander.application.checkpoint_bootstrap import (
    postgres_checkpoint_runtime_lifespan,
)
from ai_incident_commander.application.evidence_collection import IncidentSnapshot
from ai_incident_commander.application.log_collection_result import LogCollectionResult
from ai_incident_commander.application.log_query_policy import LogQueryPolicy
from ai_incident_commander.domain.evidence import Evidence, EvidenceType
from ai_incident_commander.domain.incident import Incident
from ai_incident_commander.incident_bootstrap import incident_workflow_lifespan
from ai_incident_commander.infrastructure.checkpoint_runtime_config import (
    CheckpointRuntimeConfig,
)
from ai_incident_commander.infrastructure.observability_mcp_client import (
    ObservabilityMcpClientSettings,
)
from ai_incident_commander.observability_bootstrap import (
    ObservabilityCollectionSettings,
    observability_collection_lifespan,
)
from ai_incident_commander.orchestration.incident_state import initial_incident_state
from ai_incident_commander.orchestration.log_collection_snapshot import (
    restore_log_collection_record,
)

MAX_CREDENTIAL_PAYLOAD_BYTES = 16384

MCP_URL = "https://observability-mcp:8000/mcp"
OAUTH_ISSUER = "https://auth.aic.test:8443/realms/incidents"
CA_FILE = Path("/run/ca/dev-ca.crt")


def _prepare_credentials(directory: Path) -> tuple[Path, Path]:
    """Receive test credentials through stdin, never environment variables."""

    raw = sys.stdin.buffer.read(MAX_CREDENTIAL_PAYLOAD_BYTES + 1)

    if not raw or len(raw) > MAX_CREDENTIAL_PAYLOAD_BYTES:
        pytest.fail("Missing or oversized credential payload", pytrace=False)

    try:
        payload = json.loads(raw)
    except (ValueError, UnicodeError):
        pytest.fail("Invalid credential payload", pytrace=False)

    if not isinstance(payload, dict) or set(payload) != {
        "oauth_worker_secret",
        "checkpoint_runtime_password",
    }:
        pytest.fail("Unexpected credential payload structure", pytrace=False)

    worker_secret = payload["oauth_worker_secret"]
    runtime_password = payload["checkpoint_runtime_password"]

    if not isinstance(worker_secret, str) or not worker_secret.strip():
        pytest.fail("Invalid OAuth worker credential", pytrace=False)

    if not isinstance(runtime_password, str) or not runtime_password.strip():
        pytest.fail("Invalid checkpoint runtime credential", pytrace=False)

    worker_file = directory / "worker.secret"
    runtime_file = directory / "runtime.secret"

    for path, value in (
        (worker_file, worker_secret),
        (runtime_file, runtime_password),
    ):
        path.touch(mode=0o600, exist_ok=False)
        path.write_text(value, encoding="utf-8")

    return worker_file, runtime_file


def _matching_probe_evidence(
    result: LogCollectionResult,
    trace_id: str,
) -> list[Evidence]:
    """Find the exact controlled probe in mapped evidence."""

    matches: list[Evidence] = []

    for evidence in result.evidence:
        assert evidence.source == "observability_mcp"
        assert evidence.evidence_type is EvidenceType.LOG
        assert evidence.service_name == PROBE_SERVICE_NAME
        assert PROBE_CANARY not in evidence.summary

        sanitized = json.loads(evidence.summary)
        assert isinstance(sanitized, dict)

        if sanitized.get("trace_id") == trace_id:
            assert sanitized == {
                "redacted": True,
                "trace_id": trace_id,
            }
            matches.append(evidence)

    return matches


async def _wait_for_probe(
    settings: ObservabilityCollectionSettings,
    incident: IncidentSnapshot,
    trace_id: str,
) -> None:
    """Wait for the synthetic log to become visible through the real MCP."""

    async with observability_collection_lifespan(settings) as collect_logs:
        async with asyncio.timeout(60):
            for attempt in range(20):
                result = await collect_logs(incident)
                matches = _matching_probe_evidence(result, trace_id)

                if matches:
                    assert len(matches) == 1
                    return

                if attempt < 19:
                    await asyncio.sleep(1)

    pytest.fail("Controlled OTLP probe was not found")


def test_live_incident_workflow_persists_and_resumes() -> None:
    """Verify real MCP evidence, durable checkpoints and diagnostic HITL."""

    if os.environ.get("RUN_INCIDENT_WORKFLOW_E2E_TESTS") != "1":
        pytest.skip("Set RUN_INCIDENT_WORKFLOW_E2E_TESTS=1 to enable live incident workflow tests")

    trace_id = os.environ.get("AIC_TEST_MCP_PROBE_TRACE_ID", "")

    if re.fullmatch(r"[0-9a-f]{32}", trace_id) is None:
        pytest.fail("A valid controlled OTLP probe trace ID is required")

    if not CA_FILE.is_file():
        pytest.fail("Trusted local CA certificate is required")

    with TemporaryDirectory(prefix="aic-workflow-e2e-", dir="/tmp") as directory:
        worker_file, runtime_file = _prepare_credentials(Path(directory))

        checkpoint_config = CheckpointRuntimeConfig(
            host="postgres",
            port=5432,
            database="incident_commander",
            username="aic_checkpoint_runtime",
            password_file=runtime_file,
            sslrootcert=CA_FILE,
            connect_timeout_seconds=5,
        )

        settings = ObservabilityCollectionSettings(
            client=ObservabilityMcpClientSettings(
                server_url=MCP_URL,
                issuer_url=OAUTH_ISSUER,
                client_id="incident-worker",
                client_secret_file=worker_file,
                ca_bundle_file=CA_FILE,
                timeout_seconds=15.0,
                connect_timeout_seconds=5.0,
            ),
            query_policy=LogQueryPolicy(
                lookback=timedelta(minutes=5),
                limit_per_service=100,
            ),
        )

        now = datetime.now(UTC)

        incident = Incident(
            incident_id=uuid4(),
            title="Live incident workflow integration",
            description="Controlled MCP evidence and durable execution test",
            created_at=now,
            updated_at=now,
        )

        state = initial_incident_state(incident)
        state["incident"]["affected_services"] = [PROBE_SERVICE_NAME]

        thread_id = f"incident-workflow-e2e-{uuid4()}"

        run_config: RunnableConfig = {
            "configurable": {"thread_id": thread_id},
        }

        accepted_review = {
            "outcome": "acknowledged",
            "note": None,
        }

        metrics_calls = 0

        async def metrics(snapshot: IncidentSnapshot) -> list[Evidence]:
            nonlocal metrics_calls

            assert snapshot["incident_id"] == str(incident.incident_id)

            metrics_calls += 1
            assert metrics_calls == 1

            # Live metrics collection is outside the current test scope.
            return []

        async def scenario() -> None:
            await _wait_for_probe(settings, state["incident"], trace_id)

            print("PASS: controlled OTLP probe available through MCP")

            try:
                async with asyncio.timeout(120):
                    async with incident_workflow_lifespan(
                        checkpoint_config=checkpoint_config,
                        observability_settings=settings,
                        collect_metrics=metrics,
                        max_concurrent_executions=1,
                        enable_analysis_review=True,
                    ) as execution:
                        async with execution() as graph:
                            result = await graph.ainvoke(
                                state,
                                config=run_config,
                                durability="sync",
                            )

                            paused = await graph.aget_state(run_config)

                            assert paused.next == ("analysis_review",)
                            assert paused.values["workflow_phase"] == "analyzing"
                            assert paused.values.get("analysis_review") is None
                            assert len(result["__interrupt__"]) == 1

                            collected = restore_log_collection_record(
                                paused.values["log_collection"],
                                paused.values["evidence"],
                                expected_incident_id=incident.incident_id,
                            )

                            assert collected.coverage.plan == (
                                settings.query_policy.plan_for(state["incident"])
                            )

                            matches = _matching_probe_evidence(collected, trace_id)

                            assert len(matches) == 1
                            assert metrics_calls == 1

                            assert PROBE_CANARY not in json.dumps(paused.values)

                            print("PASS: live MCP evidence and redaction")
                            print("PASS: structured log coverage")
                            print("PASS: diagnostic HITL interrupt")

                        # A fresh execution owns a new saver and compiled graph.
                        async with execution() as graph:
                            restored = await graph.aget_state(run_config)

                            assert restored.values == paused.values
                            assert restored.next == paused.next
                            assert metrics_calls == 1

                            print("PASS: PostgreSQL checkpoint restored")

                            resumed = await graph.ainvoke(
                                Command(resume=accepted_review),
                                config=run_config,
                                durability="sync",
                            )

                            assert resumed["analysis_review"] == accepted_review
                            assert resumed["evidence"] == paused.values["evidence"]
                            assert resumed["log_collection"] == paused.values["log_collection"]
                            assert metrics_calls == 1

                            print("PASS: workflow resumed with preserved evidence")

                        # Verify that the completed review is also durable.
                        async with execution() as graph:
                            finished = await graph.aget_state(run_config)

                            assert finished.next == ()
                            assert finished.values["analysis_review"] == accepted_review
                            assert finished.values["evidence"] == paused.values["evidence"]
                            assert (
                                finished.values["log_collection"] == paused.values["log_collection"]
                            )
                            assert metrics_calls == 1

                            print("PASS: final workflow state persisted")

            finally:
                async with postgres_checkpoint_runtime_lifespan(
                    config=checkpoint_config,
                ) as saver:
                    await saver.adelete_thread(thread_id)

                print("PASS: test checkpoint cleanup")

        asyncio.run(scenario())
