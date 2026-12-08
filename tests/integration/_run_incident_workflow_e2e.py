"""Run the durable incident workflow against local infrastructure."""

import json
import secrets
import subprocess
import sys
from pathlib import Path

import httpx
from _run_observability_mcp_client_tests import (
    PROJECT_ROOT,
    WORKER_SECRET_FILE,
    read_otlp_password,
    submit_probe,
)

TEST_FILE = "tests/integration/test_incident_workflow_e2e.py"

RUNTIME_SECRET_FILE = (
    Path.home()
    / ".config"
    / "ai-incident-commander"
    / "postgres"
    / "secrets"
    / "checkpoint-runtime.secret"
)

MAX_CREDENTIAL_PAYLOAD_BYTES = 16384


def prepare_credentials() -> bytes:
    """Prepare credentials for transport through container stdin."""

    worker_secret = WORKER_SECRET_FILE.read_text(encoding="utf-8")
    runtime_password = RUNTIME_SECRET_FILE.read_text(encoding="utf-8")

    if not worker_secret.strip() or not runtime_password.strip():
        raise ValueError("Required integration credential is empty.")

    payload = json.dumps(
        {
            "oauth_worker_secret": worker_secret,
            "checkpoint_runtime_password": runtime_password,
        }
    ).encode("utf-8")

    if len(payload) > MAX_CREDENTIAL_PAYLOAD_BYTES:
        raise ValueError("Integration credential payload is oversized.")

    return payload


def run_integration_test(trace_id: str, credentials: bytes) -> int:
    """Execute the isolated incident workflow integration container."""

    command = [
        "docker",
        "compose",
        "--env-file",
        ".env",
        "-f",
        "compose.integration-tests.yaml",
        "--profile",
        "integration",
        "run",
        "--rm",
        "--no-deps",
        "-T",
        "-e",
        "RUN_INCIDENT_WORKFLOW_E2E_TESTS=1",
        "-e",
        f"AIC_TEST_MCP_PROBE_TRACE_ID={trace_id}",
        "incident-workflow-e2e",
        "-v",
        "-s",
        "-p",
        "no:cacheprovider",
        "--tb=short",
        TEST_FILE,
    ]

    result = subprocess.run(
        command,
        cwd=PROJECT_ROOT,
        input=credentials,
        check=False,
    )

    return result.returncode


def main() -> int:
    """Submit controlled evidence and execute the live workflow test."""

    try:
        credentials = prepare_credentials()
        trace_id = secrets.token_hex(16)

        password = read_otlp_password()

        try:
            submit_probe(trace_id, password)
        finally:
            del password

        print(
            f"Controlled probe trace ID: {trace_id}",
            flush=True,
        )

        try:
            return run_integration_test(trace_id, credentials)
        finally:
            del credentials

    except httpx.HTTPError:
        print(
            "OTLP transport request failed.",
            file=sys.stderr,
        )
        return 1

    except (OSError, ValueError, EOFError, Warning):
        print(
            "Integration test preparation or execution failed.",
            file=sys.stderr,
        )
        return 1

    except KeyboardInterrupt:
        print(
            "\nIntegration test execution interrupted.",
            file=sys.stderr,
        )
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
