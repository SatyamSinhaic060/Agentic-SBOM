from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence

import httpx

from src.ingestion.cyclonedx import SBOMValidationError, load_and_validate_sbom

DEFAULT_BASE_URL = "http://127.0.0.1:8000"


def _auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"} if token else {}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sbom-cli", description="Agentic-SBOM CLI")
    parser.add_argument(
        "--base-url",
        default=os.environ.get("SBOM_API_URL", DEFAULT_BASE_URL),
        help="Base URL of the Agentic-SBOM API",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="HTTP request timeout in seconds",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("health", help="Check API liveness via GET /healthz")

    ingest_parser = subparsers.add_parser(
        "ingest-sbom",
        help="Validate a CycloneDX 1.6 SBOM locally and submit via POST /v1/ingest/sbom",
    )
    ingest_parser.add_argument(
        "file",
        help="Path to CycloneDX 1.6 JSON file within ALLOWED_WORKSPACE_ROOT",
    )
    ingest_parser.add_argument(
        "--workspace-root",
        default=os.environ.get("ALLOWED_WORKSPACE_ROOT"),
        help="Override ALLOWED_WORKSPACE_ROOT for local validation",
    )
    ingest_parser.add_argument(
        "--token",
        default=os.environ.get("SBOM_API_TOKEN", ""),
        help="Bearer token for API authentication",
    )

    stream_parser = subparsers.add_parser(
        "stream-run",
        help="Start LangGraph reachability analysis via POST /v1/runs/stream",
    )
    stream_parser.add_argument("--sbom-id", required=True, help="Ingested SBOM identifier")
    stream_parser.add_argument("--query", default="", help="Analysis query")
    stream_parser.add_argument(
        "--token",
        default=os.environ.get("SBOM_API_TOKEN", ""),
        help="Bearer token for API authentication",
    )

    resume_parser = subparsers.add_parser(
        "resume-run",
        help="Resume an interrupted run via POST /v1/runs/{thread_id}/resume",
    )
    resume_parser.add_argument("thread_id", help="Run thread identifier")
    resume_parser.add_argument(
        "--decision",
        choices=("approve", "reject", "modify"),
        required=True,
        help="HITL decision",
    )
    resume_parser.add_argument(
        "--token",
        default=os.environ.get("SBOM_API_TOKEN", ""),
        help="Bearer token for API authentication",
    )

    audit_parser = subparsers.add_parser(
        "audit",
        help="Fetch redacted audit trail via GET /v1/runs/{thread_id}/audit",
    )
    audit_parser.add_argument("thread_id", help="Run thread identifier")
    audit_parser.add_argument(
        "--token",
        default=os.environ.get("SBOM_API_TOKEN", ""),
        help="Bearer token for API authentication",
    )
    return parser


def _cmd_health(client: httpx.Client, base_url: str) -> int:
    response = client.get(f"{base_url.rstrip('/')}/healthz")
    sys.stdout.write(f"{response.text}\n")
    return 0 if response.status_code == 200 else 1


def _cmd_ingest_sbom(
    client: httpx.Client,
    base_url: str,
    file_path: str,
    workspace_root: str | None,
    token: str,
) -> int:
    try:
        validated = load_and_validate_sbom(file_path, workspace_root=workspace_root)
    except SBOMValidationError as exc:
        sys.stderr.write(f"Validation error: {exc}\n")
        return 1

    payload = {
        "bom": validated.bom.model_dump(by_alias=True, exclude_none=True),
        "metadata": {
            "client_sha256": validated.sha256,
            "size_bytes": validated.size_bytes,
        },
    }
    response = client.post(
        f"{base_url.rstrip('/')}/v1/ingest/sbom",
        json=payload,
        headers=_auth_headers(token),
    )
    sys.stdout.write(f"{response.text}\n")
    return 0 if response.status_code in (200, 202) else 1


def _cmd_stream_run(
    client: httpx.Client,
    base_url: str,
    sbom_id: str,
    query: str,
    token: str,
) -> int:
    response = client.post(
        f"{base_url.rstrip('/')}/v1/runs/stream",
        json={"sbom_id": sbom_id, "query": query},
        headers=_auth_headers(token),
    )
    sys.stdout.write(f"{response.text}\n")
    return 0 if response.status_code == 200 else 1


def _cmd_resume_run(
    client: httpx.Client,
    base_url: str,
    thread_id: str,
    decision: str,
    token: str,
) -> int:
    response = client.post(
        f"{base_url.rstrip('/')}/v1/runs/{thread_id}/resume",
        json={"decision": decision, "payload": {}},
        headers=_auth_headers(token),
    )
    sys.stdout.write(f"{response.text}\n")
    return 0 if response.status_code == 200 else 1


def _cmd_audit(
    client: httpx.Client,
    base_url: str,
    thread_id: str,
    token: str,
) -> int:
    response = client.get(
        f"{base_url.rstrip('/')}/v1/runs/{thread_id}/audit",
        headers=_auth_headers(token),
    )
    sys.stdout.write(f"{response.text}\n")
    return 0 if response.status_code == 200 else 1


def main(
    argv: Sequence[str] | None = None,
    client: httpx.Client | None = None,
) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    owns_client = client is None
    active_client = client if client is not None else httpx.Client(timeout=args.timeout)
    try:
        if args.command == "health":
            return _cmd_health(active_client, args.base_url)
        if args.command == "ingest-sbom":
            return _cmd_ingest_sbom(
                active_client,
                args.base_url,
                args.file,
                args.workspace_root,
                args.token,
            )
        if args.command == "stream-run":
            return _cmd_stream_run(
                active_client,
                args.base_url,
                args.sbom_id,
                args.query,
                args.token,
            )
        if args.command == "resume-run":
            return _cmd_resume_run(
                active_client,
                args.base_url,
                args.thread_id,
                args.decision,
                args.token,
            )
        if args.command == "audit":
            return _cmd_audit(
                active_client,
                args.base_url,
                args.thread_id,
                args.token,
            )
        sys.stderr.write(f"{json.dumps({'error': f'Unknown command: {args.command}'})}\n")
        return 2
    except httpx.HTTPError as exc:
        sys.stderr.write(f"HTTP error: {exc}\n")
        return 1
    finally:
        if owns_client:
            active_client.close()


if __name__ == "__main__":
    raise SystemExit(main())
