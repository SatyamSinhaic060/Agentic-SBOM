from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from src.api.main import create_app
from src.llm.provider import OfflineStubProvider

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_SBOM = REPO_ROOT / "fixtures" / "sample_sbom.cdx.json"
SAMPLE_KEV = REPO_ROOT / "fixtures" / "sample_kev.json"
AUTH_HEADERS = {"Authorization": "Bearer tenant:acme:auditor"}

REQUIRED_AUDIT_FIELDS = {
    "request_id",
    "tenant_id",
    "retrieved_doc_ids_and_hashes",
    "tool_name",
    "policy_decision",
    "latency_ms",
}


def _parse_sse(text: str) -> list[dict[str, Any]]:
    return [
        json.loads(line.removeprefix("data: "))
        for line in text.splitlines()
        if line.startswith("data: ")
    ]


def test_audit_events_match_required_schema_and_redact_secrets() -> None:
    client = TestClient(create_app(llm_provider=OfflineStubProvider()))
    bom = json.loads(SAMPLE_SBOM.read_text(encoding="utf-8"))
    kev = json.loads(SAMPLE_KEV.read_text(encoding="utf-8"))

    secret_token = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2"
    client.post("/v1/ingest/advisories", json={"documents": kev["vulnerabilities"]}, headers=AUTH_HEADERS)
    sbom_id = client.post("/v1/ingest/sbom", json={"bom": bom}, headers=AUTH_HEADERS).json()[
        "sbom_id"
    ]

    stream_events = _parse_sse(
        client.post(
            "/v1/runs/stream",
            json={"sbom_id": sbom_id, "query": f"inspect db.internal token={secret_token}"},
            headers=AUTH_HEADERS,
        ).text
    )
    thread_id = stream_events[0]["thread_id"]

    client.post(
        f"/v1/runs/{thread_id}/resume",
        json={"decision": "approve", "payload": {}},
        headers=AUTH_HEADERS,
    )

    audit_resp = client.get(f"/v1/runs/{thread_id}/audit", headers=AUTH_HEADERS)
    assert audit_resp.status_code == 200
    events = audit_resp.json()["events"]
    assert len(events) >= 4

    serialized = json.dumps(events)
    assert secret_token not in serialized
    assert "db.internal" not in serialized

    for event in events:
        assert REQUIRED_AUDIT_FIELDS.issubset(event.keys())
        assert event["request_id"].startswith("req_")
        assert event["tenant_id"] == "acme"
        assert isinstance(event["retrieved_doc_ids_and_hashes"], list)
        assert isinstance(event["tool_name"], str) and event["tool_name"]
        assert event["policy_decision"] in {"allow", "deny", "interrupt", "skip"}
        assert isinstance(event["latency_ms"], (int, float)) and event["latency_ms"] >= 0.0
