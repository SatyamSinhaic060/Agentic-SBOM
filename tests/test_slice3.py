from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from src.api.main import create_app
from src.cli import main as cli_main
from src.graph.workflow import assert_tool_allowed
from src.llm.provider import OfflineStubProvider
from src.llm.redactor import REDACTED_HOST, REDACTED_SECRET

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_SBOM = REPO_ROOT / "fixtures" / "sample_sbom.cdx.json"
SAMPLE_KEV = REPO_ROOT / "fixtures" / "sample_kev.json"
TENANT_A = {"Authorization": "Bearer tenant:alpha:alice"}
TENANT_B = {"Authorization": "Bearer tenant:beta:bob"}


def _parse_sse(text: str) -> list[dict[str, Any]]:
    return [
        json.loads(line.removeprefix("data: "))
        for line in text.splitlines()
        if line.startswith("data: ")
    ]


def test_tool_allowlist_enforced() -> None:
    assert_tool_allowed("retrieve_advisories", "advisory_store.search")
    with pytest.raises(PermissionError):
        assert_tool_allowed("retrieve_advisories", "llm.generate")
    with pytest.raises(PermissionError):
        assert_tool_allowed("unknown_node", "anything")


def test_redaction_before_llm_and_advisory_grounding() -> None:
    stub = OfflineStubProvider()
    test_app = create_app(llm_provider=stub)
    client = TestClient(test_app)

    bom = json.loads(SAMPLE_SBOM.read_text(encoding="utf-8"))
    kev = json.loads(SAMPLE_KEV.read_text(encoding="utf-8"))
    secret_key = "AKIA" + "1111222233334444"
    adv_doc = dict(kev["vulnerabilities"][0])
    adv_doc["notes"] = f"Check host db.internal with key {secret_key}"

    adv_resp = client.post("/v1/ingest/advisories", json={"documents": [adv_doc]}, headers=TENANT_A)
    assert adv_resp.status_code == 202
    assert adv_resp.json()["doc_count"] == 1

    sbom_id = client.post("/v1/ingest/sbom", json={"bom": bom}, headers=TENANT_A).json()["sbom_id"]
    stream_resp = client.post(
        "/v1/runs/stream",
        json={"sbom_id": sbom_id, "query": f"triage {secret_key} on api.corp"},
        headers=TENANT_A,
    )
    assert stream_resp.status_code == 200
    events = _parse_sse(stream_resp.text)
    assert any(e["event"] == "interrupt" for e in events)

    # Secrets and internal hostnames must be stripped BEFORE calling LLM provider
    assert secret_key not in stub.last_prompt
    assert "db.internal" not in stub.last_prompt
    assert "api.corp" not in stub.last_prompt
    assert REDACTED_SECRET in stub.last_prompt
    assert REDACTED_HOST in stub.last_prompt
    assert "<untrusted_data>" in stub.last_prompt
    assert "doc_" in stub.last_prompt
    assert "sha256" in stub.last_prompt


def test_hitl_pause_and_idempotent_resume() -> None:
    stub = OfflineStubProvider()
    client = TestClient(create_app(llm_provider=stub))

    bom = json.loads(SAMPLE_SBOM.read_text(encoding="utf-8"))
    sbom_id = client.post("/v1/ingest/sbom", json={"bom": bom}, headers=TENANT_A).json()["sbom_id"]

    stream_events = _parse_sse(
        client.post(
            "/v1/runs/stream",
            json={"sbom_id": sbom_id, "query": "check"},
            headers=TENANT_A,
        ).text
    )
    interrupt_ev = next(e for e in stream_events if e["event"] == "interrupt")
    thread_id = interrupt_ev["thread_id"]
    assert interrupt_ev["payload"]["action"] == "record_vex_findings"

    first_resume = _parse_sse(
        client.post(
            f"/v1/runs/{thread_id}/resume",
            json={"decision": "approve", "payload": {}},
            headers=TENANT_A,
        ).text
    )[0]
    assert first_resume["event"] == "result"
    assert first_resume["payload"]["idempotent_replay"] is False
    assert len(first_resume["payload"]["applied_actions"]) == 1

    second_resume = _parse_sse(
        client.post(
            f"/v1/runs/{thread_id}/resume",
            json={"decision": "approve", "payload": {}},
            headers=TENANT_A,
        ).text
    )[0]
    assert second_resume["event"] == "result"
    assert second_resume["payload"]["idempotent_replay"] is True
    assert second_resume["payload"]["applied_actions"] == first_resume["payload"]["applied_actions"]


def test_tenant_isolation_across_sbom_resume_and_audit() -> None:
    stub = OfflineStubProvider()
    client = TestClient(create_app(llm_provider=stub))

    bom = json.loads(SAMPLE_SBOM.read_text(encoding="utf-8"))
    sbom_id = client.post("/v1/ingest/sbom", json={"bom": bom}, headers=TENANT_A).json()["sbom_id"]

    # Tenant B cannot run against Tenant A's SBOM
    cross_stream = _parse_sse(
        client.post(
            "/v1/runs/stream",
            json={"sbom_id": sbom_id, "query": "cross tenant"},
            headers=TENANT_B,
        ).text
    )
    assert any(e["event"] == "error" for e in cross_stream)

    # Tenant A starts a run
    a_events = _parse_sse(
        client.post(
            "/v1/runs/stream",
            json={"sbom_id": sbom_id, "query": "tenant a only"},
            headers=TENANT_A,
        ).text
    )
    thread_id = a_events[0]["thread_id"]

    # Tenant B cannot resume Tenant A's thread
    cross_resume = client.post(
        f"/v1/runs/{thread_id}/resume",
        json={"decision": "approve", "payload": {}},
        headers=TENANT_B,
    )
    assert cross_resume.status_code == 404

    # Tenant B sees empty audit trail for Tenant A's thread
    cross_audit = client.get(f"/v1/runs/{thread_id}/audit", headers=TENANT_B)
    assert cross_audit.status_code == 200
    assert cross_audit.json()["events"] == []

    # Tenant A sees its own audit events
    a_audit = client.get(f"/v1/runs/{thread_id}/audit", headers=TENANT_A)
    assert a_audit.status_code == 200
    assert len(a_audit.json()["events"]) >= 1


def test_cli_stream_resume_and_audit(capsys: pytest.CaptureFixture[str]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/v1/runs/stream":
            return httpx.Response(200, text='data: {"event":"step","thread_id":"thr_1"}\n\n')
        if request.method == "POST" and request.url.path == "/v1/runs/thr_1/resume":
            return httpx.Response(200, text='data: {"event":"result","thread_id":"thr_1"}\n\n')
        if request.method == "GET" and request.url.path == "/v1/runs/thr_1/audit":
            return httpx.Response(200, json={"thread_id": "thr_1", "events": []})
        return httpx.Response(404)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert cli_main(["stream-run", "--sbom-id", "sbom_1", "--token", "t"], client=client) == 0
        assert "thr_1" in capsys.readouterr().out

        assert (
            cli_main(["resume-run", "thr_1", "--decision", "approve", "--token", "t"], client=client)
            == 0
        )
        assert "result" in capsys.readouterr().out

        assert cli_main(["audit", "thr_1", "--token", "t"], client=client) == 0
        assert json.loads(capsys.readouterr().out) == {"thread_id": "thr_1", "events": []}
