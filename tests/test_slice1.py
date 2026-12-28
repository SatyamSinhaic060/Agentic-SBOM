from __future__ import annotations

import hashlib
import json
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from src.api.main import app
from src.cli import main as cli_main
from src.ingestion.cyclonedx import (
    SBOMPathError,
    SBOMSizeError,
    SBOMValidationError,
    load_and_validate_sbom,
    validate_cyclonedx_bytes,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "fixtures"
SAMPLE_SBOM = FIXTURES_DIR / "sample_sbom.cdx.json"
SAMPLE_KEV = FIXTURES_DIR / "sample_kev.json"
AUTH_HEADERS = {"Authorization": "Bearer tenant:acme:alice"}


def test_healthz() -> None:
    client = TestClient(app)
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_validate_sample_sbom_fixture() -> None:
    raw = SAMPLE_SBOM.read_bytes()
    expected_sha = hashlib.sha256(raw).hexdigest()

    validated = load_and_validate_sbom(SAMPLE_SBOM, workspace_root=FIXTURES_DIR)
    assert validated.bom.bomFormat == "CycloneDX"
    assert validated.bom.specVersion == "1.6"
    assert validated.sha256 == expected_sha
    assert validated.size_bytes == len(raw)
    assert validated.component_count == 1
    assert validated.vulnerability_count == 1


def test_sbom_path_traversal_rejected(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    outside = tmp_path / "secret.json"
    outside.write_bytes(SAMPLE_SBOM.read_bytes())

    with pytest.raises(SBOMPathError):
        load_and_validate_sbom("../secret.json", workspace_root=workspace)

    with pytest.raises(SBOMPathError):
        load_and_validate_sbom(outside, workspace_root=workspace)

    escape_link = workspace / "link.json"
    escape_link.symlink_to(outside)
    with pytest.raises(SBOMPathError):
        load_and_validate_sbom("link.json", workspace_root=workspace)


def test_sbom_size_and_schema_checks() -> None:
    raw = SAMPLE_SBOM.read_bytes()
    with pytest.raises(SBOMSizeError):
        validate_cyclonedx_bytes(raw, max_bytes=16)

    with pytest.raises(SBOMValidationError):
        validate_cyclonedx_bytes(b"{not-json")

    bad_version = json.loads(raw.decode("utf-8"))
    bad_version["specVersion"] = "1.5"
    with pytest.raises(SBOMValidationError):
        validate_cyclonedx_bytes(json.dumps(bad_version).encode("utf-8"))

    bad_format = json.loads(raw.decode("utf-8"))
    bad_format["bomFormat"] = "SPDX"
    with pytest.raises(SBOMValidationError):
        validate_cyclonedx_bytes(json.dumps(bad_format).encode("utf-8"))


def test_ingest_sbom_requires_auth_and_accepts_fixture() -> None:
    client = TestClient(app)
    bom = json.loads(SAMPLE_SBOM.read_text(encoding="utf-8"))

    unauth = client.post("/v1/ingest/sbom", json={"bom": bom})
    assert unauth.status_code == 401

    resp = client.post("/v1/ingest/sbom", json={"bom": bom}, headers=AUTH_HEADERS)
    assert resp.status_code == 202
    data = resp.json()
    assert data["job_id"].startswith("job_")
    assert data["sbom_id"].startswith("sbom_")
    expected_sha = hashlib.sha256(
        json.dumps(bom, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).hexdigest()
    assert data["sha256"] == expected_sha


def test_ingest_advisories_with_kev_fixture() -> None:
    client = TestClient(app)
    kev = json.loads(SAMPLE_KEV.read_text(encoding="utf-8"))
    docs = kev["vulnerabilities"]

    resp = client.post("/v1/ingest/advisories", json={"documents": docs}, headers=AUTH_HEADERS)
    assert resp.status_code == 202
    data = resp.json()
    assert data["batch_id"].startswith("batch_")
    assert data["doc_count"] == 1


def test_runs_routes_stubs() -> None:
    client = TestClient(app)
    bom = json.loads(SAMPLE_SBOM.read_text(encoding="utf-8"))
    sbom_id = client.post("/v1/ingest/sbom", json={"bom": bom}, headers=AUTH_HEADERS).json()[
        "sbom_id"
    ]

    stream_resp = client.post(
        "/v1/runs/stream",
        json={"sbom_id": sbom_id, "query": "check requests"},
        headers=AUTH_HEADERS,
    )
    assert stream_resp.status_code == 200
    assert stream_resp.headers["content-type"].startswith("text/event-stream")
    lines = [ln for ln in stream_resp.text.splitlines() if ln.startswith("data: ")]
    first_event = json.loads(lines[0].removeprefix("data: "))
    assert first_event["event"] == "step"
    assert first_event["payload"]["sbom_id"] == sbom_id
    thread_id = first_event["thread_id"]

    resume_resp = client.post(
        f"/v1/runs/{thread_id}/resume",
        json={"decision": "approve", "payload": {}},
        headers=AUTH_HEADERS,
    )
    assert resume_resp.status_code == 200
    resume_event = json.loads(resume_resp.text.strip().removeprefix("data: "))
    assert resume_event["thread_id"] == thread_id
    assert resume_event["event"] == "result"

    audit_resp = client.get(f"/v1/runs/{thread_id}/audit", headers=AUTH_HEADERS)
    assert audit_resp.status_code == 200
    audit_body = audit_resp.json()
    assert audit_body["thread_id"] == thread_id
    assert len(audit_body["events"]) >= 1


def test_cli_health_and_ingest_sbom(capsys: pytest.CaptureFixture[str]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok"})
        if request.method == "POST" and request.url.path == "/v1/ingest/sbom":
            assert request.headers.get("Authorization") == "Bearer tenant:acme:alice"
            body = json.loads(request.content.decode("utf-8"))
            assert body["bom"]["specVersion"] == "1.6"
            return httpx.Response(
                202,
                json={"job_id": "job_cli", "sbom_id": "sbom_cli", "sha256": "abc"},
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport) as client:
        assert cli_main(["health"], client=client) == 0
        out_health = capsys.readouterr().out
        assert json.loads(out_health) == {"status": "ok"}

        rc = cli_main(
            [
                "ingest-sbom",
                str(SAMPLE_SBOM),
                "--workspace-root",
                str(FIXTURES_DIR),
                "--token",
                "tenant:acme:alice",
            ],
            client=client,
        )
        assert rc == 0
        out_ingest = capsys.readouterr().out
        assert json.loads(out_ingest)["job_id"] == "job_cli"
