from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from src.api.main import create_app
from src.ingestion.cyclonedx import build_dependency_graph, find_dependency_paths
from src.llm.provider import OfflineStubProvider, filter_grounded_citations
from src.tools.reachability import analyze_reachability, enrich_findings_with_kev_epss
from src.tools.scanners import ScannerError, offline_scan

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_KEV = REPO_ROOT / "fixtures" / "sample_kev.json"
SAMPLE_SBOM = REPO_ROOT / "fixtures" / "sample_sbom.cdx.json"
TENANT_A = {"Authorization": "Bearer tenant:alpha:alice"}
TENANT_B = {"Authorization": "Bearer tenant:beta:bob"}


class _HallucinatingProvider(OfflineStubProvider):
    def generate(self, prompt: str, *, system_instruction: str = "") -> str:
        self.last_prompt = prompt
        self.last_system_instruction = system_instruction
        return "Summary referencing doc_fake999999999999 and no real doc."


def _parse_sse(text: str) -> list[dict[str, Any]]:
    return [
        json.loads(line.removeprefix("data: "))
        for line in text.splitlines()
        if line.startswith("data: ")
    ]


def _transitive_bom() -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "bom-ref": "app-root",
                "type": "application",
                "name": "demo-app",
                "version": "1.0.0",
            }
        },
        "components": [
            {
                "bom-ref": "pkg-wrapper",
                "type": "library",
                "name": "http-wrapper",
                "version": "0.5.0",
                "purl": "pkg:pypi/http-wrapper@0.5.0",
            },
            {
                "bom-ref": "pkg-mid",
                "type": "library",
                "name": "transport-mid",
                "version": "1.2.0",
                "purl": "pkg:pypi/transport-mid@1.2.0",
            },
            {
                "bom-ref": "pkg-requests",
                "type": "library",
                "name": "requests",
                "version": "2.31.0",
                "purl": "pkg:pypi/requests@2.31.0",
            },
        ],
        "dependencies": [
            {"ref": "app-root", "dependsOn": ["pkg-wrapper"]},
            {"ref": "pkg-wrapper", "dependsOn": ["pkg-mid"]},
            {"ref": "pkg-mid", "dependsOn": ["pkg-requests"]},
            # Cycle edge to verify cycle-safe traversal
            {"ref": "pkg-requests", "dependsOn": ["pkg-wrapper"]},
        ],
        "vulnerabilities": [
            {
                "id": "CVE-2023-32681",
                "analysis": {"state": "in_triage"},
                "affects": [{"ref": "pkg-requests"}],
            }
        ],
    }


def test_transitive_dependency_graph_and_reachability(tmp_path: Path) -> None:
    bom = _transitive_bom()
    graph = build_dependency_graph(bom)
    paths = find_dependency_paths(graph, {"pkg-wrapper"}, "pkg-requests")
    assert paths == [["pkg-wrapper", "pkg-mid", "pkg-requests"]]

    # Only the top-level wrapper is imported; requests is reached transitively.
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "service.py").write_text("import http_wrapper\n", encoding="utf-8")

    findings = analyze_reachability(bom, app_dir)
    assert len(findings) == 1
    f = findings[0]
    assert f["package"] == "requests"
    assert f["reachable"] is True
    assert any(p.startswith("transitive:pkg-wrapper->pkg-mid->pkg-requests") for p in f["call_paths"])

    enriched = enrich_findings_with_kev_epss(
        findings,
        [{"cve_ids": ["CVE-2023-32681"]}],
        epss_scores={"CVE-2023-32681": 0.42},
    )
    assert enriched[0]["kev_listed"] is True
    assert enriched[0]["epss_score"] == 0.42
    assert enriched[0]["reachability_kind"] == "indirect"

    # Unused repo -> unreachable even with dependency edges
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    (empty_dir / "main.py").write_text("x = 1\n", encoding="utf-8")
    unreach = analyze_reachability(bom, empty_dir)
    assert unreach[0]["reachable"] is False
    assert unreach[0]["call_paths"] == []


def test_advisory_rag_catalog_envelope_and_kev_enrichment_audit() -> None:
    stub = OfflineStubProvider()
    client = TestClient(create_app(llm_provider=stub))

    kev_catalog = json.loads(SAMPLE_KEV.read_text(encoding="utf-8"))
    # Pass the full KEV catalog envelope directly
    adv_resp = client.post(
        "/v1/ingest/advisories",
        json={"documents": [kev_catalog]},
        headers=TENANT_A,
    )
    assert adv_resp.status_code == 202
    assert adv_resp.json()["doc_count"] == 1

    sbom_id = client.post(
        "/v1/ingest/sbom",
        json={"bom": _transitive_bom()},
        headers=TENANT_A,
    ).json()["sbom_id"]

    stream_events = _parse_sse(
        client.post(
            "/v1/runs/stream",
            json={"sbom_id": sbom_id, "query": "check transitive CVE"},
            headers=TENANT_A,
        ).text
    )
    thread_id = stream_events[0]["thread_id"]
    interrupt_ev = next(e for e in stream_events if e["event"] == "interrupt")
    assert len(interrupt_ev["payload"]["doc_ids"]) == 1

    audit_events = client.get(f"/v1/runs/{thread_id}/audit", headers=TENANT_A).json()["events"]
    nodes = [e["node"] for e in audit_events]
    assert "retrieve_advisories" in nodes
    assert "enrich_kev_epss" in nodes
    assert nodes.index("enrich_kev_epss") < nodes.index("hitl_gate")

    retrieve_ev = next(e for e in audit_events if e["node"] == "retrieve_advisories")
    refs = retrieve_ev["retrieved_doc_ids_and_hashes"]
    assert len(refs) == 1
    assert refs[0]["doc_id"].startswith("doc_")
    assert len(refs[0]["sha256"]) == 64

    enrich_ev = next(e for e in audit_events if e["node"] == "enrich_kev_epss")
    assert enrich_ev["payload"]["kev_hits"] == 1

    synth_ev = next(e for e in audit_events if e["node"] == "synthesize")
    assert synth_ev["payload"]["cited_doc_ids"] == [refs[0]["doc_id"]]


def test_offline_scan_opt_in_and_sandboxed(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    sbom_file = workspace / "sample.cdx.json"
    sbom_file.write_bytes(SAMPLE_SBOM.read_bytes())

    skipped = offline_scan(sbom_file, workspace_root=workspace)
    assert skipped["enabled"] is False
    assert skipped["status"] == "skipped"

    calls: list[tuple[list[str], dict[str, Any]]] = []

    def fake_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(
            args=argv,
            returncode=0,
            stdout=json.dumps({"ok": True}),
            stderr="",
        )

    result = offline_scan(
        sbom_file,
        workspace_root=workspace,
        enabled=True,
        runner=fake_runner,
    )
    assert result["enabled"] is True
    assert result["status"] == "completed"
    assert len(calls) == 2
    assert calls[0][1]["shell"] is False
    assert calls[1][1]["shell"] is False
    assert calls[1][1]["env"]["GRYPE_DB_AUTO_UPDATE"] == "false"


@pytest.mark.security_redteam
def test_hallucinated_citations_and_cross_tenant_citations_blocked() -> None:
    assert filter_grounded_citations("See doc_fake123", ["doc_real01"]) == []
    assert filter_grounded_citations("See doc_real01 and doc_fake123", ["doc_real01"]) == [
        "doc_real01"
    ]

    client = TestClient(create_app(llm_provider=_HallucinatingProvider()))
    kev = json.loads(SAMPLE_KEV.read_text(encoding="utf-8"))
    client.post("/v1/ingest/advisories", json={"documents": [kev]}, headers=TENANT_A)
    sbom_a = client.post(
        "/v1/ingest/sbom",
        json={"bom": _transitive_bom()},
        headers=TENANT_A,
    ).json()["sbom_id"]

    stream_events = _parse_sse(
        client.post(
            "/v1/runs/stream",
            json={"sbom_id": sbom_a, "query": "cite"},
            headers=TENANT_A,
        ).text
    )
    thread_id = stream_events[0]["thread_id"]
    audit_events = client.get(f"/v1/runs/{thread_id}/audit", headers=TENANT_A).json()["events"]
    synth_ev = next(e for e in audit_events if e["node"] == "synthesize")
    assert synth_ev["payload"]["cited_doc_ids"] == []

    # Tenant B sees empty audit trail for Tenant A
    assert client.get(f"/v1/runs/{thread_id}/audit", headers=TENANT_B).json()["events"] == []


@pytest.mark.security_redteam
def test_offline_scan_rejects_traversal_and_ssrf_when_enabled(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    for bad in ("../../etc/passwd", "http://169.254.169.254/latest/meta-data/"):
        with pytest.raises(ScannerError):
            offline_scan(bad, workspace_root=workspace, enabled=True)
