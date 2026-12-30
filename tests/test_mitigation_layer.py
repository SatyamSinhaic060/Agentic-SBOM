from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from src.api.main import create_app
from src.ingestion.cyclonedx import evaluate_staleness_and_provenance
from src.ingestion.grype import load_grype_report, normalize_grype_matches
from src.llm.provider import OfflineStubProvider
from src.tools.reachability import (
    analyze_grype_findings_reachability,
    classify_reachability_buckets,
    validate_vex_waiver,
)
from src.tools.triage import (
    build_triage_summary,
    deduplicate_advisory_refs,
    format_compact_audit_export,
    render_triage_markdown,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_KEV = REPO_ROOT / "fixtures" / "sample_kev.json"
AUTH_HEADERS = {"Authorization": "Bearer tenant:acme:secops"}


def _parse_sse(text: str) -> list[dict[str, Any]]:
    return [
        json.loads(line.removeprefix("data: "))
        for line in text.splitlines()
        if line.startswith("data: ")
    ]


def _sample_grype_report(db_built_at: str) -> dict[str, Any]:
    return {
        "descriptor": {
            "name": "grype",
            "version": "0.86.0",
            "db": {"built": db_built_at},
        },
        "matches": [
            {
                "vulnerability": {
                    "id": "CVE-2023-32681",
                    "severity": "High",
                    "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2023-32681",
                    "fix": {"state": "fixed"},
                },
                "artifact": {
                    "name": "requests",
                    "version": "2.31.0",
                    "type": "python",
                    "purl": "pkg:pypi/requests@2.31.0",
                },
                "matchDetails": [{"type": "exact-direct-match"}],
            },
            {
                "vulnerability": {
                    "id": "CVE-2024-0001",
                    "severity": "Medium",
                    "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
                    "fix": {"state": "not-fixed"},
                },
                "artifact": {
                    "name": "stdlib",
                    "version": "go1.22.0",
                    "type": "go-module",
                    "language": "go",
                    "purl": "",
                },
                "matchDetails": [{"type": "cpe-match"}],
            },
            {
                "vulnerability": {
                    "id": "CVE-2024-0002",
                    "severity": "Low",
                    "dataSource": "",
                    "fix": {"state": "unknown"},
                },
                "artifact": {
                    "name": "legacy-lib",
                    "version": "",
                    "type": "unknown",
                    "purl": "pkg:generic/legacy-lib",
                },
                "matchDetails": [{"type": "cpe-match"}],
            },
        ],
    }


def _bom_without_vulns() -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": "2020-01-01T00:00:00Z",
            "component": {
                "bom-ref": "app-root",
                "type": "application",
                "name": "demo-app",
                "version": "1.0.0",
            },
        },
        "components": [
            {
                "bom-ref": "pkg-wrapper",
                "type": "library",
                "name": "http-wrapper",
                "version": "0.1.0",
                "purl": "pkg:pypi/http-wrapper@0.1.0",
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
            {"ref": "pkg-wrapper", "dependsOn": ["pkg-requests"]},
        ],
        "vulnerabilities": [],
    }


def test_grype_normalization_and_quarantine(tmp_path: Path) -> None:
    report = _sample_grype_report("2026-12-29T00:00:00Z")
    normalized, quarantined, built_at = normalize_grype_matches(report)

    assert built_at == "2026-12-29T00:00:00Z"
    assert len(normalized) == 3
    # Ambiguous entries are quarantined as needs_review, never silently dropped.
    assert len(quarantined) == 2

    req_item = normalized[0]
    assert req_item["cve_id"] == "CVE-2023-32681"
    assert req_item["severity"] == "high"
    assert req_item["fix_state"] == "fixed"
    assert req_item["match_confidence"] == "high"
    assert req_item["needs_review"] is False

    stdlib_item = normalized[1]
    assert stdlib_item["needs_review"] is True
    assert stdlib_item["match_confidence"] == "low"
    assert "missing_purl" in stdlib_item["review_reasons"]
    assert "go_stdlib_or_binary_fallback" in stdlib_item["review_reasons"]
    assert "cpe_only_match" in stdlib_item["review_reasons"]

    legacy_item = normalized[2]
    assert legacy_item["needs_review"] is True
    assert "missing_version" in legacy_item["review_reasons"]
    assert "cpe_only_match" in legacy_item["review_reasons"]

    # File loader respects ALLOWED_WORKSPACE_ROOT
    report_file = tmp_path / "grype.json"
    report_file.write_text(json.dumps(report), encoding="utf-8")
    loaded, loaded_q, _ = load_grype_report("grype.json", workspace_root=tmp_path)
    assert len(loaded) == 3
    assert len(loaded_q) == 2


def test_staleness_and_missing_provenance_fail_closed() -> None:
    now = datetime(2026, 12, 30, 0, 0, tzinfo=UTC)
    old_db = (now - timedelta(hours=72)).isoformat().replace("+00:00", "Z")
    old_sbom = (now - timedelta(hours=240)).isoformat().replace("+00:00", "Z")

    stale = evaluate_staleness_and_provenance(
        {
            "sbom_generated_at": old_sbom,
            "grype_db_built_at": old_db,
            "max_db_age_hours": 48.0,
            "max_sbom_age_hours": 168.0,
        },
        now=now,
    )
    assert stale["fail_closed"] is True
    assert "missing_build_provenance" in stale["build_provenance_warnings"]
    assert "missing_build_provenance" in stale["warnings"]
    assert "stale_sbom" in stale["freshness_warnings"]
    assert "stale_vuln_db" in stale["freshness_warnings"]

    # Valid freshness timestamps without build identity keep freshness_warnings empty.
    fresh_no_build = evaluate_staleness_and_provenance(
        {
            "sbom_generated_at": (now - timedelta(hours=1)).isoformat(),
            "grype_db_built_at": (now - timedelta(hours=2)).isoformat(),
            "max_db_age_hours": 48.0,
            "max_sbom_age_hours": 168.0,
        },
        now=now,
    )
    assert fresh_no_build["fail_closed"] is False
    assert fresh_no_build["freshness_warnings"] == []
    assert fresh_no_build["build_provenance_warnings"] == ["missing_build_provenance"]

    fresh = evaluate_staleness_and_provenance(
        {
            "image_digest": "sha256:abcdef",
            "source_commit": "abc1234",
            "sbom_generated_at": (now - timedelta(hours=2)).isoformat(),
            "grype_db_built_at": (now - timedelta(hours=6)).isoformat(),
            "max_db_age_hours": 48.0,
            "max_sbom_age_hours": 168.0,
        },
        now=now,
    )
    assert fresh["fail_closed"] is False
    assert fresh["warnings"] == []


def test_finding_scoped_reachability_buckets(tmp_path: Path) -> None:
    bom = _bom_without_vulns()
    normalized, _, _ = normalize_grype_matches(_sample_grype_report("2026-12-29T00:00:00Z"))

    # Direct import of requests -> reachable_critical_high
    direct_dir = tmp_path / "direct"
    direct_dir.mkdir()
    (direct_dir / "app.py").write_text("import requests\nrequests.get('x')\n", encoding="utf-8")
    direct_joined = analyze_grype_findings_reachability(bom, normalized, source_root=direct_dir)
    direct_buckets = classify_reachability_buckets(direct_joined)
    assert len(direct_buckets["reachable_critical_high"]) == 1
    assert direct_buckets["reachable_critical_high"][0]["cve_id"] == "CVE-2023-32681"
    assert len(direct_buckets["unreferenced_or_inert"]) == 2

    # Indirect import via http_wrapper -> transitive_only
    ind_dir = tmp_path / "indirect"
    ind_dir.mkdir()
    (ind_dir / "app.py").write_text("import http_wrapper\n", encoding="utf-8")
    ind_joined = analyze_grype_findings_reachability(bom, normalized, source_root=ind_dir)
    ind_buckets = classify_reachability_buckets(ind_joined)
    assert len(ind_buckets["transitive_only"]) == 1
    assert ind_buckets["transitive_only"][0]["cve_id"] == "CVE-2023-32681"
    assert len(ind_buckets["unreferenced_or_inert"]) == 2


def test_vex_waiver_validation_and_workflow_wiring() -> None:
    now = datetime(2026, 12, 30, 0, 0, tzinfo=UTC)
    ok, reasons = validate_vex_waiver(
        {
            "owner": "secops@example.com",
            "reason": "Vulnerable path disabled by config",
            "justification": "component_not_present",
            "doc_id": "doc_grounded1",
            "expires_at": (now + timedelta(days=30)).isoformat(),
        },
        allowed_doc_ids={"doc_grounded1"},
        now=now,
    )
    assert ok is True
    assert reasons == []

    bad_ok, bad_reasons = validate_vex_waiver(
        {
            "owner": "",
            "reason": "temporary",
            "justification": "",
            "doc_id": "doc_fake",
            "expires_at": (now - timedelta(days=1)).isoformat(),
        },
        allowed_doc_ids={"doc_grounded1"},
        now=now,
    )
    assert bad_ok is False
    assert "missing_owner" in bad_reasons
    assert "missing_justification" in bad_reasons
    assert "ungrounded_doc_id" in bad_reasons
    assert "expired_waiver" in bad_reasons

    # Wire real Grype findings into workflow when CycloneDX BOM has no vulnerabilities
    client = TestClient(create_app(llm_provider=OfflineStubProvider()))
    kev = json.loads(SAMPLE_KEV.read_text(encoding="utf-8"))
    client.post("/v1/ingest/advisories", json={"documents": [kev]}, headers=AUTH_HEADERS)
    sbom_id = client.post(
        "/v1/ingest/sbom",
        json={"bom": _bom_without_vulns()},
        headers=AUTH_HEADERS,
    ).json()["sbom_id"]

    stale_db = (datetime.now(UTC) - timedelta(hours=96)).isoformat().replace("+00:00", "Z")
    stream_events = _parse_sse(
        client.post(
            "/v1/runs/stream",
            json={
                "sbom_id": sbom_id,
                "query": "triage grype matches",
                "options": {"grype_report": _sample_grype_report(stale_db)},
            },
            headers=AUTH_HEADERS,
        ).text
    )
    thread_id = stream_events[0]["thread_id"]
    assert any(e["event"] == "interrupt" for e in stream_events)

    # Attempt to emit not_affected with expired/unowned waiver -> rejected at apply_action
    resume_ev = _parse_sse(
        client.post(
            f"/v1/runs/{thread_id}/resume",
            json={
                "decision": "approve",
                "payload": {
                    "vex_status": "not_affected",
                    "waiver": {"owner": "", "expires_at": "2020-01-01T00:00:00Z"},
                },
            },
            headers=AUTH_HEADERS,
        ).text
    )[0]
    assert resume_ev["payload"]["applied_actions"] == []

    audit_events = client.get(f"/v1/runs/{thread_id}/audit", headers=AUTH_HEADERS).json()["events"]
    analyze_ev = next(
        e for e in audit_events if e["node"] == "analyze_reachability" and e["action"] == "analyze"
    )
    assert analyze_ev["payload"]["finding_count"] == 3
    assert analyze_ev["payload"]["needs_review_count"] == 2

    staleness_ev = next(e for e in audit_events if e["action"] == "staleness_check")
    assert staleness_ev["policy_decision"] == "deny"
    assert "stale_vuln_db" in staleness_ev["payload"]["warnings"]
    assert "missing_build_provenance" in staleness_ev["payload"]["build_provenance_warnings"]
    assert "stale_vuln_db" in staleness_ev["payload"]["freshness_warnings"]

    waiver_ev = next(e for e in audit_events if e["action"] == "waiver_rejected")
    assert waiver_ev["policy_decision"] == "deny"


def test_triage_summary_dedup_and_compact_audit_export() -> None:
    advisories = [
        {"doc_id": "doc_1", "sha256": "a" * 64, "cve_ids": ["CVE-2023-32681"]},
        {"doc_id": "doc_1", "sha256": "a" * 64, "cve_ids": ["CVE-2023-32681"]},
    ]
    findings = [
        {
            "cve_id": "CVE-2023-32681",
            "package": "requests",
            "version": "2.31.0",
            "severity": "high",
            "reachable": True,
            "reachability_kind": "direct",
            "kev_listed": True,
            "needs_review": False,
        }
    ]
    deduped = deduplicate_advisory_refs(advisories, findings)
    assert len(deduped) == 1
    assert deduped[0]["packages"] == ["requests"]
    assert deduped[0]["severities"] == ["high"]

    buckets = classify_reachability_buckets(findings)
    summary = build_triage_summary(
        findings,
        advisories,
        buckets=buckets,
        warnings=["stale_vuln_db"],
        needs_review=[],
    )
    assert summary["total_findings"] == 1
    assert len(summary["advisories"]) == 1
    md = render_triage_markdown(summary)
    assert "CVE-2023-32681" in md
    assert "stale_vuln_db" in md
    assert "doc_1" in md

    big_events = [
        {
            "timestamp": "2026-12-30T00:00:00Z",
            "request_id": f"req_{i}",
            "tenant_id": "acme",
            "node": "analyze",
            "action": "step",
            "tool_name": "ast.analyze",
            "policy_decision": "allow",
            "latency_ms": 1.2,
            "retrieved_doc_ids_and_hashes": [],
            "payload": {"blob": "x" * 500},
        }
        for i in range(60)
    ]
    compact = format_compact_audit_export(big_events, max_events=10, max_payload_chars=40)
    assert compact["total_events"] == 60
    assert compact["returned_events"] == 10
    assert compact["truncated"] is True
    assert compact["events"][0]["payload_preview"].endswith("...")


def test_advisory_retrieval_regression_and_zero_match_diagnostics() -> None:
    client = TestClient(create_app(llm_provider=OfflineStubProvider()))
    sbom_id = client.post(
        "/v1/ingest/sbom",
        json={"bom": _bom_without_vulns()},
        headers=AUTH_HEADERS,
    ).json()["sbom_id"]

    # Grype match uses lowercase/padded GHSA id with related CVE-2023-32681.
    grype_related = {
        "descriptor": {"name": "grype", "db": {"built": datetime.now(UTC).isoformat()}},
        "matches": [
            {
                "vulnerability": {"id": " ghsa-j8r2-6x86-q33q ", "severity": "High"},
                "relatedVulnerabilities": [{"id": " cve-2023-32681 "}],
                "artifact": {
                    "name": "requests",
                    "version": "2.31.0",
                    "purl": "pkg:pypi/requests@2.31.0",
                },
                "matchDetails": [{"type": "exact-direct-match"}],
            }
        ],
    }

    # 1. No advisories indexed yet for tenant -> explicit reason.
    ev_empty = _parse_sse(
        client.post(
            "/v1/runs/stream",
            json={
                "sbom_id": sbom_id,
                "query": "before ingest",
                "options": {"grype_report": grype_related},
            },
            headers=AUTH_HEADERS,
        ).text
    )
    t_empty = ev_empty[0]["thread_id"]
    audit_empty = client.get(f"/v1/runs/{t_empty}/audit", headers=AUTH_HEADERS).json()["events"]
    ret_empty = next(e for e in audit_empty if e["node"] == "retrieve_advisories")
    assert ret_empty["payload"]["count"] == 0
    assert ret_empty["payload"]["indexed_count"] == 0
    assert ret_empty["payload"]["reason"] == "no_advisories_indexed_for_tenant"

    # 2. Unrelated advisory indexed -> explicit no_matching_cve_ids reason.
    client.post(
        "/v1/ingest/advisories",
        json={"documents": [{"cveID": "CVE-2099-9999", "notes": "unrelated"}]},
        headers=AUTH_HEADERS,
    )
    ev_miss = _parse_sse(
        client.post(
            "/v1/runs/stream",
            json={
                "sbom_id": sbom_id,
                "query": "unrelated indexed",
                "options": {"grype_report": grype_related},
            },
            headers=AUTH_HEADERS,
        ).text
    )
    t_miss = ev_miss[0]["thread_id"]
    audit_miss = client.get(f"/v1/runs/{t_miss}/audit", headers=AUTH_HEADERS).json()["events"]
    ret_miss = next(e for e in audit_miss if e["node"] == "retrieve_advisories")
    assert ret_miss["payload"]["count"] == 0
    assert ret_miss["payload"]["indexed_count"] == 1
    assert ret_miss["payload"]["reason"] == "no_matching_cve_ids"

    # 3. Matching KEV ingested for same tenant -> non-empty doc_refs and reason == "matched".
    kev = json.loads(SAMPLE_KEV.read_text(encoding="utf-8"))
    client.post("/v1/ingest/advisories", json={"documents": [kev]}, headers=AUTH_HEADERS)
    ev_hit = _parse_sse(
        client.post(
            "/v1/runs/stream",
            json={
                "sbom_id": sbom_id,
                "query": "after ingest",
                "options": {"grype_report": grype_related},
            },
            headers=AUTH_HEADERS,
        ).text
    )
    t_hit = ev_hit[0]["thread_id"]
    audit_hit = client.get(f"/v1/runs/{t_hit}/audit", headers=AUTH_HEADERS).json()["events"]
    ret_hit = next(e for e in audit_hit if e["node"] == "retrieve_advisories")
    assert ret_hit["payload"]["count"] == 1
    assert ret_hit["payload"]["reason"] == "matched"
    assert len(ret_hit["retrieved_doc_ids_and_hashes"]) == 1
    assert ret_hit["retrieved_doc_ids_and_hashes"][0]["doc_id"].startswith("doc_")
