from __future__ import annotations

from typing import Any, Literal, TypedDict

VexStatus = Literal["affected", "not_affected", "fixed", "under_investigation"]


class Finding(TypedDict):
    package: str
    version: str
    purl: str
    cve_id: str
    vex_status: VexStatus
    reachable: bool
    call_paths: list[str]
    malicious_signals: list[str]


class AdvisoryDoc(TypedDict):
    doc_id: str
    sha256: str
    title: str
    content: str
    source: str
    cve_ids: list[str]


class InterruptRequest(TypedDict):
    action: str
    reason: str
    findings: list[Finding]
    doc_ids: list[str]
    idempotency_key: str


class AuditEntry(TypedDict):
    timestamp: str
    request_id: str
    tenant_id: str
    thread_id: str
    node: str
    action: str
    tool_name: str
    policy_decision: str
    latency_ms: float
    retrieved_doc_ids_and_hashes: list[dict[str, str]]
    payload: dict[str, Any]


class AgentState(TypedDict, total=False):
    tenant_id: str
    thread_id: str
    sbom_id: str
    bom: dict[str, Any]
    source_root: str
    query: str
    provenance: dict[str, Any]
    staleness_warnings: list[str]
    fail_closed: bool
    grype_report: dict[str, Any]
    grype_findings: list[dict[str, Any]]
    needs_review_findings: list[dict[str, Any]]
    grype_db_built_at: str | None
    advisories: list[AdvisoryDoc]
    retrieved_doc_ids_and_hashes: list[dict[str, str]]
    findings: list[Finding]
    enriched_findings: list[dict[str, Any]]
    reachability_buckets: dict[str, list[dict[str, Any]]]
    triage_summary: dict[str, Any]
    triage_markdown: str
    cited_doc_ids: list[str]
    summary: str
    pending_action: InterruptRequest | None
    hitl_decision: dict[str, Any] | None
    applied_actions: list[str]
    audit_events: list[AuditEntry]
