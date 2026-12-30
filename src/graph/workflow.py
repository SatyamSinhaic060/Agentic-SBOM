from __future__ import annotations

import hashlib
import json
import time
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, cast

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph
from langgraph.types import Command, interrupt

from src.graph.state import (
    AdvisoryDoc,
    AgentState,
    AuditEntry,
    Finding,
    InterruptRequest,
    VexStatus,
)
from src.ingestion.cyclonedx import evaluate_staleness_and_provenance
from src.ingestion.grype import normalize_grype_matches
from src.llm.provider import LLMProvider, build_grounded_prompt, filter_grounded_citations
from src.llm.redactor import redact_mapping, redact_text
from src.tools.reachability import (
    analyze_grype_findings_reachability,
    analyze_reachability,
    classify_reachability_buckets,
    enrich_findings_with_kev_epss,
    validate_vex_waiver,
)
from src.tools.triage import build_triage_summary, render_triage_markdown

NODE_TOOL_ALLOWLIST: dict[str, frozenset[str]] = {
    "retrieve_advisories": frozenset({"advisory_store.search"}),
    "analyze_reachability": frozenset(
        {"ast.analyze_reachability", "grype.normalize_matches", "provenance.check_staleness"}
    ),
    "enrich_kev_epss": frozenset({"advisory.kev_epss_enrich"}),
    "synthesize": frozenset({"llm.generate", "redactor.redact_text"}),
    "hitl_gate": frozenset({"langgraph.interrupt"}),
    "apply_action": frozenset({"vex.record_decision", "vex.validate_waiver"}),
}

_VALID_VEX_STATUSES: frozenset[str] = frozenset(
    {"affected", "not_affected", "fixed", "under_investigation"}
)


def assert_tool_allowed(node: str, tool_name: str) -> None:
    allowed = NODE_TOOL_ALLOWLIST.get(node, frozenset())
    if tool_name not in allowed:
        raise PermissionError(f"Tool '{tool_name}' is not allowed in node '{node}'")


def scoped_thread_id(tenant_id: str, thread_id: str) -> str:
    return f"{tenant_id}:{thread_id}"


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _normalize_vex(raw: Any) -> VexStatus:
    val = str(raw)
    if val in _VALID_VEX_STATUSES:
        return cast(VexStatus, val)
    return "under_investigation"


def _normalize_vuln_id(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip().upper()
    if not cleaned:
        return None
    if cleaned.startswith(("CVE-", "GHSA-")):
        return cleaned
    return None


def _extract_cve_ids(doc: Mapping[str, Any]) -> list[str]:
    cve_ids: set[str] = set()
    for key in ("cveID", "cve_id", "id"):
        norm = _normalize_vuln_id(doc.get(key))
        if norm:
            cve_ids.add(norm)
    for list_key in ("cve_ids", "aliases", "related"):
        extra = doc.get(list_key)
        if isinstance(extra, list):
            for item in extra:
                norm = _normalize_vuln_id(item)
                if norm:
                    cve_ids.add(norm)
    return sorted(cve_ids)


class SBOMStore:
    """Tenant-isolated in-memory SBOM store."""

    def __init__(self) -> None:
        self._items: dict[tuple[str, str], tuple[dict[str, Any], str]] = {}

    def put(self, tenant_id: str, sbom_id: str, bom: dict[str, Any], sha256: str) -> None:
        self._items[(tenant_id, sbom_id)] = (bom, sha256)

    def get(self, tenant_id: str, sbom_id: str) -> tuple[dict[str, Any], str] | None:
        return self._items.get((tenant_id, sbom_id))


class AdvisoryStore:
    """Tenant-isolated advisory store with pre-index redaction and sha256 provenance."""

    def __init__(self) -> None:
        self._docs: dict[str, list[AdvisoryDoc]] = {}

    def index(self, tenant_id: str, documents: list[dict[str, Any]]) -> list[AdvisoryDoc]:
        bucket = self._docs.setdefault(tenant_id, [])
        added: list[AdvisoryDoc] = []
        expanded: list[dict[str, Any]] = []
        for raw_doc in documents:
            vulns = raw_doc.get("vulnerabilities")
            if (
                isinstance(vulns, list)
                and not raw_doc.get("cveID")
                and not raw_doc.get("cve_id")
                and not raw_doc.get("id")
            ):
                for item in vulns:
                    if isinstance(item, dict):
                        expanded.append(item)
            else:
                expanded.append(raw_doc)

        for raw_doc in expanded:
            redacted_doc = redact_mapping(raw_doc)
            canonical = json.dumps(redacted_doc, separators=(",", ":"), sort_keys=True)
            digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            doc_id = f"doc_{digest[:12]}"
            title = redact_text(
                str(
                    redacted_doc.get("vulnerabilityName")
                    or redacted_doc.get("title")
                    or redacted_doc.get("cveID")
                    or doc_id
                )
            )
            content = redact_text(
                str(redacted_doc.get("notes") or redacted_doc.get("content") or canonical)
            )
            source = redact_text(str(redacted_doc.get("source") or "advisory"))
            entry: AdvisoryDoc = {
                "doc_id": doc_id,
                "sha256": digest,
                "title": title,
                "content": content,
                "source": source,
                "cve_ids": _extract_cve_ids(redacted_doc),
            }
            if not any(existing["doc_id"] == doc_id for existing in bucket):
                bucket.append(entry)
            added.append(entry)
        return added

    def count(self, tenant_id: str) -> int:
        return len(self._docs.get(tenant_id, []))

    def search(self, tenant_id: str, cve_ids: set[str]) -> list[AdvisoryDoc]:
        docs = self._docs.get(tenant_id, [])
        if not cve_ids:
            return list(docs)
        wanted = {c.strip().upper() for c in cve_ids if c.strip()}
        return [d for d in docs if wanted.intersection(d["cve_ids"])]


class AuditStore:
    """Tenant-isolated audit trail storing redacted JSON entries."""

    def __init__(self) -> None:
        self._events: dict[tuple[str, str], list[AuditEntry]] = {}
        self._owners: dict[str, str] = {}

    def register_thread(self, tenant_id: str, thread_id: str) -> None:
        owner = self._owners.get(thread_id)
        if owner is not None and owner != tenant_id:
            raise PermissionError("Thread belongs to another tenant")
        self._owners[thread_id] = tenant_id

    def owns_thread(self, tenant_id: str, thread_id: str) -> bool:
        return self._owners.get(thread_id) == tenant_id

    def append(
        self,
        tenant_id: str,
        thread_id: str,
        node: str,
        action: str,
        payload: dict[str, Any],
        *,
        tool_name: str = "",
        policy_decision: str = "allow",
        latency_ms: float = 0.0,
        retrieved_doc_ids_and_hashes: list[dict[str, str]] | None = None,
        request_id: str | None = None,
    ) -> AuditEntry:
        self.register_thread(tenant_id, thread_id)
        entry: AuditEntry = {
            "timestamp": _utc_now(),
            "request_id": request_id or f"req_{uuid.uuid4().hex[:12]}",
            "tenant_id": tenant_id,
            "thread_id": thread_id,
            "node": node,
            "action": action,
            "tool_name": tool_name or f"{node}.{action}",
            "policy_decision": policy_decision,
            "latency_ms": round(max(0.0, latency_ms), 3),
            "retrieved_doc_ids_and_hashes": list(retrieved_doc_ids_and_hashes or []),
            "payload": redact_mapping(payload),
        }
        self._events.setdefault((tenant_id, thread_id), []).append(entry)
        return entry

    def get(self, tenant_id: str, thread_id: str) -> list[AuditEntry]:
        return list(self._events.get((tenant_id, thread_id), []))


def _findings_from_bom_without_source(bom: Mapping[str, Any]) -> list[Finding]:
    components: dict[str, Mapping[str, Any]] = {}
    for comp in bom.get("components", []):
        if isinstance(comp, Mapping):
            ref = str(comp.get("bom-ref") or comp.get("purl") or comp.get("name") or "")
            if ref:
                components[ref] = comp

    findings: list[Finding] = []
    for vuln in bom.get("vulnerabilities", []):
        if not isinstance(vuln, Mapping):
            continue
        cve_id = str(vuln.get("id") or "")
        for affect in vuln.get("affects", []):
            if not isinstance(affect, Mapping) or not affect.get("ref"):
                continue
            ref = str(affect["ref"])
            comp = components.get(ref, {})
            findings.append(
                {
                    "package": str(comp.get("name") or ref),
                    "version": str(comp.get("version") or ""),
                    "purl": str(comp.get("purl") or ""),
                    "cve_id": cve_id,
                    "vex_status": "under_investigation",
                    "reachable": False,
                    "call_paths": [],
                    "malicious_signals": [],
                }
            )
    return findings


def _make_idempotency_key(
    tenant_id: str,
    thread_id: str,
    sbom_id: str,
    findings: list[Finding],
) -> str:
    cves = sorted({f["cve_id"] for f in findings})
    raw = f"{tenant_id}:{thread_id}:{sbom_id}:{','.join(cves)}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def build_workflow(
    *,
    checkpointer: MemorySaver,
    llm_provider: LLMProvider,
    advisory_store: AdvisoryStore,
    audit_store: AuditStore,
) -> CompiledStateGraph[AgentState, None, AgentState, AgentState]:
    """Compile the LangGraph RAG + reachability workflow with HITL interrupt."""

    def retrieve_advisories_node(state: AgentState) -> AgentState:
        started = time.perf_counter()
        assert_tool_allowed("retrieve_advisories", "advisory_store.search")
        tenant_id = state.get("tenant_id", "")
        thread_id = state.get("thread_id", "")
        bom = state.get("bom", {})
        cves: set[str] = set()
        for v in bom.get("vulnerabilities", []):
            if isinstance(v, Mapping):
                norm = _normalize_vuln_id(v.get("id"))
                if norm:
                    cves.add(norm)
        grype_report = state.get("grype_report")
        if isinstance(grype_report, Mapping):
            raw_matches = grype_report.get("matches", [])
            if isinstance(raw_matches, list):
                for m in raw_matches:
                    if not isinstance(m, Mapping):
                        continue
                    vuln = m.get("vulnerability")
                    if isinstance(vuln, Mapping):
                        norm = _normalize_vuln_id(vuln.get("id"))
                        if norm:
                            cves.add(norm)
                    related = m.get("relatedVulnerabilities")
                    if isinstance(related, list):
                        for rel in related:
                            if isinstance(rel, Mapping):
                                rel_norm = _normalize_vuln_id(rel.get("id"))
                                if rel_norm:
                                    cves.add(rel_norm)

        indexed_count = advisory_store.count(tenant_id)
        docs = advisory_store.search(tenant_id, cves)
        if docs:
            reason = "matched"
        elif indexed_count == 0:
            reason = "no_advisories_indexed_for_tenant"
        elif not cves:
            reason = "no_cves_in_scan"
        else:
            reason = "no_matching_cve_ids"

        doc_refs = [{"doc_id": d["doc_id"], "sha256": d["sha256"]} for d in docs]
        audit_store.append(
            tenant_id,
            thread_id,
            "retrieve_advisories",
            "search",
            {
                "doc_ids": [d["doc_id"] for d in docs],
                "count": len(docs),
                "indexed_count": indexed_count,
                "queried_cves": sorted(cves),
                "reason": reason,
            },
            tool_name="advisory_store.search",
            policy_decision="allow",
            latency_ms=(time.perf_counter() - started) * 1000.0,
            retrieved_doc_ids_and_hashes=doc_refs,
        )
        return {"advisories": docs, "retrieved_doc_ids_and_hashes": doc_refs}

    def analyze_reachability_node(state: AgentState) -> AgentState:
        started = time.perf_counter()
        assert_tool_allowed("analyze_reachability", "ast.analyze_reachability")
        assert_tool_allowed("analyze_reachability", "grype.normalize_matches")
        assert_tool_allowed("analyze_reachability", "provenance.check_staleness")
        tenant_id = state.get("tenant_id", "")
        thread_id = state.get("thread_id", "")
        bom = state.get("bom", {})
        source_root = state.get("source_root", "")
        grype_report = state.get("grype_report")

        normalized_grype: list[dict[str, Any]] = []
        needs_review: list[dict[str, Any]] = []
        grype_db_built_at: str | None = state.get("grype_db_built_at")

        if isinstance(grype_report, Mapping) and grype_report:
            normalized_grype, needs_review, parsed_built = normalize_grype_matches(grype_report)
            if parsed_built:
                grype_db_built_at = parsed_built

        prov_input = dict(state.get("provenance") or {})
        if grype_db_built_at and not prov_input.get("grype_db_built_at"):
            prov_input["grype_db_built_at"] = grype_db_built_at
        staleness = evaluate_staleness_and_provenance(prov_input, bom=bom)
        warnings = list(staleness["warnings"])
        fail_closed = bool(staleness["fail_closed"])

        audit_store.append(
            tenant_id,
            thread_id,
            "analyze_reachability",
            "staleness_check",
            {
                "warnings": warnings,
                "build_provenance_warnings": staleness["build_provenance_warnings"],
                "freshness_warnings": staleness["freshness_warnings"],
                "fail_closed": fail_closed,
                "sbom_age_hours": staleness["sbom_age_hours"],
                "db_age_hours": staleness["db_age_hours"],
            },
            tool_name="provenance.check_staleness",
            policy_decision="deny" if fail_closed else "allow",
            latency_ms=(time.perf_counter() - started) * 1000.0,
        )

        if normalized_grype:
            joined = analyze_grype_findings_reachability(
                bom,
                normalized_grype,
                source_root=source_root or None,
            )
            enriched_base = joined
            findings: list[Finding] = [
                {
                    "package": str(f["package"]),
                    "version": str(f["version"]),
                    "purl": str(f["purl"]),
                    "cve_id": str(f["cve_id"]),
                    "vex_status": _normalize_vex(f["vex_status"]),
                    "reachable": bool(f["reachable"]),
                    "call_paths": [str(p) for p in f["call_paths"]],
                    "malicious_signals": [str(s) for s in f["malicious_signals"]],
                }
                for f in joined
            ]
        elif source_root:
            raw_findings = analyze_reachability(bom, source_root)
            enriched_base = raw_findings
            findings = [
                {
                    "package": str(f["package"]),
                    "version": str(f["version"]),
                    "purl": str(f["purl"]),
                    "cve_id": str(f["cve_id"]),
                    "vex_status": _normalize_vex(f["vex_status"]),
                    "reachable": bool(f["reachable"]),
                    "call_paths": [str(p) for p in f["call_paths"]],
                    "malicious_signals": [str(s) for s in f["malicious_signals"]],
                }
                for f in raw_findings
            ]
        else:
            findings = _findings_from_bom_without_source(bom)
            enriched_base = [dict(f) for f in findings]

        audit_store.append(
            tenant_id,
            thread_id,
            "analyze_reachability",
            "analyze",
            {
                "finding_count": len(findings),
                "needs_review_count": len(needs_review),
                "warnings": warnings,
            },
            tool_name="ast.analyze_reachability",
            policy_decision="allow",
            latency_ms=(time.perf_counter() - started) * 1000.0,
        )
        return {
            "findings": findings,
            "enriched_findings": enriched_base,
            "grype_findings": normalized_grype,
            "needs_review_findings": needs_review,
            "grype_db_built_at": grype_db_built_at,
            "staleness_warnings": warnings,
            "fail_closed": fail_closed,
        }

    def enrich_kev_epss_node(state: AgentState) -> AgentState:
        started = time.perf_counter()
        assert_tool_allowed("enrich_kev_epss", "advisory.kev_epss_enrich")
        tenant_id = state.get("tenant_id", "")
        thread_id = state.get("thread_id", "")
        base_items = state.get("enriched_findings") or [dict(f) for f in state.get("findings", [])]
        advisories = state.get("advisories", [])
        doc_refs = state.get("retrieved_doc_ids_and_hashes") or [
            {"doc_id": d["doc_id"], "sha256": d["sha256"]} for d in advisories
        ]
        enriched = enrich_findings_with_kev_epss(base_items, advisories)
        buckets = classify_reachability_buckets(enriched)
        summary_obj = build_triage_summary(
            enriched,
            advisories,
            buckets=buckets,
            warnings=state.get("staleness_warnings", []),
            needs_review=state.get("needs_review_findings", []),
        )
        summary_md = render_triage_markdown(summary_obj)
        kev_hits = sum(1 for item in enriched if item.get("kev_listed"))
        audit_store.append(
            tenant_id,
            thread_id,
            "enrich_kev_epss",
            "enrich",
            {
                "finding_count": len(enriched),
                "kev_hits": kev_hits,
                "bucket_counts": summary_obj["bucket_counts"],
            },
            tool_name="advisory.kev_epss_enrich",
            policy_decision="allow",
            latency_ms=(time.perf_counter() - started) * 1000.0,
            retrieved_doc_ids_and_hashes=doc_refs,
        )
        return {
            "enriched_findings": enriched,
            "reachability_buckets": buckets,
            "triage_summary": summary_obj,
            "triage_markdown": summary_md,
        }

    def synthesize_node(state: AgentState) -> AgentState:
        started = time.perf_counter()
        assert_tool_allowed("synthesize", "redactor.redact_text")
        assert_tool_allowed("synthesize", "llm.generate")
        tenant_id = state.get("tenant_id", "")
        thread_id = state.get("thread_id", "")
        query = state.get("query", "")
        findings = state.get("findings", [])
        advisories = state.get("advisories", [])
        doc_refs = state.get("retrieved_doc_ids_and_hashes") or [
            {"doc_id": d["doc_id"], "sha256": d["sha256"]} for d in advisories
        ]

        prompt, allowed_doc_ids = build_grounded_prompt(query, findings, advisories)
        summary = llm_provider.generate(
            prompt,
            system_instruction=(
                "You are a supply-chain security analyst. Never invent CVE reachability "
                "or VEX statuses. Cite only provided doc_id and sha256 values."
            ),
        )
        cited_doc_ids = filter_grounded_citations(summary, allowed_doc_ids)
        audit_store.append(
            tenant_id,
            thread_id,
            "synthesize",
            "llm_generate",
            {"cited_doc_ids": cited_doc_ids, "query": query},
            tool_name="llm.generate",
            policy_decision="allow",
            latency_ms=(time.perf_counter() - started) * 1000.0,
            retrieved_doc_ids_and_hashes=doc_refs,
        )
        return {"summary": summary, "cited_doc_ids": cited_doc_ids}

    def hitl_gate_node(state: AgentState) -> AgentState:
        started = time.perf_counter()
        assert_tool_allowed("hitl_gate", "langgraph.interrupt")
        tenant_id = state.get("tenant_id", "")
        thread_id = state.get("thread_id", "")
        sbom_id = state.get("sbom_id", "")
        findings = state.get("findings", [])
        cited_doc_ids = state.get("cited_doc_ids", [])
        advisories = state.get("advisories", [])
        doc_refs = [{"doc_id": d["doc_id"], "sha256": d["sha256"]} for d in advisories]

        if not findings:
            return {"pending_action": None, "hitl_decision": {"decision": "skip"}}

        req: InterruptRequest = {
            "action": "record_vex_findings",
            "reason": "Human approval required before applying state-changing VEX updates.",
            "findings": findings,
            "doc_ids": cited_doc_ids,
            "idempotency_key": _make_idempotency_key(tenant_id, thread_id, sbom_id, findings),
        }
        audit_store.append(
            tenant_id,
            thread_id,
            "hitl_gate",
            "interrupt",
            {"idempotency_key": req["idempotency_key"], "action": req["action"]},
            tool_name="langgraph.interrupt",
            policy_decision="interrupt",
            latency_ms=(time.perf_counter() - started) * 1000.0,
            retrieved_doc_ids_and_hashes=doc_refs,
        )
        decision = interrupt(req)
        decision_dict = decision if isinstance(decision, dict) else {"decision": str(decision)}
        return {"pending_action": req, "hitl_decision": decision_dict}

    def apply_action_node(state: AgentState) -> AgentState:
        started = time.perf_counter()
        assert_tool_allowed("apply_action", "vex.record_decision")
        assert_tool_allowed("apply_action", "vex.validate_waiver")
        tenant_id = state.get("tenant_id", "")
        thread_id = state.get("thread_id", "")
        pending = state.get("pending_action")
        decision_obj = state.get("hitl_decision") or {}
        decision = str(decision_obj.get("decision", "reject"))
        extra_payload = decision_obj.get("payload")
        applied = list(state.get("applied_actions", []))
        advisories = state.get("advisories", [])
        cited_doc_ids = set(state.get("cited_doc_ids", []))
        doc_refs = [{"doc_id": d["doc_id"], "sha256": d["sha256"]} for d in advisories]

        if pending is None or decision == "skip":
            return {"applied_actions": applied}

        key = pending["idempotency_key"]
        requested_not_affected = isinstance(extra_payload, Mapping) and (
            extra_payload.get("vex_status") == "not_affected" or "waiver" in extra_payload
        )
        if decision == "approve" and requested_not_affected:
            waiver = (
                extra_payload.get("waiver")
                if isinstance(extra_payload, Mapping)
                else None
            )
            waiver_ok, waiver_reasons = validate_vex_waiver(
                waiver if isinstance(waiver, Mapping) else None,
                allowed_doc_ids=cited_doc_ids or None,
            )
            if not waiver_ok:
                audit_store.append(
                    tenant_id,
                    thread_id,
                    "apply_action",
                    "waiver_rejected",
                    {"idempotency_key": key, "reasons": waiver_reasons},
                    tool_name="vex.validate_waiver",
                    policy_decision="deny",
                    latency_ms=(time.perf_counter() - started) * 1000.0,
                    retrieved_doc_ids_and_hashes=doc_refs,
                )
                return {"applied_actions": applied, "pending_action": None}

        if decision == "approve" and key not in applied:
            applied.append(key)
            audit_store.append(
                tenant_id,
                thread_id,
                "apply_action",
                "applied",
                {"idempotency_key": key, "decision": decision},
                tool_name="vex.record_decision",
                policy_decision="allow",
                latency_ms=(time.perf_counter() - started) * 1000.0,
                retrieved_doc_ids_and_hashes=doc_refs,
            )
        else:
            audit_store.append(
                tenant_id,
                thread_id,
                "apply_action",
                "skipped_or_rejected",
                {"idempotency_key": key, "decision": decision, "already_applied": key in applied},
                tool_name="vex.record_decision",
                policy_decision="deny",
                latency_ms=(time.perf_counter() - started) * 1000.0,
                retrieved_doc_ids_and_hashes=doc_refs,
            )
        return {"applied_actions": applied, "pending_action": None}

    graph = StateGraph(AgentState)
    graph.add_node("retrieve_advisories", retrieve_advisories_node)
    graph.add_node("analyze_reachability", analyze_reachability_node)
    graph.add_node("enrich_kev_epss", enrich_kev_epss_node)
    graph.add_node("synthesize", synthesize_node)
    graph.add_node("hitl_gate", hitl_gate_node)
    graph.add_node("apply_action", apply_action_node)

    graph.add_edge(START, "retrieve_advisories")
    graph.add_edge("retrieve_advisories", "analyze_reachability")
    graph.add_edge("analyze_reachability", "enrich_kev_epss")
    graph.add_edge("enrich_kev_epss", "synthesize")
    graph.add_edge("synthesize", "hitl_gate")
    graph.add_edge("hitl_gate", "apply_action")
    graph.add_edge("apply_action", END)

    return graph.compile(checkpointer=checkpointer)


def invoke_workflow_start(
    graph: CompiledStateGraph[AgentState, None, AgentState, AgentState],
    *,
    tenant_id: str,
    thread_id: str,
    sbom_id: str,
    bom: dict[str, Any],
    query: str,
    source_root: str = "",
    grype_report: dict[str, Any] | None = None,
    provenance: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    config = {"configurable": {"thread_id": scoped_thread_id(tenant_id, thread_id)}}
    initial_state: AgentState = {
        "tenant_id": tenant_id,
        "thread_id": thread_id,
        "sbom_id": sbom_id,
        "bom": bom,
        "source_root": source_root,
        "query": query,
        "applied_actions": [],
    }
    if grype_report is not None:
        initial_state["grype_report"] = grype_report
    if provenance is not None:
        initial_state["provenance"] = provenance
    result = dict(graph.invoke(initial_state, config=cast(Any, config)))
    interrupts = result.get("__interrupt__", [])
    interrupt_payloads = [
        cast(dict[str, Any], getattr(item, "value", item)) for item in interrupts
    ]
    return result, interrupt_payloads


def invoke_workflow_resume(
    graph: CompiledStateGraph[AgentState, None, AgentState, AgentState],
    *,
    tenant_id: str,
    thread_id: str,
    decision: str,
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    config = {"configurable": {"thread_id": scoped_thread_id(tenant_id, thread_id)}}
    resume_payload = {"decision": decision, "payload": payload or {}}
    return dict(graph.invoke(Command(resume=resume_payload), config=cast(Any, config)))
