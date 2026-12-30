from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any


def deduplicate_advisory_refs(
    advisories: Sequence[Mapping[str, Any]],
    findings: Sequence[Mapping[str, Any]] = (),
) -> list[dict[str, Any]]:
    """Deduplicate advisory doc_ids and attach matching CVE/package/severity mappings + sha256."""
    by_cve: dict[str, list[Mapping[str, Any]]] = {}
    for finding in findings:
        cve = str(finding.get("cve_id") or "").upper()
        if cve:
            by_cve.setdefault(cve, []).append(finding)

    deduped: dict[str, dict[str, Any]] = {}
    for doc in advisories:
        doc_id = str(doc.get("doc_id") or "")
        if not doc_id:
            continue
        raw_cves = doc.get("cve_ids", [])
        cve_ids = sorted({str(c).upper() for c in raw_cves if c})
        if doc_id in deduped:
            existing = deduped[doc_id]
            existing["cve_ids"] = sorted(set(existing["cve_ids"]) | set(cve_ids))
            continue

        packages: set[str] = set()
        severities: set[str] = set()
        for cve in cve_ids:
            for matched in by_cve.get(cve, []):
                if matched.get("package"):
                    packages.add(str(matched["package"]))
                if matched.get("severity"):
                    severities.add(str(matched["severity"]))

        deduped[doc_id] = {
            "doc_id": doc_id,
            "sha256": str(doc.get("sha256") or ""),
            "cve_ids": cve_ids,
            "packages": sorted(packages),
            "severities": sorted(severities),
        }

    return list(deduped.values())


def build_triage_summary(
    findings: Sequence[Mapping[str, Any]],
    advisories: Sequence[Mapping[str, Any]],
    *,
    buckets: Mapping[str, list[dict[str, Any]]] | None = None,
    warnings: Sequence[str] = (),
    needs_review: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Build a compact JSON triage summary with deduplicated advisory citations."""
    deduped_refs = deduplicate_advisory_refs(advisories, findings)
    bucket_counts = {name: len(items) for name, items in (buckets or {}).items()}
    compact_findings = [
        {
            "cve_id": str(f.get("cve_id") or ""),
            "package": str(f.get("package") or ""),
            "version": str(f.get("version") or ""),
            "severity": str(f.get("severity") or "unknown"),
            "reachable": bool(f.get("reachable")),
            "reachability_kind": str(f.get("reachability_kind") or "none"),
            "vex_status": str(f.get("vex_status") or "under_investigation"),
            "kev_listed": bool(f.get("kev_listed", False)),
            "needs_review": bool(f.get("needs_review", False)),
        }
        for f in findings
    ]
    return {
        "total_findings": len(compact_findings),
        "needs_review_count": len(needs_review),
        "bucket_counts": bucket_counts,
        "warnings": list(dict.fromkeys(warnings)),
        "advisories": deduped_refs,
        "findings": compact_findings,
    }


def render_triage_markdown(summary: Mapping[str, Any]) -> str:
    """Render a compact Markdown view of the triage summary."""
    lines = [
        "# Supply-Chain Triage Summary",
        "",
        f"- Total findings: `{summary.get('total_findings', 0)}`",
        f"- Needs review (quarantined): `{summary.get('needs_review_count', 0)}`",
    ]
    warnings = summary.get("warnings", [])
    if warnings:
        lines.append(f"- Warnings: {', '.join(f'`{w}`' for w in warnings)}")

    bucket_counts = summary.get("bucket_counts", {})
    if isinstance(bucket_counts, Mapping) and bucket_counts:
        counts_str = ", ".join(f"`{k}={v}`" for k, v in bucket_counts.items())
        lines.append(f"- Reachability buckets: {counts_str}")

    lines.extend(
        [
            "",
            "| CVE | Package | Version | Severity | Reachable | Kind | KEV | Review |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for f in summary.get("findings", []):
        if not isinstance(f, Mapping):
            continue
        lines.append(
            f"| {f.get('cve_id', '')} | {f.get('package', '')} | {f.get('version', '')} | "
            f"{f.get('severity', 'unknown')} | {f.get('reachable', False)} | "
            f"{f.get('reachability_kind', 'none')} | {f.get('kev_listed', False)} | "
            f"{f.get('needs_review', False)} |"
        )

    advisories = summary.get("advisories", [])
    if isinstance(advisories, list) and advisories:
        lines.extend(["", "## Grounded Advisories", ""])
        for doc in advisories:
            if not isinstance(doc, Mapping):
                continue
            sha_short = str(doc.get("sha256") or "")[:12]
            cves = ", ".join(str(c) for c in doc.get("cve_ids", []))
            pkgs = ", ".join(str(p) for p in doc.get("packages", []))
            sevs = ", ".join(str(s) for s in doc.get("severities", []))
            lines.append(
                f"- `{doc.get('doc_id', '')}` (`sha256:{sha_short}...`) — "
                f"CVEs: `{cves}` | Packages: `{pkgs}` | Severities: `{sevs}`"
            )
    return "\n".join(lines)


def format_compact_audit_export(
    events: Sequence[Mapping[str, Any]],
    *,
    max_events: int = 50,
    max_payload_chars: int = 240,
) -> dict[str, Any]:
    """Compact large audit exports while preserving all required compliance fields."""
    total = len(events)
    truncated = total > max_events
    selected = events[-max_events:] if truncated else events
    compact_events: list[dict[str, Any]] = []
    for ev in selected:
        payload_str = str(ev.get("payload", {}))
        compact_payload = (
            payload_str
            if len(payload_str) <= max_payload_chars
            else f"{payload_str[:max_payload_chars]}..."
        )
        compact_events.append(
            {
                "timestamp": str(ev.get("timestamp") or ""),
                "request_id": str(ev.get("request_id") or ""),
                "tenant_id": str(ev.get("tenant_id") or ""),
                "node": str(ev.get("node") or ""),
                "action": str(ev.get("action") or ""),
                "tool_name": str(ev.get("tool_name") or ""),
                "policy_decision": str(ev.get("policy_decision") or ""),
                "latency_ms": float(ev.get("latency_ms", 0.0)),
                "retrieved_doc_ids_and_hashes": list(ev.get("retrieved_doc_ids_and_hashes", [])),
                "payload_preview": compact_payload,
            }
        )
    return {
        "total_events": total,
        "returned_events": len(compact_events),
        "truncated": truncated,
        "events": compact_events,
    }
