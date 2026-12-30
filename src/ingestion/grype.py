from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from src.ingestion.cyclonedx import DEFAULT_MAX_SBOM_BYTES, resolve_workspace_path

_STDLIB_NAMES = frozenset({"stdlib", "go-stdlib"})
_VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "negligible", "unknown"})


def _extract_fix_state(vuln: Mapping[str, Any]) -> str:
    fix = vuln.get("fix")
    if not isinstance(fix, Mapping):
        return "unknown"
    raw = str(fix.get("state") or "").strip().lower()
    if raw in {"fixed", "not-fixed", "wont-fix", "unknown"}:
        return raw
    return "unknown"


def _detect_review_reasons(
    artifact: Mapping[str, Any],
    match_details: list[Any],
    *,
    purl: str,
    version: str,
) -> list[str]:
    reasons: list[str] = []
    name = str(artifact.get("name") or "").strip().lower()
    artifact_type = str(artifact.get("type") or "").strip().lower()
    language = str(artifact.get("language") or "").strip().lower()

    if not purl:
        reasons.append("missing_purl")
    if not version:
        reasons.append("missing_version")

    if (
        name in _STDLIB_NAMES
        or (artifact_type == "go-module" and "stdlib" in name)
        or (language == "go" and name == "stdlib")
    ):
        reasons.append("go_stdlib_or_binary_fallback")

    detail_types = {
        str(d.get("type") or "").strip().lower() for d in match_details if isinstance(d, Mapping)
    }
    if detail_types and detail_types.issubset({"cpe-match"}):
        reasons.append("cpe_only_match")

    return reasons


def normalize_grype_matches(
    grype_data: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str | None]:
    """Normalize Grype JSON matches and quarantine ambiguous/low-signal records.

    Returns (all_normalized_findings, needs_review_findings, grype_db_built_at).
    Low-signal entries are flagged with ``needs_review=True`` rather than silently dropped.
    """
    descriptor = grype_data.get("descriptor")
    db_built_at: str | None = None
    if isinstance(descriptor, Mapping):
        db = descriptor.get("db")
        if isinstance(db, Mapping) and db.get("built"):
            db_built_at = str(db["built"])

    matches = grype_data.get("matches", [])
    if not isinstance(matches, list):
        return [], [], db_built_at

    normalized: list[dict[str, Any]] = []
    quarantined: list[dict[str, Any]] = []

    for match in matches:
        if not isinstance(match, Mapping):
            continue
        vuln = match.get("vulnerability")
        artifact = match.get("artifact")
        if not isinstance(vuln, Mapping) or not isinstance(artifact, Mapping):
            continue

        cve_id = str(vuln.get("id") or "").strip()
        package = str(artifact.get("name") or "").strip()
        version = str(artifact.get("version") or "").strip()
        purl = str(artifact.get("purl") or "").strip()
        raw_sev = str(vuln.get("severity") or "unknown").strip().lower()
        severity = raw_sev if raw_sev in _VALID_SEVERITIES else "unknown"
        fix_state = _extract_fix_state(vuln)
        datasource = str(vuln.get("dataSource") or "").strip()
        raw_details = match.get("matchDetails")
        match_details = raw_details if isinstance(raw_details, list) else []

        review_reasons = _detect_review_reasons(
            artifact,
            match_details,
            purl=purl,
            version=version,
        )
        needs_review = bool(review_reasons)
        if needs_review:
            confidence = "low"
        elif fix_state == "unknown" or not datasource:
            confidence = "medium"
        else:
            confidence = "high"

        record: dict[str, Any] = {
            "cve_id": cve_id,
            "package": package,
            "version": version,
            "purl": purl,
            "severity": severity,
            "fix_state": fix_state,
            "datasource": datasource,
            "match_confidence": confidence,
            "needs_review": needs_review,
            "review_reasons": review_reasons,
        }
        normalized.append(record)
        if needs_review:
            quarantined.append(record)

    return normalized, quarantined, db_built_at


def load_grype_report(
    path: str | Path,
    workspace_root: str | Path | None = None,
    max_bytes: int = DEFAULT_MAX_SBOM_BYTES,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str | None]:
    """Load and normalize a Grype JSON report bounded by ALLOWED_WORKSPACE_ROOT."""
    resolved = resolve_workspace_path(path, workspace_root=workspace_root)
    if resolved.stat().st_size > max_bytes:
        raise ValueError(f"Grype report exceeds size limit {max_bytes}")
    raw = json.loads(resolved.read_text(encoding="utf-8"))
    if not isinstance(raw, Mapping):
        raise TypeError("Grype report root must be a JSON object")
    return normalize_grype_matches(raw)
