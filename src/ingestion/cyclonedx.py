from __future__ import annotations

import hashlib
import json
import os
from collections import deque
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

DEFAULT_MAX_SBOM_BYTES = 10 * 1024 * 1024  # 10 MiB


class SBOMValidationError(ValueError):
    """Raised when an SBOM fails schema or decoding validation."""


class SBOMPathError(SBOMValidationError):
    """Raised when an SBOM path violates ALLOWED_WORKSPACE_ROOT boundaries."""


class SBOMSizeError(SBOMValidationError):
    """Raised when an SBOM exceeds the maximum allowed byte size."""


class CycloneDXComponent(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    bom_ref: str | None = Field(default=None, alias="bom-ref")
    type: str
    name: str
    version: str | None = None
    purl: str | None = None


class CycloneDXDependency(BaseModel):
    model_config = ConfigDict(extra="allow")

    ref: str
    dependsOn: list[str] = Field(default_factory=list)


class CycloneDXVulnerability(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str
    source: dict[str, Any] | None = None
    ratings: list[dict[str, Any]] = Field(default_factory=list)
    analysis: dict[str, Any] | None = None
    affects: list[dict[str, Any]] = Field(default_factory=list)


class CycloneDXMetadata(BaseModel):
    model_config = ConfigDict(extra="allow")

    timestamp: str | None = None
    component: CycloneDXComponent | None = None


class CycloneDXBom(BaseModel):
    model_config = ConfigDict(extra="allow")

    bomFormat: Literal["CycloneDX"]
    specVersion: Literal["1.6"]
    serialNumber: str | None = None
    version: int | None = None
    metadata: CycloneDXMetadata | None = None
    components: list[CycloneDXComponent] = Field(default_factory=list)
    dependencies: list[CycloneDXDependency] = Field(default_factory=list)
    vulnerabilities: list[CycloneDXVulnerability] = Field(default_factory=list)


class ValidatedSBOM(BaseModel):
    bom: CycloneDXBom
    sha256: str
    size_bytes: int
    source_path: str | None = None
    component_count: int
    vulnerability_count: int


def compute_sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def resolve_workspace_path(
    candidate: str | Path,
    workspace_root: str | Path | None = None,
) -> Path:
    raw_candidate = str(candidate)
    if "\x00" in raw_candidate:
        raise SBOMPathError("Path contains null byte")

    root_value = (
        Path(workspace_root)
        if workspace_root is not None
        else Path(os.environ.get("ALLOWED_WORKSPACE_ROOT", "/app/workspace"))
    )
    resolved_root = root_value.resolve()

    candidate_path = Path(raw_candidate)
    joined = candidate_path if candidate_path.is_absolute() else resolved_root / candidate_path
    resolved_target = joined.resolve()

    if not resolved_target.is_relative_to(resolved_root):
        raise SBOMPathError(f"Path escapes ALLOWED_WORKSPACE_ROOT: {raw_candidate}")

    if not resolved_target.exists() or not resolved_target.is_file():
        raise SBOMPathError(f"SBOM file not found or not a regular file: {raw_candidate}")

    return resolved_target


def validate_cyclonedx_bytes(
    raw: bytes,
    max_bytes: int = DEFAULT_MAX_SBOM_BYTES,
    source_path: str | None = None,
) -> ValidatedSBOM:
    size_bytes = len(raw)
    if size_bytes > max_bytes:
        raise SBOMSizeError(f"SBOM size {size_bytes} exceeds limit {max_bytes}")

    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SBOMValidationError("SBOM is not valid UTF-8") from exc

    try:
        data = json.loads(decoded)
    except json.JSONDecodeError as exc:
        raise SBOMValidationError(f"SBOM is not valid JSON: {exc.msg}") from exc

    if not isinstance(data, dict):
        raise SBOMValidationError("SBOM root must be a JSON object")

    try:
        bom = CycloneDXBom.model_validate(data)
    except ValidationError as exc:
        raise SBOMValidationError(f"Invalid CycloneDX 1.6 document: {exc}") from exc

    return ValidatedSBOM(
        bom=bom,
        sha256=compute_sha256(raw),
        size_bytes=size_bytes,
        source_path=source_path,
        component_count=len(bom.components),
        vulnerability_count=len(bom.vulnerabilities),
    )


def load_and_validate_sbom(
    path: str | Path,
    workspace_root: str | Path | None = None,
    max_bytes: int = DEFAULT_MAX_SBOM_BYTES,
) -> ValidatedSBOM:
    resolved = resolve_workspace_path(path, workspace_root=workspace_root)
    size = resolved.stat().st_size
    if size > max_bytes:
        raise SBOMSizeError(f"SBOM size {size} exceeds limit {max_bytes}")

    raw = resolved.read_bytes()
    return validate_cyclonedx_bytes(raw, max_bytes=max_bytes, source_path=str(resolved))


def build_dependency_graph(bom: CycloneDXBom | Mapping[str, Any]) -> dict[str, list[str]]:
    """Parse CycloneDX 1.6 `dependencies` edges into a forward adjacency map (ref -> dependsOn)."""
    deps_raw = bom.dependencies if isinstance(bom, CycloneDXBom) else bom.get("dependencies", [])
    graph: dict[str, list[str]] = {}
    if not isinstance(deps_raw, list):
        return graph

    for edge in deps_raw:
        if isinstance(edge, CycloneDXDependency):
            ref = edge.ref
            targets = list(edge.dependsOn)
        elif isinstance(edge, Mapping):
            ref = str(edge.get("ref") or "")
            raw_targets = edge.get("dependsOn")
            targets = [str(t) for t in raw_targets] if isinstance(raw_targets, list) else []
        else:
            continue
        if not ref:
            continue
        existing = graph.setdefault(ref, [])
        for t in targets:
            if t and t not in existing:
                existing.append(t)
    return graph


def find_dependency_paths(
    graph: Mapping[str, list[str]],
    start_refs: set[str],
    target_ref: str,
    *,
    max_depth: int = 16,
) -> list[list[str]]:
    """Return cycle-safe shortest/bounded dependency paths from any start_ref to target_ref."""
    if not target_ref or not start_refs:
        return []

    paths: list[list[str]] = []
    for start in sorted(start_refs):
        if start == target_ref:
            continue
        queue: deque[list[str]] = deque([[start]])
        visited: set[str] = {start}
        while queue:
            current = queue.popleft()
            if len(current) - 1 >= max_depth:
                continue
            node = current[-1]
            for nxt in graph.get(node, []):
                if nxt == target_ref:
                    paths.append([*current, nxt])
                    continue
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append([*current, nxt])
    return paths


DEFAULT_MAX_DB_AGE_HOURS = 48.0
DEFAULT_MAX_SBOM_AGE_HOURS = 168.0


class ProvenanceContext(BaseModel):
    """Optional build/provenance metadata for SBOM and vulnerability DB staleness checks."""

    image_digest: str | None = None
    source_commit: str | None = None
    sbom_generated_at: str | None = None
    grype_db_built_at: str | None = None
    max_db_age_hours: float = DEFAULT_MAX_DB_AGE_HOURS
    max_sbom_age_hours: float = DEFAULT_MAX_SBOM_AGE_HOURS


def _parse_iso_utc(raw: str) -> datetime | None:
    text = raw.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def evaluate_staleness_and_provenance(
    provenance: ProvenanceContext | Mapping[str, Any] | None,
    *,
    bom: Mapping[str, Any] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Validate optional provenance fields and emit staleness warnings for CI/release gates."""
    ctx = (
        provenance
        if isinstance(provenance, ProvenanceContext)
        else ProvenanceContext.model_validate(dict(provenance) if provenance else {})
    )
    current = now if now is not None else datetime.now(UTC)
    if current.tzinfo is None:
        current = current.replace(tzinfo=UTC)

    sbom_ts = ctx.sbom_generated_at
    if not sbom_ts and bom is not None:
        meta = bom.get("metadata")
        if isinstance(meta, Mapping) and meta.get("timestamp"):
            sbom_ts = str(meta["timestamp"])

    build_provenance_warnings: list[str] = []
    freshness_warnings: list[str] = []
    sbom_age_hours: float | None = None
    db_age_hours: float | None = None

    if not ctx.image_digest or not ctx.source_commit:
        build_provenance_warnings.append("missing_build_provenance")

    if sbom_ts:
        parsed_sbom = _parse_iso_utc(sbom_ts)
        if parsed_sbom is None:
            freshness_warnings.append("invalid_sbom_timestamp")
        else:
            sbom_age_hours = round((current - parsed_sbom).total_seconds() / 3600.0, 2)
            if sbom_age_hours > ctx.max_sbom_age_hours:
                freshness_warnings.append("stale_sbom")

    if ctx.grype_db_built_at:
        parsed_db = _parse_iso_utc(ctx.grype_db_built_at)
        if parsed_db is None:
            freshness_warnings.append("invalid_db_timestamp")
        else:
            db_age_hours = round((current - parsed_db).total_seconds() / 3600.0, 2)
            if db_age_hours > ctx.max_db_age_hours:
                freshness_warnings.append("stale_vuln_db")

    warnings = [*build_provenance_warnings, *freshness_warnings]
    fail_closed = any(w in {"stale_sbom", "stale_vuln_db"} for w in freshness_warnings)
    return {
        "warnings": warnings,
        "build_provenance_warnings": build_provenance_warnings,
        "freshness_warnings": freshness_warnings,
        "fail_closed": fail_closed,
        "sbom_age_hours": sbom_age_hours,
        "db_age_hours": db_age_hours,
        "image_digest": ctx.image_digest,
        "source_commit": ctx.source_commit,
        "sbom_generated_at": sbom_ts,
        "grype_db_built_at": ctx.grype_db_built_at,
    }
