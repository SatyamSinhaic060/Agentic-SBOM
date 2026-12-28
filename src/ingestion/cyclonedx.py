from __future__ import annotations

import hashlib
import json
import os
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
