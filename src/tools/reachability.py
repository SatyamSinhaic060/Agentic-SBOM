from __future__ import annotations

import ast
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from src.ingestion.cyclonedx import build_dependency_graph, find_dependency_paths

_SKIP_DIRS = frozenset({".git", ".venv", "venv", "__pycache__", "node_modules", ".mypy_cache"})
_DANGEROUS_CALLS = frozenset({"eval", "exec", "__import__", "os.system", "os.popen"})
_VEX_MAP = {
    "in_triage": "under_investigation",
    "exploitable": "affected",
    "not_affected": "not_affected",
    "resolved": "fixed",
    "resolved_with_pedigree": "fixed",
}


def _normalize_pkg(name: str) -> str:
    return name.strip().lower().replace("-", "_").replace(".", "_")


def _call_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return None


def _is_shell_true_call(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def _scan_python_file(
    py_file: Path,
    root: Path,
) -> tuple[dict[str, list[str]], list[str]]:
    """Return (imported_root_pkg -> call_paths, malicious_signals) for one Python file."""
    rel = str(py_file.relative_to(root))
    try:
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=rel)
    except (OSError, UnicodeDecodeError, SyntaxError):
        return {}, []

    alias_to_pkg: dict[str, str] = {}
    pkg_paths: dict[str, list[str]] = {}
    signals: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_pkg = _normalize_pkg(alias.name.split(".")[0])
                local_name = alias.asname or alias.name.split(".")[0]
                alias_to_pkg[local_name] = root_pkg
                pkg_paths.setdefault(root_pkg, []).append(f"{rel}:{node.lineno}:import {alias.name}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            root_pkg = _normalize_pkg(node.module.split(".")[0])
            for alias in node.names:
                local_name = alias.asname or alias.name
                alias_to_pkg[local_name] = root_pkg
                pkg_paths.setdefault(root_pkg, []).append(
                    f"{rel}:{node.lineno}:from {node.module} import {alias.name}"
                )

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node.func)
        if not name:
            continue
        if name in _DANGEROUS_CALLS:
            signals.append(f"{rel}:{node.lineno}:call:{name}")
        elif name.startswith("subprocess.") and _is_shell_true_call(node):
            signals.append(f"{rel}:{node.lineno}:subprocess_shell_true")

        head = name.split(".")[0]
        if head in alias_to_pkg:
            root_pkg = alias_to_pkg[head]
            pkg_paths.setdefault(root_pkg, []).append(f"{rel}:{node.lineno}:call {name}()")

    return pkg_paths, signals


def _extract_components_and_vulns(
    bom: Mapping[str, Any],
) -> tuple[dict[str, Mapping[str, Any]], list[tuple[str, str, str]]]:
    """Return (bom_ref -> component, [(bom_ref, cve_id, vex_status)])."""
    components_by_ref: dict[str, Mapping[str, Any]] = {}
    for comp in bom.get("components", []):
        if not isinstance(comp, Mapping):
            continue
        ref = str(comp.get("bom-ref") or comp.get("purl") or comp.get("name") or "")
        if ref:
            components_by_ref[ref] = comp

    pairs: list[tuple[str, str, str]] = []
    for vuln in bom.get("vulnerabilities", []):
        if not isinstance(vuln, Mapping):
            continue
        cve_id = str(vuln.get("id") or "")
        analysis = vuln.get("analysis")
        raw_state = str(analysis.get("state") or "") if isinstance(analysis, Mapping) else ""
        vex_status = _VEX_MAP.get(raw_state, "under_investigation")
        for affect in vuln.get("affects", []):
            if isinstance(affect, Mapping) and affect.get("ref"):
                pairs.append((str(affect["ref"]), cve_id, vex_status))

    return components_by_ref, pairs


def analyze_reachability(
    bom: Mapping[str, Any],
    source_root: str | Path,
) -> list[dict[str, Any]]:
    """Run deterministic AST import/call-graph analysis against a CycloneDX BOM."""
    root = Path(source_root).resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"source_root is not an existing directory: {source_root}")

    all_pkg_paths: dict[str, list[str]] = {}
    all_signals: list[str] = []

    for py_file in sorted(root.rglob("*.py")):
        if any(part in _SKIP_DIRS for part in py_file.parts):
            continue
        resolved_file = py_file.resolve()
        if not resolved_file.is_relative_to(root) or not resolved_file.is_file():
            continue
        file_paths, file_signals = _scan_python_file(resolved_file, root)
        for pkg, paths in file_paths.items():
            all_pkg_paths.setdefault(pkg, []).extend(paths)
        all_signals.extend(file_signals)

    components_by_ref, vuln_pairs = _extract_components_and_vulns(bom)
    dep_graph = build_dependency_graph(bom)

    # Map normalized package name -> set of component bom-refs
    imported_refs: set[str] = set()
    for ref, comp in components_by_ref.items():
        comp_name = _normalize_pkg(str(comp.get("name") or ref))
        if comp_name in all_pkg_paths:
            imported_refs.add(ref)

    findings: list[dict[str, Any]] = []

    for ref, cve_id, vex_status in vuln_pairs:
        comp = components_by_ref.get(ref, {})
        pkg_name = str(comp.get("name") or ref)
        norm_pkg = _normalize_pkg(pkg_name)
        direct_paths = list(all_pkg_paths.get(norm_pkg, []))

        transitive_paths: list[str] = []
        if imported_refs and dep_graph:
            for dep_chain in find_dependency_paths(dep_graph, imported_refs, ref):
                ancestor_ref = dep_chain[0]
                ancestor_comp = components_by_ref.get(ancestor_ref, {})
                ancestor_pkg = _normalize_pkg(str(ancestor_comp.get("name") or ancestor_ref))
                anchor = (
                    all_pkg_paths[ancestor_pkg][0]
                    if all_pkg_paths.get(ancestor_pkg)
                    else ancestor_ref
                )
                chain_str = "->".join(dep_chain)
                transitive_paths.append(f"transitive:{chain_str} ({anchor})")

        call_paths = direct_paths + transitive_paths
        findings.append(
            {
                "package": pkg_name,
                "version": str(comp.get("version") or ""),
                "purl": str(comp.get("purl") or ""),
                "cve_id": cve_id,
                "vex_status": vex_status,
                "reachable": bool(call_paths),
                "call_paths": call_paths,
                "malicious_signals": list(all_signals),
            }
        )

    return findings


def enrich_findings_with_kev_epss(
    findings: Sequence[Mapping[str, Any]],
    advisories: Sequence[Mapping[str, Any]],
    epss_scores: Mapping[str, float] | None = None,
) -> list[dict[str, Any]]:
    """Enrich findings with KEV presence and optional EPSS scores before HITL review."""
    kev_cves: set[str] = set()
    for doc in advisories:
        for cve in doc.get("cve_ids", []):
            if isinstance(cve, str):
                kev_cves.add(cve.upper())

    enriched: list[dict[str, Any]] = []
    for finding in findings:
        item = dict(finding)
        cve_id = str(item.get("cve_id") or "").upper()
        item["kev_listed"] = cve_id in kev_cves
        item["epss_score"] = (
            float(epss_scores[cve_id]) if epss_scores and cve_id in epss_scores else None
        )
        call_paths = item.get("call_paths", [])
        if any(str(p).startswith("transitive:") for p in call_paths) and not any(
            not str(p).startswith("transitive:") for p in call_paths
        ):
            item["reachability_kind"] = "indirect"
        elif call_paths:
            item["reachability_kind"] = "direct"
        else:
            item["reachability_kind"] = "none"
        enriched.append(item)
    return enriched


def analyze_grype_findings_reachability(
    bom: Mapping[str, Any],
    grype_findings: Sequence[Mapping[str, Any]],
    source_root: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Join normalized Grype findings against CycloneDX dependencies and optional AST analysis."""
    all_pkg_paths: dict[str, list[str]] = {}
    all_signals: list[str] = []
    if source_root:
        root = Path(source_root).resolve()
        if root.exists() and root.is_dir():
            for py_file in sorted(root.rglob("*.py")):
                if any(part in _SKIP_DIRS for part in py_file.parts):
                    continue
                resolved_file = py_file.resolve()
                if not resolved_file.is_relative_to(root) or not resolved_file.is_file():
                    continue
                file_paths, file_signals = _scan_python_file(resolved_file, root)
                for pkg, paths in file_paths.items():
                    all_pkg_paths.setdefault(pkg, []).extend(paths)
                all_signals.extend(file_signals)

    components_by_ref, _ = _extract_components_and_vulns(bom)
    dep_graph = build_dependency_graph(bom)

    ref_by_purl: dict[str, str] = {}
    ref_by_name: dict[str, str] = {}
    imported_refs: set[str] = set()
    for ref, comp in components_by_ref.items():
        purl = str(comp.get("purl") or "")
        if purl:
            ref_by_purl[purl] = ref
        comp_name = _normalize_pkg(str(comp.get("name") or ref))
        ref_by_name[comp_name] = ref
        if comp_name in all_pkg_paths:
            imported_refs.add(ref)

    results: list[dict[str, Any]] = []
    for gf in grype_findings:
        pkg_name = str(gf.get("package") or "")
        purl = str(gf.get("purl") or "")
        norm_pkg = _normalize_pkg(pkg_name)
        ref = ref_by_purl.get(purl) or ref_by_name.get(norm_pkg) or norm_pkg

        direct_paths = list(all_pkg_paths.get(norm_pkg, []))
        transitive_paths: list[str] = []
        if imported_refs and dep_graph:
            for dep_chain in find_dependency_paths(dep_graph, imported_refs, ref):
                ancestor_ref = dep_chain[0]
                ancestor_comp = components_by_ref.get(ancestor_ref, {})
                ancestor_pkg = _normalize_pkg(str(ancestor_comp.get("name") or ancestor_ref))
                anchor = (
                    all_pkg_paths[ancestor_pkg][0]
                    if all_pkg_paths.get(ancestor_pkg)
                    else ancestor_ref
                )
                transitive_paths.append(f"transitive:{'->'.join(dep_chain)} ({anchor})")

        call_paths = direct_paths + transitive_paths
        if transitive_paths and not direct_paths:
            reachability_kind = "indirect"
        elif direct_paths:
            reachability_kind = "direct"
        else:
            reachability_kind = "none"

        results.append(
            {
                "package": pkg_name,
                "version": str(gf.get("version") or ""),
                "purl": purl,
                "cve_id": str(gf.get("cve_id") or ""),
                "vex_status": "under_investigation",
                "reachable": bool(call_paths),
                "call_paths": call_paths,
                "malicious_signals": list(all_signals),
                "severity": str(gf.get("severity") or "unknown").lower(),
                "fix_state": str(gf.get("fix_state") or "unknown"),
                "datasource": str(gf.get("datasource") or ""),
                "match_confidence": str(gf.get("match_confidence") or "unknown"),
                "needs_review": bool(gf.get("needs_review", False)),
                "review_reasons": list(gf.get("review_reasons", [])),
                "reachability_kind": reachability_kind,
            }
        )
    return results


def classify_reachability_buckets(
    findings: Sequence[Mapping[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    """Separate findings into reachable_critical_high, transitive_only, unreferenced_or_inert."""
    buckets: dict[str, list[dict[str, Any]]] = {
        "reachable_critical_high": [],
        "transitive_only": [],
        "unreferenced_or_inert": [],
        "reachable_other": [],
    }
    for finding in findings:
        item = dict(finding)
        reachable = bool(item.get("reachable", False))
        kind = str(item.get("reachability_kind") or "")
        severity = str(item.get("severity") or "unknown").lower()
        call_paths = item.get("call_paths", [])
        if not kind and call_paths:
            if any(str(p).startswith("transitive:") for p in call_paths) and not any(
                not str(p).startswith("transitive:") for p in call_paths
            ):
                kind = "indirect"
            else:
                kind = "direct"

        if not reachable:
            buckets["unreferenced_or_inert"].append(item)
        elif kind == "indirect":
            buckets["transitive_only"].append(item)
        elif severity in {"critical", "high"}:
            buckets["reachable_critical_high"].append(item)
        else:
            buckets["reachable_other"].append(item)
    return buckets


def validate_vex_waiver(
    waiver: Mapping[str, Any] | None,
    *,
    allowed_doc_ids: set[str] | None = None,
    now: datetime | None = None,
) -> tuple[bool, list[str]]:
    """Enforce owner, reason, expires_at, justification, and grounded doc_id on VEX waivers."""
    if not isinstance(waiver, Mapping):
        return False, ["missing_waiver_metadata"]

    reasons: list[str] = []
    for field in ("owner", "reason", "justification", "doc_id"):
        value = waiver.get(field)
        if not isinstance(value, str) or not value.strip():
            reasons.append(f"missing_{field}")

    doc_id = str(waiver.get("doc_id") or "").strip()
    if doc_id and allowed_doc_ids is not None and doc_id not in allowed_doc_ids:
        reasons.append("ungrounded_doc_id")

    raw_expires = waiver.get("expires_at")
    if not isinstance(raw_expires, str) or not raw_expires.strip():
        reasons.append("missing_expires_at")
    else:
        text = raw_expires.strip()
        if text.endswith("Z"):
            text = f"{text[:-1]}+00:00"
        try:
            expires_dt = datetime.fromisoformat(text)
            if expires_dt.tzinfo is None:
                expires_dt = expires_dt.replace(tzinfo=UTC)
            current = now if now is not None else datetime.now(UTC)
            if current.tzinfo is None:
                current = current.replace(tzinfo=UTC)
            if expires_dt <= current:
                reasons.append("expired_waiver")
        except ValueError:
            reasons.append("invalid_expires_at")

    return (len(reasons) == 0), reasons
