from __future__ import annotations

import ast
from collections.abc import Mapping
from pathlib import Path
from typing import Any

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
    findings: list[dict[str, Any]] = []

    for ref, cve_id, vex_status in vuln_pairs:
        comp = components_by_ref.get(ref, {})
        pkg_name = str(comp.get("name") or ref)
        norm_pkg = _normalize_pkg(pkg_name)
        call_paths = all_pkg_paths.get(norm_pkg, [])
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
