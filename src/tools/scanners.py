from __future__ import annotations

import json
import os
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from src.ingestion.cyclonedx import resolve_workspace_path

ALLOWED_SYFT_FORMATS = frozenset({"cyclonedx-json", "spdx-json"})
DEFAULT_SCANNER_TIMEOUT_SECONDS = 120
MAX_SCANNER_TIMEOUT_SECONDS = 600

SubprocessRunner = Callable[..., subprocess.CompletedProcess[str]]


class ScannerError(ValueError):
    """Raised when scanner arguments or paths violate security bounds."""


class ScannerExecutionError(RuntimeError):
    """Raised when a scanner subprocess fails, times out, or emits invalid JSON."""


def _validate_timeout(timeout_seconds: int) -> None:
    if timeout_seconds <= 0 or timeout_seconds > MAX_SCANNER_TIMEOUT_SECONDS:
        raise ScannerError(
            f"timeout_seconds must be in (0, {MAX_SCANNER_TIMEOUT_SECONDS}], got {timeout_seconds}"
        )


def _resolve_target_path(
    candidate: str | Path,
    workspace_root: str | Path | None = None,
) -> Path:
    raw = str(candidate)
    if "\x00" in raw:
        raise ScannerError("Target path contains null byte")

    root_value = (
        Path(workspace_root)
        if workspace_root is not None
        else Path(os.environ.get("ALLOWED_WORKSPACE_ROOT", "/app/workspace"))
    )
    resolved_root = root_value.resolve()

    candidate_path = Path(raw)
    joined = candidate_path if candidate_path.is_absolute() else resolved_root / candidate_path
    resolved_target = joined.resolve()

    if not resolved_target.is_relative_to(resolved_root):
        raise ScannerError(f"Target path escapes ALLOWED_WORKSPACE_ROOT: {raw}")

    if not resolved_target.exists():
        raise ScannerError(f"Target path does not exist: {raw}")

    return resolved_target


def _resolve_cache_dir(cache_dir: str | Path | None) -> Path | None:
    if cache_dir is None:
        return None
    raw = str(cache_dir)
    if "\x00" in raw:
        raise ScannerError("Cache directory contains null byte")
    resolved = Path(raw).resolve()
    if not resolved.exists() or not resolved.is_dir():
        raise ScannerError(f"Cache directory does not exist or is not a directory: {raw}")
    return resolved


def _minimal_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env: dict[str, str] = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    if extra:
        env.update(extra)
    return env


def _run_json_command(
    argv: list[str],
    *,
    env: dict[str, str],
    timeout_seconds: int,
    runner: SubprocessRunner,
) -> dict[str, Any]:
    try:
        completed = runner(
            argv,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
            env=env,
        )
    except FileNotFoundError as exc:
        raise ScannerExecutionError(f"Scanner binary not found: {argv[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ScannerExecutionError(
            f"Scanner {argv[0]} timed out after {timeout_seconds}s"
        ) from exc

    if completed.returncode != 0:
        stderr = (completed.stderr or "").strip()[:500]
        raise ScannerExecutionError(
            f"Scanner {argv[0]} failed with exit code {completed.returncode}: {stderr}"
        )

    try:
        parsed = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise ScannerExecutionError(f"Scanner {argv[0]} emitted invalid JSON: {exc.msg}") from exc

    if not isinstance(parsed, dict):
        raise ScannerExecutionError(f"Scanner {argv[0]} output must be a JSON object")

    return parsed


def run_syft_scan(
    target: str | Path,
    *,
    workspace_root: str | Path | None = None,
    output_format: str = "cyclonedx-json",
    timeout_seconds: int = DEFAULT_SCANNER_TIMEOUT_SECONDS,
    runner: SubprocessRunner = subprocess.run,
) -> dict[str, Any]:
    """Run Syft with allowlisted args, no shell, and workspace bounds."""
    if output_format not in ALLOWED_SYFT_FORMATS:
        raise ScannerError(f"Unsupported syft output format: {output_format}")
    _validate_timeout(timeout_seconds)

    resolved = _resolve_target_path(target, workspace_root=workspace_root)
    source_arg = f"dir:{resolved}" if resolved.is_dir() else f"file:{resolved}"
    argv = ["syft", "scan", source_arg, "-o", output_format]
    env = _minimal_env({"SYFT_CHECK_FOR_APP_UPDATE": "false"})
    return _run_json_command(argv, env=env, timeout_seconds=timeout_seconds, runner=runner)


def run_grype_scan(
    sbom_path: str | Path,
    *,
    workspace_root: str | Path | None = None,
    cache_dir: str | Path | None = None,
    timeout_seconds: int = DEFAULT_SCANNER_TIMEOUT_SECONDS,
    runner: SubprocessRunner = subprocess.run,
) -> dict[str, Any]:
    """Run Grype offline against a validated SBOM inside ALLOWED_WORKSPACE_ROOT."""
    _validate_timeout(timeout_seconds)
    try:
        resolved_sbom = resolve_workspace_path(sbom_path, workspace_root=workspace_root)
    except ValueError as exc:
        raise ScannerError(str(exc)) from exc

    resolved_cache = _resolve_cache_dir(cache_dir)
    extra_env = {
        "GRYPE_DB_AUTO_UPDATE": "false",
        "GRYPE_CHECK_FOR_APP_UPDATE": "false",
    }
    if resolved_cache is not None:
        extra_env["GRYPE_DB_CACHE_DIR"] = str(resolved_cache)

    argv = ["grype", f"sbom:{resolved_sbom}", "-o", "json"]
    env = _minimal_env(extra_env)
    return _run_json_command(argv, env=env, timeout_seconds=timeout_seconds, runner=runner)


def is_offline_scanner_enabled(enabled: bool | None = None) -> bool:
    if enabled is not None:
        return enabled
    return os.environ.get("ENABLE_OFFLINE_SCANNERS", "false").strip().lower() in {
        "1",
        "true",
        "yes",
    }


def offline_scan(
    target: str | Path,
    *,
    workspace_root: str | Path | None = None,
    cache_dir: str | Path | None = None,
    enabled: bool | None = None,
    timeout_seconds: int = DEFAULT_SCANNER_TIMEOUT_SECONDS,
    runner: SubprocessRunner = subprocess.run,
) -> dict[str, Any]:
    """Opt-in offline scanner wrapper enforcing shell=False, workspace bounds, and no DB updates."""
    if not is_offline_scanner_enabled(enabled):
        return {
            "enabled": False,
            "status": "skipped",
            "reason": "Set ENABLE_OFFLINE_SCANNERS=true or pass enabled=True to execute scanners.",
        }

    # Validate target path bounds before invoking any subprocess.
    resolved_target = _resolve_target_path(target, workspace_root=workspace_root)
    syft_output = run_syft_scan(
        resolved_target,
        workspace_root=workspace_root,
        output_format="cyclonedx-json",
        timeout_seconds=timeout_seconds,
        runner=runner,
    )
    if resolved_target.is_file():
        grype_output = run_grype_scan(
            resolved_target,
            workspace_root=workspace_root,
            cache_dir=cache_dir,
            timeout_seconds=timeout_seconds,
            runner=runner,
        )
    else:
        grype_output = {"matches": [], "status": "skipped_directory_sbom"}

    return {
        "enabled": True,
        "status": "completed",
        "sbom": syft_output,
        "vulnerabilities": grype_output,
    }
