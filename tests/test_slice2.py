from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from src.llm.redactor import (
    REDACTED_CREDENTIAL,
    REDACTED_HOST,
    REDACTED_SECRET,
    REDACTED_TOKEN,
    redact_mapping,
    redact_text,
)
from src.tools.reachability import analyze_reachability
from src.tools.scanners import (
    ScannerError,
    ScannerExecutionError,
    run_grype_scan,
    run_syft_scan,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_SBOM = REPO_ROOT / "fixtures" / "sample_sbom.cdx.json"


def test_redact_text_strips_secrets_tokens_and_hosts() -> None:
    aws_key = "AKIA" + "0123456789ABCDEF"
    gemini_key = "AIza" + "a" * 35
    sample = (
        f"aws={aws_key} gemini={gemini_key} "
        "Authorization: Bearer supersecrettoken123 "
        "url=https://admin:hunter2@db.internal:5432/app "
        "ip=10.24.1.9"
    )
    redacted = redact_text(sample)

    assert aws_key not in redacted
    assert gemini_key not in redacted
    assert "supersecrettoken123" not in redacted
    assert "hunter2" not in redacted
    assert "db.internal" not in redacted
    assert "10.24.1.9" not in redacted
    assert REDACTED_SECRET in redacted
    assert REDACTED_TOKEN in redacted
    assert REDACTED_CREDENTIAL in redacted
    assert REDACTED_HOST in redacted

def test_redact_mapping_masks_sensitive_keys() -> None:
    data = {
        "service": "api",
        "api_key": "should-not-leak",
        "nested": {"password": "pw", "host": "svc.corp"},
    }
    redacted = redact_mapping(data)
    assert redacted["service"] == "api"
    assert redacted["api_key"] == REDACTED_SECRET
    assert redacted["nested"]["password"] == REDACTED_SECRET
    assert redacted["nested"]["host"] == REDACTED_HOST


def test_scanners_validate_args_and_paths(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")

    with pytest.raises(ScannerError):
        run_syft_scan(workspace, workspace_root=workspace, output_format="table")

    with pytest.raises(ScannerError):
        run_syft_scan(workspace, workspace_root=workspace, timeout_seconds=0)

    with pytest.raises(ScannerError):
        run_syft_scan("../outside.json", workspace_root=workspace)

    with pytest.raises(ScannerError):
        run_grype_scan("../outside.json", workspace_root=workspace)


def test_scanners_enforce_no_shell_and_offline_env(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    sbom_file = workspace / "sbom.cdx.json"
    sbom_file.write_bytes(SAMPLE_SBOM.read_bytes())
    cache_dir = tmp_path / "grype-cache"
    cache_dir.mkdir()

    calls: list[tuple[list[str], dict[str, Any]]] = []

    def fake_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(
            args=argv,
            returncode=0,
            stdout=json.dumps({"ok": True}),
            stderr="",
        )

    syft_res = run_syft_scan(
        sbom_file,
        workspace_root=workspace,
        output_format="cyclonedx-json",
        runner=fake_runner,
    )
    assert syft_res == {"ok": True}
    syft_argv, syft_kwargs = calls[0]
    assert syft_argv[:2] == ["syft", "scan"]
    assert syft_kwargs["shell"] is False

    grype_res = run_grype_scan(
        "sbom.cdx.json",
        workspace_root=workspace,
        cache_dir=cache_dir,
        runner=fake_runner,
    )
    assert grype_res == {"ok": True}
    grype_argv, grype_kwargs = calls[1]
    assert grype_argv[0] == "grype"
    assert grype_kwargs["shell"] is False
    assert grype_kwargs["env"]["GRYPE_DB_AUTO_UPDATE"] == "false"
    assert grype_kwargs["env"]["GRYPE_DB_CACHE_DIR"] == str(cache_dir.resolve())

    def failing_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=argv, returncode=1, stdout="", stderr="boom")

    with pytest.raises(ScannerExecutionError):
        run_grype_scan("sbom.cdx.json", workspace_root=workspace, runner=failing_runner)


def test_reachability_on_sample_sbom_fixture(tmp_path: Path) -> None:
    bom = json.loads(SAMPLE_SBOM.read_text(encoding="utf-8"))

    # Unused repo -> unreachable
    empty_app = tmp_path / "empty_app"
    empty_app.mkdir()
    (empty_app / "app.py").write_text("print('hello')\n", encoding="utf-8")

    unreachable_findings = analyze_reachability(bom, empty_app)
    assert len(unreachable_findings) == 1
    assert unreachable_findings[0]["package"] == "requests"
    assert unreachable_findings[0]["cve_id"] == "CVE-2023-32681"
    assert unreachable_findings[0]["vex_status"] == "under_investigation"
    assert unreachable_findings[0]["reachable"] is False
    assert unreachable_findings[0]["call_paths"] == []

    # Importing + calling requests + dangerous eval -> reachable + malicious signal
    active_app = tmp_path / "active_app"
    active_app.mkdir()
    (active_app / "main.py").write_text(
        "import requests as req\n"
        "def fetch():\n"
        "    return req.get('https://example.com')\n"
        "def bad(x):\n"
        "    return eval(x)\n",
        encoding="utf-8",
    )

    findings = analyze_reachability(bom, active_app)
    assert len(findings) == 1
    f = findings[0]
    assert set(f.keys()) == {
        "package",
        "version",
        "purl",
        "cve_id",
        "vex_status",
        "reachable",
        "call_paths",
        "malicious_signals",
    }
    assert f["version"] == "2.31.0"
    assert f["purl"] == "pkg:pypi/requests@2.31.0"
    assert f["reachable"] is True
    assert any("req.get()" in p for p in f["call_paths"])
    assert any("call:eval" in s for s in f["malicious_signals"])
