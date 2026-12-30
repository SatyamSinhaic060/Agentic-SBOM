# Agentic-SBOM

Security-hardened, serverless-containerized RAG AI agent for supply-chain and Software Bill of Materials (SBOM) reachability analysis. Designed around zero-trust boundaries, deterministic scanning and AST tooling, tenant-scoped LangGraph orchestration, human-in-the-loop (HITL) approval gates, tamper-evident/redacted audit trails, and AWS SSM / IMDSv2 infrastructure hardening (`ap-southeast-2`).

## Table of Contents

- [Architecture & Trust Boundaries](#architecture--trust-boundaries)
- [Repository Layout](#repository-layout)
- [Security Controls & Red-Team Coverage](#security-controls--red-team-coverage)
- [Local Setup & Verification](#local-setup--verification)
- [Running with Docker Compose](#running-with-docker-compose)
- [CLI Reference & End-to-End Walkthrough](#cli-reference--end-to-end-walkthrough)
- [Audit Log Schema](#audit-log-schema)
- [Evaluation (`promptfoo`)](#evaluation-promptfoo)
- [AWS Infrastructure & Deployment (`infra/main.tf`)](#aws-infrastructure--deployment-inframaintf)
- [Portfolio Evidence & Troubleshooting](#portfolio-evidence--troubleshooting)

## Architecture & Trust Boundaries

- **API & SSE Streaming (`src/api/main.py`)**: FastAPI service exposing:
  - `GET /healthz`
  - `POST /v1/ingest/sbom`
  - `POST /v1/ingest/advisories`
  - `POST /v1/runs/stream` (Server-Sent Events)
  - `POST /v1/runs/{thread_id}/resume`
  - `GET /v1/runs/{thread_id}/audit`
  Uses bearer-token authentication and derives `tenant_id` scope server-side rather than trusting client-supplied tenant headers.
- **Ingestion & Validation (`src/ingestion/cyclonedx.py`)**: CycloneDX 1.6 Pydantic validation, `sha256` content hashing, size caps, path/symlink traversal guards rooted at `ALLOWED_WORKSPACE_ROOT`, and cycle-safe dependency graph parsing (`build_dependency_graph`, `find_dependency_paths`).
- **Deterministic Tooling (`src/tools/`)**:
  - `scanners.py`: Sandboxed Syft/Grype wrappers (`shell=False`, allowlisted arguments, timeouts, bounded paths) plus opt-in `offline_scan` (`ENABLE_OFFLINE_SCANNERS=true`, `GRYPE_DB_AUTO_UPDATE=false`, skipped by default).
  - `reachability.py`: Python AST import and call-graph reachability analyzer covering both direct and transitive/indirect CycloneDX `dependencies` paths, plus `enrich_findings_with_kev_epss`.
- **Orchestration & HITL (`src/graph/`)**:
  - `state.py`: Typed workflow state, findings, `retrieved_doc_ids_and_hashes`, `enriched_findings`, idempotency keys, and audit event structures.
  - `workflow.py`: LangGraph pipeline (`start` → `retrieve_advisories` → `analyze_reachability` → `enrich_kev_epss` → `synthesize` → `hitl_gate` → `apply_action`) with tenant-scoped checkpointing, per-node tool allowlists, grounded citation filtering (`cited_doc_ids`), and `interrupt()` gates before mutating VEX state.
- **LLM & Pre-LLM Redaction (`src/llm/provider.py`, redactor)**: `google-genai` primary client with an Ollama fallback seam; strips secrets, tokens, credentials, and sensitive hostnames before external LLM calls.
- **CLI (`src/cli.py`)**: `sbom-cli` supporting `health`, `ingest-sbom`, `stream-run`, `resume-run`, and `audit`.

## Repository Layout

```text
├── .agents/AGENTS.md          # Agent operating rules and security invariants
├── SPEC.md                    # API, state, checkpointing, and workflow contract
├── Makefile                   # Local lint, type, test, secret scan, and Terraform targets
├── pyproject.toml             # Dependencies, ruff, mypy, and pytest marker config
├── .env.example               # Environment template (copy locally to .env; never commit)
├── .gitignore                 # Ignores .env, .venv/, .terraform/, *.tfstate*, *.sqlite
├── promptfooconfig.yaml       # Grounding and prompt-injection evaluation config
├── fixtures/                  # Sample CycloneDX SBOM and KEV advisory fixtures
├── src/
│   ├── api/                   # FastAPI routes, auth, SSE streaming, audit endpoints
│   ├── graph/                 # LangGraph state, workflow, HITL gates, checkpointer
│   ├── ingestion/             # CycloneDX 1.6 parser and path-traversal guards
│   ├── llm/                   # Provider abstraction and redaction layer
│   ├── tools/                 # Sandboxed scanners and AST reachability analyzer
│   └── cli.py                 # CLI entrypoint (sbom-cli)
├── tests/
│   ├── test_slice1.py                  # Ingestion and validation tests
│   ├── test_slice2.py                  # Tooling and redaction tests
│   ├── test_slice3.py                  # Graph, HITL interrupt/resume, and API tests
│   ├── test_audit_schema.py            # Required audit fields and secret-redaction tests
│   ├── test_transitive_and_citations.py # Transitive deps, KEV RAG citations, offline_scan
│   └── security/
│       └── test_redteam.py             # pytest -m security_redteam suite
├── .github/workflows/ci.yml            # CI: ruff, mypy, pytest, terraform, gitleaks
└── infra/
    ├── Dockerfile             # Hardened Python 3.11-slim non-root container image
    ├── docker-compose.yml     # Local hardened runtime (read-only FS, cap_drop, loopback)
    └── main.tf                # Terraform config (ap-southeast-2, SSM, IMDSv2)
```

## Security Controls & Red-Team Coverage

- **Authentication & Tenant Isolation**: Unauthenticated requests return `401`/`403` (`Missing or invalid bearer token`); checkpoints and audit trails are scoped per tenant.
- **Filesystem & Supply-Chain Guards**: Rejects path traversal, symlinks escaping `ALLOWED_WORKSPACE_ROOT`, oversized payloads, and shell injection (`shell=False`).
- **HITL Idempotency**: State-changing VEX updates pause at `hitl_gate` with an idempotency key and require explicit `approve` / `reject` / `modify` before `apply_action`.
- **Automated Red-Team Suite (`tests/security/test_redteam.py`)**: Marked `security_redteam`, covering indirect prompt injection in RAG/SBOM fields, VEX/SBOM poisoning, SSRF, path traversal, metadata-filter injection, and cross-tenant audit/checkpoint isolation.

## Local Setup & Verification

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env

# Static analysis, typing, and tests
.venv/bin/ruff check .
.venv/bin/mypy src
.venv/bin/pytest -m "not security_redteam"
.venv/bin/pytest -m security_redteam

# Terraform formatting and validation (no backend state required)
terraform -chdir=infra init -backend=false
terraform -chdir=infra fmt -check
terraform -chdir=infra validate

# Secret scanning
gitleaks detect --source . --no-git
gitleaks protect --staged
```

## Running with Docker Compose

`.env.example` is only a template—copy it to `.env` before starting Compose (`.env` stays gitignored):

```bash
cp .env.example .env
docker compose -f infra/docker-compose.yml up --build
```

Container hardening in `infra/docker-compose.yml`:

- Bound to loopback `127.0.0.1:8000`
- Non-root user (`UID 10001`)
- `read_only: true` root filesystem
- `cap_drop: [ALL]` and `security_opt: [no-new-privileges:true]`
- `noexec` `/tmp` tmpfs and read-only fixtures mount

To inspect status from another shell, always pass `-f infra/docker-compose.yml`:

```bash
docker compose -f infra/docker-compose.yml ps
```

## CLI Reference & End-to-End Walkthrough

Note that `--base-url` and `--timeout` are **top-level** options before the subcommand:

```bash
# 1. Health check (GET /healthz returns {"status":"ok"}; root / returns 404)
curl -s [http://127.0.0.1:8000/healthz](http://127.0.0.1:8000/healthz)
.venv/bin/python -m src.cli --base-url [http://127.0.0.1:8000](http://127.0.0.1:8000) health

# 2. Ingest sample CycloneDX 1.6 SBOM
.venv/bin/python -m src.cli --base-url http://127.0.0.1:8000 ingest-sbom \
  --workspace-root "$(pwd)" \
  --token "dev-tenant-token" \
  fixtures/sample_sbom.cdx.json

# 2b. Ingest KEV advisories (expects {"documents": [...]}; supports catalog envelopes)
curl -s -X POST http://127.0.0.1:8000/v1/ingest/advisories \
  -H "Authorization: Bearer dev-tenant-token" \
  -H "Content-Type: application/json" \
  -d "{\"documents\":[$(cat fixtures/sample_kev.json)]}"

# 3. Stream a run (pauses at hitl_gate with a thread_id and idempotency_key)
.venv/bin/python -m src.cli --base-url [http://127.0.0.1:8000](http://127.0.0.1:8000) stream-run \
  --sbom-id <sbom_id> \
  --query "Identify reachable vulnerable dependencies and KEV impact" \
  --token "dev-tenant-token"

# 4. Resume at the HITL gate (approve | reject | modify)
.venv/bin/python -m src.cli --base-url [http://127.0.0.1:8000](http://127.0.0.1:8000) resume-run \
  --decision approve \
  --token "dev-tenant-token" \
  <thread_id>

# 5. Fetch the redacted audit log
.venv/bin/python -m src.cli --base-url [http://127.0.0.1:8000](http://127.0.0.1:8000) audit \
  --token "dev-tenant-token" \
  <thread_id>
```

## Audit Log Schema

Every event in `GET /v1/runs/{thread_id}/audit` includes:

- `timestamp` (UTC ISO-8601)
- `request_id`
- `tenant_id`
- `node` and `action`
- `tool_name`
- `policy_decision` (`allow`, `interrupt`, etc.)
- `latency_ms`
- `retrieved_doc_ids_and_hashes`
- `payload` (redacted; no raw secrets)

## Evaluation (`promptfoo`)

Run offline/local or free-tier grounding and prompt-injection checks using `promptfooconfig.yaml`:

```bash
npx promptfoo eval
```

## AWS Infrastructure & Deployment (`infra/main.tf`)

Deploying to AWS hosts and hardens the existing application rather than adding new agent logic:

- **Region**: `ap-southeast-2`
- **Identity & Access**: References an existing SSM instance profile (`data "aws_iam_instance_profile" "ssm_profile"` named `"Terraform"`) with no SSH keys (`key_name` omitted).
- **Metadata Hardening**: Enforces IMDSv2 (`http_tokens = "required"`, hop limit `1`).
- **What still belongs outside `infra/main.tf` for a live rollout**: ECR image build/push, SSM Parameter Store / Secrets Manager injection for runtime credentials, private networking/VPC inputs, CloudWatch log retention, and teardown automation.

```bash
aws sts get-caller-identity
export AWS_REGION=ap-southeast-2
terraform -chdir=infra plan
# terraform -chdir=infra apply   # only after reviewing plan & wiring container artifacts
```

## How Agentic-SBOM Mitigates Syft/Grype Gaps (and Remaining Scope)

- **Metadata & match noise (`src/ingestion/grype.py`)**: Normalizes Grype matches into typed records (`cve_id`, `package`, `version`, `purl`, `severity`, `fix_state`, `datasource`, `match_confidence`) and quarantines ambiguous entries (Go stdlib/binary fallbacks, missing PURL/version, CPE-only matches) as `needs_review` instead of silently dropping them.
- **SBOM/DB staleness & missing provenance (`src/ingestion/cyclonedx.py`)**: Validates optional `image_digest`, `source_commit`, `sbom_generated_at`, `grype_db_built_at`, `max_db_age_hours`, and `max_sbom_age_hours`; separates `build_provenance_warnings` (`missing_build_provenance`) from `freshness_warnings` (`stale_sbom`, `stale_vuln_db`) with `fail_closed` flags in state and audit events.
- **Missing reachability & context (`src/tools/reachability.py`)**: Joins normalized Grype findings against CycloneDX `dependencies` edges and Python AST imports/calls to separate `reachable_critical_high`, `transitive_only`, and `unreferenced_or_inert` (plus `reachable_other` for direct medium/low matches).
- **Suppression drift (`src/tools/reachability.py`, `src/graph/workflow.py`)**: Rejects `not_affected` VEX waivers lacking `owner`, `reason`, `justification`, future `expires_at`, or a grounded advisory `doc_id`, and requires `hitl_gate` approval before recording decisions.
- **Central triage & readable audit exports (`src/tools/triage.py`)**: Deduplicates advisory `doc_id` references with CVE/package/severity mappings and `sha256` hashes, renders compact JSON/Markdown triage summaries, and compacts large audit exports without dropping compliance fields.
- **Remaining non-goals**: Agentic-SBOM does **not** replace dedicated **secret scanning** (e.g., Gitleaks), **IaC/SAST/DAST** tooling, or **runtime enforcement** (eBPF/admission controllers).

## Not Yet a Full Vulnerability Scanner

Current baseline limitations (by design for this portfolio/reference implementation):

- **No bundled live CVE database**: `syft`/`grype` binaries are documented (pinned + checksum-verified) in `infra/Dockerfile` but not installed by default; `offline_scan` is opt-in (`ENABLE_OFFLINE_SCANNERS=true`) and runs with `GRYPE_DB_AUTO_UPDATE=false`.
- **No automatic vulnerability discovery from raw source**: Reachability runs against CVEs already present in the ingested CycloneDX 1.6 SBOM and advisories ingested via `POST /v1/ingest/advisories`.
- **Python AST reachability only**: Call-graph and import analysis covers Python `.py` files and CycloneDX `dependencies` edges (direct and indirect/transitive); it does not perform full inter-procedural dataflow or multi-language reachability.
- **In-memory default stores**: SBOM, advisory, audit, and checkpoint stores default to tenant-isolated in-memory structures for local/test runs (persistent SQLite/external backends are future hardening work).
- **EPSS enrichment hook**: `enrich_findings_with_kev_epss` accepts optional EPSS score maps; live EPSS feed fetching is intentionally excluded from request paths.

## Portfolio Evidence & Troubleshooting

- **`{"detail":"Not Found"}` on `/`**: Expected when no landing page route is registered; use `/healthz` or `/openapi.json`.
- **`{"detail":"Missing or invalid bearer token"}`**: Expected auth enforcement; pass `--token`.
- **`gitleaks` false positives**: Replace synthetic test tokens (such as JWT-shaped fixtures in tests) with non-matching test values or scoped `.gitleaksignore` entries, and verify `.env` is ignored via `git check-ignore -v .env`.
- **Verified baseline (local WSL2 + Docker)**: `ruff` clean, `mypy` clean (15 source files), `pytest -m "not security_redteam"` (**22 passed**), `pytest -m security_redteam` (**6 passed**), Terraform `fmt -check` & `validate` passing, `gitleaks protect --staged` clean, and end-to-end CLI `ingest-sbom` → `stream-run` → `resume-run` → `audit` verified against `http://127.0.0.1:8000`.

## End-to-End Verification (Docker + CLI)

1. Start the stack and verify health:
   ```bash
   docker compose -f infra/docker-compose.yml up -d --build
   curl -sf [http://127.0.0.1:8000/healthz](http://127.0.0.1:8000/healthz)
   ```

2. Generate SBOM + Grype report (ensure CycloneDX `specVersion` is `1.6` if required by ingestion):
   ```bash
   mkdir -p /tmp/sbom-test
   syft dir:. --exclude './.venv/**' --exclude '**/.git/**' -o cyclonedx-json=/tmp/sbom-test/app.cdx.json
   grype sbom:/tmp/sbom-test/app.cdx.json -o json > /tmp/sbom-test/grype.json
   ```

3. Ingest SBOM and deduplicated advisories:
   ```bash
   .venv/bin/python -m src.cli --base-url [http://127.0.0.1:8000](http://127.0.0.1:8000) ingest-sbom \
     --workspace-root /tmp/sbom-test --token "dev-tenant-token" /tmp/sbom-test/app.cdx16.json
   curl -sf -X POST [http://127.0.0.1:8000/v1/ingest/advisories](http://127.0.0.1:8000/v1/ingest/advisories) \
     -H "Authorization: Bearer dev-tenant-token" \
     -H "Content-Type: application/json" \
     --data-binary @/tmp/sbom-test/advisories_dedup.json
   ```

4. Stream with inline `options.grype_report` and `options.provenance` (pauses at `hitl_gate` with `event: "interrupt"`), then resume and inspect audit:
   ```bash
   curl -sN -X POST [http://127.0.0.1:8000/v1/runs/stream](http://127.0.0.1:8000/v1/runs/stream) \
     -H "Authorization: Bearer dev-tenant-token" \
     -H "Content-Type: application/json" \
     --data-binary @/tmp/sbom-test/stream_req.json | tee /tmp/sbom-test/stream.sse

   .venv/bin/python -m src.cli --base-url [http://127.0.0.1:8000](http://127.0.0.1:8000) resume-run \
     --decision approve --token "dev-tenant-token" "$THREAD_ID"

   .venv/bin/python -m src.cli --base-url [http://127.0.0.1:8000](http://127.0.0.1:8000) audit \
     --token "dev-tenant-token" "$THREAD_ID"
   ```
