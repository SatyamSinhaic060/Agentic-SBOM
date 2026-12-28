# SPEC.md

Companion specification to `AGENTS.md` for the **Supply-Chain & SBOM Reachability Analyst** (Antigravity build target, AWS `ap-southeast-2`).

## 1. FastAPI & SSE Routes

All endpoints require auth + tenant/RBAC scoping (`tenant_id` derived from token, never trusted from body alone).

| Method | Path | Purpose | Response |
| :--- | :--- | :--- | :--- |
| `GET` | `/healthz` | Liveness/readiness probe | `200 {"status":"ok"}` |
| `POST` | `/v1/ingest/sbom` | Upload/register CycloneDX SBOM + scan metadata | `202 {"job_id","sbom_id","sha256"}` |
| `POST` | `/v1/ingest/advisories` | Index sanitized KEV/CSAF/advisory docs | `202 {"batch_id","doc_count"}` |
| `POST` | `/v1/runs/stream` | Start LangGraph reachability analysis (SSE) | `text/event-stream` (`token`, `step`, `interrupt`, `result`, `error`) |
| `POST` | `/v1/runs/{thread_id}/resume` | Resume `interrupt()` with HITL decision (SSE) | `text/event-stream` |
| `GET` | `/v1/runs/{thread_id}/audit` | Fetch redacted JSON audit trail | `200 {"thread_id","events":[...]}` |

### SSE Event Envelope
```json
{"event":"step","thread_id":"thr_01","node":"reachability","payload":{"pkg":"pkg:pypi/requests@2.31.0","reachable":true}}
