from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator
from typing import Annotated, Any, Literal, cast

from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, status
from fastapi.responses import StreamingResponse
from langgraph.checkpoint.memory import MemorySaver
from pydantic import BaseModel, Field

from src.graph.workflow import (
    AdvisoryStore,
    AuditStore,
    SBOMStore,
    build_workflow,
    invoke_workflow_resume,
    invoke_workflow_start,
    scoped_thread_id,
)
from src.ingestion.cyclonedx import (
    SBOMPathError,
    SBOMSizeError,
    SBOMValidationError,
    load_and_validate_sbom,
    validate_cyclonedx_bytes,
)
from src.llm.provider import LLMProvider, OfflineStubProvider, get_llm_provider


class AuthContext(BaseModel):
    tenant_id: str
    subject: str


class HealthResponse(BaseModel):
    status: Literal["ok"] = "ok"


class IngestSBOMRequest(BaseModel):
    sbom_path: str | None = None
    bom: dict[str, Any] | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class IngestSBOMResponse(BaseModel):
    job_id: str
    sbom_id: str
    sha256: str


class IngestAdvisoriesRequest(BaseModel):
    documents: list[dict[str, Any]] = Field(default_factory=list)


class IngestAdvisoriesResponse(BaseModel):
    batch_id: str
    doc_count: int


class RunStreamRequest(BaseModel):
    sbom_id: str
    query: str = ""
    options: dict[str, Any] = Field(default_factory=dict)


class RunResumeRequest(BaseModel):
    decision: Literal["approve", "reject", "modify"]
    payload: dict[str, Any] = Field(default_factory=dict)


class SSEEvent(BaseModel):
    event: Literal["token", "step", "interrupt", "result", "error"]
    thread_id: str
    node: str
    payload: dict[str, Any] = Field(default_factory=dict)


class AuditEvent(BaseModel):
    timestamp: str
    request_id: str
    tenant_id: str
    node: str
    action: str
    tool_name: str
    policy_decision: str
    latency_ms: float
    retrieved_doc_ids_and_hashes: list[dict[str, str]] = Field(default_factory=list)
    payload: dict[str, Any] = Field(default_factory=dict)


class AuditResponse(BaseModel):
    thread_id: str
    events: list[AuditEvent] = Field(default_factory=list)


def get_auth_context(
    authorization: str | None = Header(default=None),
) -> AuthContext:
    """Derive tenant identity from Bearer token; never trust tenant_id from body."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid bearer token",
        )
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Empty bearer token",
        )
    parts = token.split(":")
    if len(parts) >= 3 and parts[0] == "tenant" and parts[1]:
        return AuthContext(tenant_id=parts[1], subject=parts[2])
    return AuthContext(tenant_id="default", subject="token-user")


AuthDep = Annotated[AuthContext, Depends(get_auth_context)]


def _format_sse(event: SSEEvent) -> str:
    return f"data: {event.model_dump_json()}\n\n"


def create_app(
    *,
    llm_provider: LLMProvider | None = None,
) -> FastAPI:
    application = FastAPI(title="Agentic-SBOM API", version="0.1.0")
    sbom_store = SBOMStore()
    advisory_store = AdvisoryStore()
    audit_store = AuditStore()
    checkpointer = MemorySaver()
    provider = llm_provider if llm_provider is not None else OfflineStubProvider()
    workflow = build_workflow(
        checkpointer=checkpointer,
        llm_provider=provider,
        advisory_store=advisory_store,
        audit_store=audit_store,
    )

    ingest_router = APIRouter(prefix="/v1/ingest", tags=["ingest"])
    runs_router = APIRouter(prefix="/v1/runs", tags=["runs"])

    @application.get("/healthz", response_model=HealthResponse, tags=["health"])
    def healthz() -> HealthResponse:
        return HealthResponse(status="ok")

    @ingest_router.post(
        "/sbom",
        response_model=IngestSBOMResponse,
        status_code=status.HTTP_202_ACCEPTED,
    )
    def ingest_sbom(
        body: IngestSBOMRequest,
        auth: AuthDep,
    ) -> IngestSBOMResponse:
        if body.bom is None and body.sbom_path is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Provide either 'bom' or 'sbom_path'",
            )

        try:
            if body.sbom_path is not None:
                validated = load_and_validate_sbom(body.sbom_path)
            else:
                raw = json.dumps(body.bom, separators=(",", ":"), sort_keys=True).encode("utf-8")
                validated = validate_cyclonedx_bytes(raw)
        except SBOMPathError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
        except SBOMSizeError as exc:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail=str(exc)
            ) from exc
        except SBOMValidationError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        sbom_id = f"sbom_{uuid.uuid4().hex[:12]}"
        bom_dict = validated.bom.model_dump(by_alias=True, exclude_none=True)
        sbom_store.put(auth.tenant_id, sbom_id, bom_dict, validated.sha256)

        return IngestSBOMResponse(
            job_id=f"job_{uuid.uuid4().hex[:12]}",
            sbom_id=sbom_id,
            sha256=validated.sha256,
        )

    @ingest_router.post(
        "/advisories",
        response_model=IngestAdvisoriesResponse,
        status_code=status.HTTP_202_ACCEPTED,
    )
    def ingest_advisories(
        body: IngestAdvisoriesRequest,
        auth: AuthDep,
    ) -> IngestAdvisoriesResponse:
        indexed = advisory_store.index(auth.tenant_id, body.documents)
        return IngestAdvisoriesResponse(
            batch_id=f"batch_{uuid.uuid4().hex[:12]}",
            doc_count=len(indexed),
        )

    @runs_router.post("/stream")
    async def stream_run(
        body: RunStreamRequest,
        auth: AuthDep,
    ) -> StreamingResponse:
        thread_id = f"thr_{uuid.uuid4().hex[:12]}"
        audit_store.register_thread(auth.tenant_id, thread_id)
        stored = sbom_store.get(auth.tenant_id, body.sbom_id)
        source_root = str(body.options.get("source_root", "")) if body.options else ""
        raw_grype = body.options.get("grype_report") if body.options else None
        grype_report = raw_grype if isinstance(raw_grype, dict) else None
        raw_prov = body.options.get("provenance") if body.options else None
        provenance = raw_prov if isinstance(raw_prov, dict) else None

        async def event_generator() -> AsyncIterator[str]:
            yield _format_sse(
                SSEEvent(
                    event="step",
                    thread_id=thread_id,
                    node="start",
                    payload={"sbom_id": body.sbom_id, "status": "queued"},
                )
            )
            if stored is None:
                yield _format_sse(
                    SSEEvent(
                        event="error",
                        thread_id=thread_id,
                        node="start",
                        payload={"error": f"SBOM not found for tenant: {body.sbom_id}"},
                    )
                )
                return

            bom_dict, _sha256 = stored
            result, interrupts = invoke_workflow_start(
                workflow,
                tenant_id=auth.tenant_id,
                thread_id=thread_id,
                sbom_id=body.sbom_id,
                bom=bom_dict,
                query=body.query,
                source_root=source_root,
                grype_report=grype_report,
                provenance=provenance,
            )
            if interrupts:
                for intr in interrupts:
                    yield _format_sse(
                        SSEEvent(
                            event="interrupt",
                            thread_id=thread_id,
                            node="hitl_gate",
                            payload=intr,
                        )
                    )
                return

            yield _format_sse(
                SSEEvent(
                    event="result",
                    thread_id=thread_id,
                    node="apply_action",
                    payload={
                        "summary": result.get("summary", ""),
                        "cited_doc_ids": result.get("cited_doc_ids", []),
                        "retrieved_doc_ids_and_hashes": result.get(
                            "retrieved_doc_ids_and_hashes", []
                        ),
                        "findings": result.get("findings", []),
                        "enriched_findings": result.get("enriched_findings", []),
                        "needs_review_findings": result.get("needs_review_findings", []),
                        "reachability_buckets": result.get("reachability_buckets", {}),
                        "staleness_warnings": result.get("staleness_warnings", []),
                        "fail_closed": result.get("fail_closed", False),
                        "triage_summary": result.get("triage_summary", {}),
                        "triage_markdown": result.get("triage_markdown", ""),
                        "applied_actions": result.get("applied_actions", []),
                    },
                )
            )

        return StreamingResponse(event_generator(), media_type="text/event-stream")

    @runs_router.post("/{thread_id}/resume")
    async def resume_run(
        thread_id: str,
        body: RunResumeRequest,
        auth: AuthDep,
    ) -> StreamingResponse:
        if not audit_store.owns_thread(auth.tenant_id, thread_id):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Run thread not found",
            )

        config = {"configurable": {"thread_id": scoped_thread_id(auth.tenant_id, thread_id)}}
        snapshot = workflow.get_state(cast(Any, config))
        already_completed = not bool(snapshot.next)

        async def event_generator() -> AsyncIterator[str]:
            if already_completed:
                values = dict(snapshot.values)
                yield _format_sse(
                    SSEEvent(
                        event="result",
                        thread_id=thread_id,
                        node="resume",
                        payload={
                            "decision": body.decision,
                            "idempotent_replay": True,
                            "applied_actions": values.get("applied_actions", []),
                        },
                    )
                )
                return

            result = invoke_workflow_resume(
                workflow,
                tenant_id=auth.tenant_id,
                thread_id=thread_id,
                decision=body.decision,
                payload=body.payload,
            )
            yield _format_sse(
                SSEEvent(
                    event="result",
                    thread_id=thread_id,
                    node="resume",
                    payload={
                        "decision": body.decision,
                        "idempotent_replay": False,
                        "summary": result.get("summary", ""),
                        "cited_doc_ids": result.get("cited_doc_ids", []),
                        "applied_actions": result.get("applied_actions", []),
                    },
                )
            )

        return StreamingResponse(event_generator(), media_type="text/event-stream")

    @runs_router.get("/{thread_id}/audit", response_model=AuditResponse)
    def get_run_audit(
        thread_id: str,
        auth: AuthDep,
    ) -> AuditResponse:
        entries = audit_store.get(auth.tenant_id, thread_id)
        return AuditResponse(
            thread_id=thread_id,
            events=[
                AuditEvent(
                    timestamp=e["timestamp"],
                    request_id=e["request_id"],
                    tenant_id=e["tenant_id"],
                    node=e["node"],
                    action=e["action"],
                    tool_name=e["tool_name"],
                    policy_decision=e["policy_decision"],
                    latency_ms=e["latency_ms"],
                    retrieved_doc_ids_and_hashes=e["retrieved_doc_ids_and_hashes"],
                    payload=e["payload"],
                )
                for e in entries
            ],
        )

    application.include_router(ingest_router)
    application.include_router(runs_router)
    return application


app = create_app(llm_provider=get_llm_provider("stub"))
