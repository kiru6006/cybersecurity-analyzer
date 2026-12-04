from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.ai_agents.router import build_ai_router
from app.audit.router import build_audit_router
from app.auth.security import build_auth_router
from app.connectors.router import build_connectors_router
from app.core.config import settings
from app.core.db import Base, SessionLocal, engine
from app.core.hardening import SecurityHardeningMiddleware
from app.core.taxonomy import (
    BusinessImpact,
    IssueType,
    LifecycleStage,
    RoleSlug,
    ScanCategory,
    SecurityDomain,
    Surface,
    ThreatOrigin,
)
from app.findings.router import build_findings_router
from app.governance.router import build_governance_router
from app.graph.router import build_graph_and_assets_router
from app.ops.router import build_ops_and_taxonomy_router
from app.remediation.router import build_remediation_router
from app.seed import seed_demo_data
from app.threat_intel.router import build_threat_intel_router


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_demo_data(db)
    yield


def create_app() -> FastAPI:
    app = FastAPI(title=settings.app_name, version="0.1.0", lifespan=lifespan)
    app.add_middleware(SecurityHardeningMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/healthz", tags=["ops"])
    def healthz() -> dict:
        return {"status": "ok", "residency_region": settings.residency_region}

    @app.get(f"{settings.api_prefix}/taxonomy", tags=["taxonomy"])
    def get_taxonomy_catalog() -> dict:
        return {
            "domains": [e.value for e in SecurityDomain],
            "surfaces": [e.value for e in Surface],
            "origins": [e.value for e in ThreatOrigin],
            "issue_types": [e.value for e in IssueType],
            "impacts": [e.value for e in BusinessImpact],
            "scan_categories": [e.value for e in ScanCategory],
            "stages": [e.value for e in LifecycleStage],
            "roles": [e.value for e in RoleSlug],
        }

    app.include_router(build_auth_router(), prefix=settings.api_prefix)
    app.include_router(build_findings_router(), prefix=settings.api_prefix)
    app.include_router(build_graph_and_assets_router(), prefix=settings.api_prefix)
    app.include_router(build_connectors_router(), prefix=settings.api_prefix)
    app.include_router(build_threat_intel_router(), prefix=settings.api_prefix)
    app.include_router(build_remediation_router(), prefix=settings.api_prefix)
    app.include_router(build_ai_router(), prefix=settings.api_prefix)
    app.include_router(build_governance_router(), prefix=settings.api_prefix)
    app.include_router(build_ops_and_taxonomy_router(), prefix=settings.api_prefix)
    app.include_router(build_audit_router(), prefix=settings.api_prefix)
    return app


app = create_app()
