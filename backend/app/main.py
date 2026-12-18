"""Main FastAPI application for the Proprietary Medical Escort & Full-Course Care Platform."""
import os
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.core.audit import verify_audit_chain
from app.core.config import settings
from app.core.database import get_conn, init_db
from app.core.security import CurrentUser, require_roles
from app.modules.auth.router import router as auth_router
from app.modules.b2h_b2b.router import router as b2b_router
from app.modules.crossborder_ai.router import router as crossborder_router
from app.modules.partner_settlement.router import router as partner_router
from app.modules.triage_cases.router import router as cases_router
from app.modules.workorders_sop.router import router as workorders_router


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings.validate_production_security()
    init_db(seed=True)
    yield


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="面向专业陪诊、专病全程管理、国际医疗服务与企业健康服务的全栈自主研发系统平台",
    lifespan=lifespan,
)

cors_origins = settings.cors_origins_list
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=("*" not in cors_origins),
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(cases_router)
app.include_router(workorders_router)
app.include_router(b2b_router)
app.include_router(partner_router)
app.include_router(crossborder_router)


@app.get("/health")
def health_check():
    return {"status": "ok", "app": settings.app_name, "version": settings.app_version}


@app.get("/api/dashboard/overview")
def hq_dashboard_overview(user: CurrentUser = Depends(require_roles("HQ_ADMIN", "PRIMARY_OWNER", "PARTNER_ADMIN"))):
    with get_conn(user=user) as conn:
        chain = verify_audit_chain(conn)
        if user.is_hq:
            cases_cnt = conn.scalar("SELECT COUNT(*) FROM service_cases")
            wo_cnt = conn.scalar("SELECT COUNT(*) FROM work_orders")
            followup_cnt = conn.scalar("SELECT COUNT(*) FROM followup_tasks")
            leads_cnt = conn.scalar("SELECT COUNT(*) FROM overseas_leads")
            avg_wait = conn.scalar("SELECT AVG(wait_minutes) FROM work_orders WHERE wait_minutes IS NOT NULL")
            audit_cnt = chain["total_entries"]
            scope = "GLOBAL"
        else:
            cases_cnt = conn.scalar(
                "SELECT COUNT(*) FROM service_cases WHERE tenant_id = :tid",
                {"tid": user.tenant_id},
            )
            wo_cnt = conn.scalar(
                "SELECT COUNT(*) FROM work_orders WHERE owner_tenant_id = :tid OR executor_tenant_id = :tid",
                {"tid": user.tenant_id},
            )
            followup_cnt = conn.scalar(
                """
                SELECT COUNT(*) FROM followup_tasks ft
                JOIN service_cases sc ON ft.case_id = sc.id
                WHERE sc.tenant_id = :tid OR ft.primary_owner_id = :uid
                """,
                {"tid": user.tenant_id, "uid": user.user_id},
            )
            leads_cnt = 0
            avg_wait = conn.scalar(
                """
                SELECT AVG(wait_minutes) FROM work_orders
                WHERE wait_minutes IS NOT NULL AND (owner_tenant_id = :tid OR executor_tenant_id = :tid)
                """,
                {"tid": user.tenant_id},
            )
            audit_cnt = conn.scalar(
                "SELECT COUNT(*) FROM audit_logs WHERE tenant_id = :tid",
                {"tid": user.tenant_id},
            )
            scope = "TENANT"

        return {
            "scope": scope,
            "tenant_id": user.tenant_id,
            "total_cases": int(cases_cnt or 0),
            "total_work_orders": int(wo_cnt or 0),
            "active_followups": int(followup_cnt or 0),
            "overseas_leads": int(leads_cnt or 0),
            "avg_wait_minutes": round(float(avg_wait), 1) if avg_wait is not None else 20.0,
            "audit_chain_valid": chain["valid"],
            "audit_entries": int(audit_cnt or 0),
        }


FRONTEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "frontend"))
if os.path.isdir(FRONTEND_DIR):
    app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")

    @app.get("/")
    def serve_spa():
        return FileResponse(os.path.join(FRONTEND_DIR, "index.html"))
