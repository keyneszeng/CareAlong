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
    init_db(seed=True)
    yield


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description="面向专业陪诊、专病全程管理、国际医疗服务与企业健康服务的全栈自主研发系统平台",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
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
    with get_conn() as conn:
        cases_cnt = conn.execute("SELECT COUNT(*) AS c FROM service_cases").fetchone()["c"]
        wo_cnt = conn.execute("SELECT COUNT(*) AS c FROM work_orders").fetchone()["c"]
        followup_cnt = conn.execute("SELECT COUNT(*) AS c FROM followup_tasks").fetchone()["c"]
        leads_cnt = conn.execute("SELECT COUNT(*) AS c FROM overseas_leads").fetchone()["c"]
        avg_wait = conn.execute("SELECT ROUND(AVG(wait_minutes), 1) AS w FROM work_orders WHERE wait_minutes IS NOT NULL").fetchone()["w"]
        chain = verify_audit_chain(conn)
        return {
            "total_cases": cases_cnt,
            "total_work_orders": wo_cnt,
            "active_followups": followup_cnt,
            "overseas_leads": leads_cnt,
            "avg_wait_minutes": avg_wait or 20.0,
            "audit_chain_valid": chain["valid"],
            "audit_entries": chain["total_entries"],
        }


FRONTEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "frontend"))
if os.path.isdir(FRONTEND_DIR):
    app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")

    @app.get("/")
    def serve_spa():
        return FileResponse(os.path.join(FRONTEND_DIR, "index.html"))
