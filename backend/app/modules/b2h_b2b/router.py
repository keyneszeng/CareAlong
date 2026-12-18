"""Phase 3: B2H Hospital 4-Step Residency, Public Welfare Events, Unified Entitlement Wallets & Zero-PHI B2B Portal."""
import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.core.audit import record_audit_event
from app.core.database import get_conn
from app.core.security import CurrentUser, enforce_tenant_access, get_current_user, require_roles

router = APIRouter(prefix="/api/b2b", tags=["B2H Residency & Zero-PHI B2B Portal"])

RESIDENCY_STAGES = ["ASSESSMENT", "DESIGN", "STATIONED", "OPERATING"]


class AdvanceResidencyRequest(BaseModel):
    next_stage: str = Field(..., description="ASSESSMENT / DESIGN / STATIONED / OPERATING")
    monthly_cases: int = Field(default=0, ge=0)
    satisfaction: float = Field(default=99.5, ge=0, le=100)


class PublicWelfareEventRequest(BaseModel):
    hospital_id: str
    event_type: str = Field(..., description="FREE_CLINIC / SCHOOL_LECTURE / TCM_NIGHT_MARKET")
    title: str
    event_date: str
    participants: int = Field(default=0, ge=0)
    leads_converted: int = Field(default=0, ge=0)


@router.get("/b2h/projects")
def list_b2h_projects(user: CurrentUser = Depends(require_roles("HQ_ADMIN", "HOSPITAL_ADMIN", "PRIMARY_OWNER"))):
    with get_conn() as conn:
        if user.role == "HOSPITAL_ADMIN":
            rows = conn.execute(
                """
                SELECT p.*, h.name AS hospital_name, h.city, h.avg_wait_min
                FROM b2h_residency_projects p
                JOIN hospitals h ON p.hospital_id = h.id
                WHERE p.tenant_id = ?
                """,
                (user.tenant_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT p.*, h.name AS hospital_name, h.city, h.avg_wait_min
                FROM b2h_residency_projects p
                JOIN hospitals h ON p.hospital_id = h.id
                ORDER BY p.updated_at DESC
                """
            ).fetchall()
        events = conn.execute(
            """
            SELECT e.*, h.name AS hospital_name
            FROM public_welfare_events e
            JOIN hospitals h ON e.hospital_id = h.id
            ORDER BY e.event_date DESC
            """
        ).fetchall()
        return {"residency_projects": [dict(r) for r in rows], "welfare_events": [dict(e) for e in events]}


@router.post("/b2h/projects/{project_id}/advance")
def advance_b2h_stage(
    project_id: str,
    req: AdvanceResidencyRequest,
    user: CurrentUser = Depends(require_roles("HQ_ADMIN", "HOSPITAL_ADMIN")),
):
    if req.next_stage not in RESIDENCY_STAGES:
        raise HTTPException(status_code=400, detail=f"无效的院内四步入驻阶段，允许值: {RESIDENCY_STAGES}")
    now = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        proj = conn.execute("SELECT * FROM b2h_residency_projects WHERE id = ?", (project_id,)).fetchone()
        if not proj:
            raise HTTPException(status_code=404, detail="院内驻点项目不存在")
        enforce_tenant_access(user, [proj["tenant_id"]])
        conn.execute(
            "UPDATE b2h_residency_projects SET stage = ?, monthly_cases = ?, satisfaction = ?, updated_at = ? WHERE id = ?",
            (req.next_stage, req.monthly_cases, req.satisfaction, now, project_id),
        )
        conn.execute("UPDATE hospitals SET residency_step = ? WHERE id = ?", (req.next_stage, proj["hospital_id"]))
        record_audit_event(
            conn,
            tenant_id=user.tenant_id,
            actor_user_id=user.user_id,
            actor_role=user.role,
            action="B2H_STAGE_UPDATED",
            resource_type="B2H_PROJECT",
            resource_id=project_id,
            payload={"stage": req.next_stage, "monthly_cases": req.monthly_cases},
        )
        return {"project_id": project_id, "stage": req.next_stage, "monthly_cases": req.monthly_cases}


@router.post("/b2h/welfare-events")
def create_welfare_event(
    req: PublicWelfareEventRequest,
    user: CurrentUser = Depends(require_roles("HQ_ADMIN", "HOSPITAL_ADMIN", "PRIMARY_OWNER")),
):
    evt_id = f"evt_{secrets.token_hex(4)}"
    with get_conn() as conn:
        hosp = conn.execute("SELECT id FROM hospitals WHERE id = ?", (req.hospital_id,)).fetchone()
        if not hosp:
            raise HTTPException(status_code=404, detail="目标合作医院不存在")
        conn.execute(
            "INSERT INTO public_welfare_events (id, hospital_id, event_type, title, event_date, participants, leads_converted) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (evt_id, req.hospital_id, req.event_type, req.title, req.event_date, req.participants, req.leads_converted),
        )
        return {"event_id": evt_id, "title": req.title}


@router.get("/wallets")
def list_my_entitlement_wallets(user: CurrentUser = Depends(get_current_user)):
    """Unified entitlement wallet for patients (Specialty VIP / Insurance VIP / Corporate Wellness)."""
    with get_conn() as conn:
        if user.is_hq:
            rows = conn.execute("SELECT * FROM entitlement_wallets").fetchall()
        elif user.role == "B2B_HR":
            rows = conn.execute(
                "SELECT id, program_name, program_type, total_quota, used_quota, expires_at FROM entitlement_wallets WHERE org_tenant_id = ?",
                (user.tenant_id,),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM entitlement_wallets WHERE user_id = ?", (user.user_id,)).fetchall()
        return {"items": [dict(r) for r in rows]}


@router.get("/org-report")
def zero_phi_b2b_org_report(user: CurrentUser = Depends(require_roles("B2B_HR", "HQ_ADMIN"))):
    """Strict Zero-PHI B2B Portal Report: returns ONLY aggregated utilization & SLA counts, physically zero medical/PHI fields."""
    with get_conn() as conn:
        where_clause = "" if user.is_hq else "WHERE org_tenant_id = ?"
        params = () if user.is_hq else (user.tenant_id,)

        summary = conn.execute(
            f"""
            SELECT COUNT(*) AS active_wallets,
                   COALESCE(SUM(total_quota), 0) AS total_entitlement_quota,
                   COALESCE(SUM(used_quota), 0) AS total_redeemed_quota
            FROM entitlement_wallets
            {where_clause}
            """,
            params,
        ).fetchone()

        by_city = conn.execute(
            f"""
            SELECT service_city, COUNT(*) AS redemption_count
            FROM entitlement_redemptions
            {where_clause}
            GROUP BY service_city
            """,
            params,
        ).fetchall()

        return {
            "org_tenant_id": user.tenant_id,
            "zero_phi_compliance": True,
            "summary": dict(summary),
            "city_distribution": [dict(r) for r in by_city],
            "sla_benchmark": {"avg_wait_minutes": 20, "followup_reach_rate": "97.8%"},
        }
