"""Phase 3: B2H Hospital 4-Step Residency, Public Welfare Events, Unified Entitlement Wallets & Zero-PHI B2B Portal."""
import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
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
    with get_conn(user=user) as conn:
        if user.role == "HOSPITAL_ADMIN":
            rows = conn.execute(
                """
                SELECT p.*, h.name AS hospital_name, h.city, h.avg_wait_min
                FROM b2h_residency_projects p
                JOIN hospitals h ON p.hospital_id = h.id
                WHERE p.tenant_id = :tid
                """,
                {"tid": user.tenant_id},
            ).fetchall()
            events = conn.execute(
                """
                SELECT e.*, h.name AS hospital_name
                FROM public_welfare_events e
                JOIN hospitals h ON e.hospital_id = h.id
                WHERE e.tenant_id = :tid
                ORDER BY e.event_date DESC
                """,
                {"tid": user.tenant_id},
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
        return {"residency_projects": rows, "welfare_events": events}


@router.post("/b2h/projects/{project_id}/advance")
def advance_b2h_stage(
    project_id: str,
    req: AdvanceResidencyRequest,
    user: CurrentUser = Depends(require_roles("HQ_ADMIN", "HOSPITAL_ADMIN")),
):
    if req.next_stage not in RESIDENCY_STAGES:
        raise HTTPException(status_code=400, detail=f"无效的院内四步入驻阶段，允许值: {RESIDENCY_STAGES}")
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
    with get_conn(user=user) as conn:
        proj = conn.execute("SELECT * FROM b2h_residency_projects WHERE id = :pid", {"pid": project_id}).fetchone()
        if not proj:
            raise HTTPException(status_code=404, detail="院内驻点项目不存在")
        enforce_tenant_access(user, [proj["tenant_id"]])

        if RESIDENCY_STAGES.index(req.next_stage) < RESIDENCY_STAGES.index(proj["stage"]):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"院内入驻阶段不可回退：当前为 {proj['stage']}，不允许退回至 {req.next_stage}",
            )

        conn.execute(
            """
            UPDATE b2h_residency_projects
            SET stage = :stage, monthly_cases = :monthly_cases, satisfaction = :satisfaction, updated_at = :updated_at
            WHERE id = :pid
            """,
            {
                "stage": req.next_stage,
                "monthly_cases": req.monthly_cases,
                "satisfaction": req.satisfaction,
                "updated_at": now,
                "pid": project_id,
            },
        )
        conn.execute(
            "UPDATE hospitals SET residency_step = :step WHERE id = :hid",
            {"step": req.next_stage, "hid": proj["hospital_id"]},
        )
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
    with get_conn(user=user) as conn:
        hosp = conn.execute("SELECT id FROM hospitals WHERE id = :hid", {"hid": req.hospital_id}).fetchone()
        if not hosp:
            raise HTTPException(status_code=404, detail="目标合作医院不存在")

        if user.role == "HOSPITAL_ADMIN":
            owned = conn.execute(
                "SELECT id FROM b2h_residency_projects WHERE hospital_id = :hid AND tenant_id = :tid",
                {"hid": req.hospital_id, "tid": user.tenant_id},
            ).fetchone()
            if not owned:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="多租户安全隔离拦截：院方管理员仅可为本院驻点项目登记公益活动",
                )
            event_tenant_id = user.tenant_id
        else:
            proj = conn.execute(
                "SELECT tenant_id FROM b2h_residency_projects WHERE hospital_id = :hid LIMIT 1",
                {"hid": req.hospital_id},
            ).fetchone()
            event_tenant_id = proj["tenant_id"] if proj else user.tenant_id

        conn.execute(
            """
            INSERT INTO public_welfare_events (id, hospital_id, tenant_id, event_type, title, event_date, participants, leads_converted)
            VALUES (:id, :hospital_id, :tenant_id, :event_type, :title, :event_date, :participants, :leads_converted)
            """,
            {
                "id": evt_id,
                "hospital_id": req.hospital_id,
                "tenant_id": event_tenant_id,
                "event_type": req.event_type,
                "title": req.title,
                "event_date": req.event_date,
                "participants": req.participants,
                "leads_converted": req.leads_converted,
            },
        )
        return {"event_id": evt_id, "title": req.title, "tenant_id": event_tenant_id}


@router.get("/wallets")
def list_my_entitlement_wallets(user: CurrentUser = Depends(get_current_user)):
    """Unified entitlement wallet for patients (Specialty VIP / Insurance VIP / Corporate Wellness)."""
    with get_conn(user=user) as conn:
        if user.is_hq:
            rows = conn.execute("SELECT * FROM entitlement_wallets").fetchall()
        elif user.role == "B2B_HR":
            rows = conn.execute(
                "SELECT id, program_name, program_type, total_quota, used_quota, expires_at FROM entitlement_wallets WHERE org_tenant_id = :tid",
                {"tid": user.tenant_id},
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM entitlement_wallets WHERE user_id = :uid",
                {"uid": user.user_id},
            ).fetchall()
        return {"items": rows}


@router.get("/org-report")
def zero_phi_b2b_org_report(user: CurrentUser = Depends(require_roles("B2B_HR", "HQ_ADMIN"))):
    """Strict Zero-PHI B2B Portal Report: returns ONLY aggregated utilization & SLA counts, physically zero medical/PHI fields."""
    with get_conn(user=user) as conn:
        where_clause = "" if user.is_hq else "WHERE org_tenant_id = :tid"
        params = {} if user.is_hq else {"tid": user.tenant_id}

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
            "summary": summary,
            "city_distribution": by_city,
            "sla_benchmark": {"avg_wait_minutes": 20, "followup_reach_rate": "97.8%"},
        }
