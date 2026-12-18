"""Phase 4: Multi-Tenant City Partner Portal, Dual-Owner Cross-City Referrals, LMS Certification & T+3 Settlement Ledger."""
import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from app.core.audit import record_audit_event
from app.core.database import get_conn
from app.core.security import CurrentUser, enforce_tenant_access, require_roles

router = APIRouter(prefix="/api/partners", tags=["City Partners, Cross-City Referral & T+3 Settlement"])


class CrossCityReferralRequest(BaseModel):
    case_id: str
    target_hospital_id: str
    target_partner_tenant_id: str
    scheduled_at: str


class CertifyEscortRequest(BaseModel):
    lms_cert_no: str


@router.post("/referrals", status_code=status.HTTP_201_CREATED)
def create_cross_city_referral(
    req: CrossCityReferralRequest,
    user: CurrentUser = Depends(require_roles("HQ_ADMIN", "PRIMARY_OWNER")),
):
    """Dual-Owner Cross-City Referral: dispatch child WorkOrder to target city partner WITHOUT transferring ServiceCase.primary_owner_id."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
    wo_id = f"wo_ref_{secrets.token_hex(4)}"

    with get_conn(user=user) as conn:
        case = conn.execute("SELECT * FROM service_cases WHERE id = :cid", {"cid": req.case_id}).fetchone()
        if not case:
            raise HTTPException(status_code=404, detail="原服务个案不存在")
        enforce_tenant_access(user, [case["tenant_id"]])

        target_tenant = conn.execute("SELECT * FROM tenants WHERE id = :tid", {"tid": req.target_partner_tenant_id}).fetchone()
        if not target_tenant:
            raise HTTPException(status_code=404, detail="目标城市合伙人租户不存在")

        hosp = conn.execute("SELECT * FROM hospitals WHERE id = :hid", {"hid": req.target_hospital_id}).fetchone()
        if not hosp:
            raise HTTPException(status_code=404, detail="目标转诊医院不存在")

        conn.execute(
            """
            INSERT INTO work_orders
                (id, case_id, owner_tenant_id, executor_tenant_id, hospital_id, scheduled_at, status, phi_access_active, created_at)
            VALUES
                (:id, :case_id, :owner_tenant_id, :executor_tenant_id, :hospital_id, :scheduled_at, :status, :phi_access_active, :created_at)
            """,
            {
                "id": wo_id,
                "case_id": case["id"],
                "owner_tenant_id": case["tenant_id"],
                "executor_tenant_id": req.target_partner_tenant_id,
                "hospital_id": req.target_hospital_id,
                "scheduled_at": req.scheduled_at,
                "status": "PENDING_DISPATCH",
                "phi_access_active": False,
                "created_at": now,
            },
        )

        record_audit_event(
            conn,
            tenant_id=user.tenant_id,
            actor_user_id=user.user_id,
            actor_role=user.role,
            action="CROSS_CITY_REFERRAL_DISPATCHED",
            resource_type="SERVICE_CASE",
            resource_id=case["id"],
            payload={
                "permanent_primary_owner_id": case["primary_owner_id"],
                "child_work_order_id": wo_id,
                "executor_tenant_id": req.target_partner_tenant_id,
                "target_city": hosp["city"],
            },
        )
        return {
            "case_id": case["id"],
            "permanent_primary_owner_id": case["primary_owner_id"],
            "child_work_order_id": wo_id,
            "executor_tenant_id": req.target_partner_tenant_id,
            "target_hospital": hosp["name"],
            "status": "PENDING_DISPATCH",
        }


@router.get("/escorts")
def list_partner_escorts(user: CurrentUser = Depends(require_roles("HQ_ADMIN", "PARTNER_ADMIN", "PRIMARY_OWNER"))):
    with get_conn(user=user) as conn:
        if user.is_hq:
            rows = conn.execute(
                "SELECT id, username, display_name, tenant_id, city, lms_certified, lms_cert_no FROM users WHERE role = 'ESCORT'"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT id, username, display_name, tenant_id, city, lms_certified, lms_cert_no FROM users WHERE role = 'ESCORT' AND tenant_id = :tid",
                {"tid": user.tenant_id},
            ).fetchall()
        return {"items": rows}


@router.post("/escorts/{escort_id}/certify")
def certify_escort(
    escort_id: str,
    req: CertifyEscortRequest,
    user: CurrentUser = Depends(require_roles("HQ_ADMIN", "PARTNER_ADMIN")),
):
    with get_conn(user=user) as conn:
        escort = conn.execute(
            "SELECT * FROM users WHERE id = :eid AND role = 'ESCORT'",
            {"eid": escort_id},
        ).fetchone()
        if not escort:
            raise HTTPException(status_code=404, detail="陪诊师不存在")
        enforce_tenant_access(user, [escort["tenant_id"]])

        conn.execute(
            "UPDATE users SET lms_certified = :cert, lms_cert_no = :cert_no WHERE id = :eid",
            {"cert": True, "cert_no": req.lms_cert_no, "eid": escort_id},
        )
        record_audit_event(
            conn,
            tenant_id=user.tenant_id,
            actor_user_id=user.user_id,
            actor_role=user.role,
            action="LMS_ESCORT_CERTIFIED",
            resource_type="USER",
            resource_id=escort_id,
            payload={"lms_cert_no": req.lms_cert_no},
        )
        return {"escort_id": escort_id, "lms_certified": True, "lms_cert_no": req.lms_cert_no}


@router.get("/settlements")
def list_settlement_ledger(user: CurrentUser = Depends(require_roles("HQ_ADMIN", "PARTNER_ADMIN"))):
    """Tenant-isolated T+3 3-way settlement ledger (HQ / Partner / Escort ratios, zero monetary exposure)."""
    with get_conn(user=user) as conn:
        if user.is_hq:
            rows = conn.execute(
                """
                SELECT s.*, t.name AS partner_name, u.display_name AS escort_name
                FROM settlement_ledger s
                JOIN tenants t ON s.partner_tenant_id = t.id
                JOIN users u ON s.escort_user_id = u.id
                ORDER BY s.created_at DESC
                """
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT s.*, t.name AS partner_name, u.display_name AS escort_name
                FROM settlement_ledger s
                JOIN tenants t ON s.partner_tenant_id = t.id
                JOIN users u ON s.escort_user_id = u.id
                WHERE s.partner_tenant_id = :tid
                ORDER BY s.created_at DESC
                """,
                {"tid": user.tenant_id},
            ).fetchall()
        return {"items": rows}
