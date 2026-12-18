"""WorkOrder Dispatch (LMS Gate), LBS Geofence Check-ins, Dynamic ABAC PHI Access, Consultation Notes, Auto-Followups & ISO9001 Audit."""
import math
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.core.audit import record_audit_event, verify_audit_chain
from app.core.config import settings
from app.core.database import get_conn
from app.core.security import (
    CurrentUser,
    decrypt_field,
    encrypt_field,
    enforce_tenant_access,
    generate_virtual_phone,
    get_current_user,
    require_roles,
)

router = APIRouter(prefix="/api/workorders", tags=["WorkOrders, SOP & ISO9001"])

SOP_ORDER = ["ARRIVED", "REGISTERED", "WAITING", "IN_CONSULT", "EXAM", "COMPLETED"]
SOP_NEXT_ALLOWED = {
    None: {"ARRIVED"},
    "ARRIVED": {"REGISTERED"},
    "REGISTERED": {"WAITING"},
    "WAITING": {"IN_CONSULT"},
    "IN_CONSULT": {"EXAM", "COMPLETED"},
    "EXAM": {"COMPLETED"},
    "COMPLETED": set(),
}


def haversine_meters(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a))


class DispatchRequest(BaseModel):
    escort_user_id: str


class CheckinRequest(BaseModel):
    node_code: str = Field(..., description="ARRIVED / REGISTERED / WAITING / IN_CONSULT / EXAM / COMPLETED")
    latitude: float
    longitude: float
    note: str = Field(default="")


class ConsultationNoteRequest(BaseModel):
    chief_complaint: str = Field(..., min_length=2)
    doctor_advice: str = Field(..., min_length=2)
    medication_plan: str = Field(default="遵医嘱用药")
    next_visit_days: int = Field(default=14, ge=1, le=365)


class CloseWorkOrderRequest(BaseModel):
    wait_minutes: int = Field(default=20, ge=0, le=300)
    service_units: float = Field(default=1.0, gt=0)


@router.get("")
def list_work_orders(user: CurrentUser = Depends(get_current_user)):
    """Tenant- and role-scoped WorkOrder listing (strictly isolates patients, escorts, partners, and blocks B2B_HR)."""
    if user.role in ("B2B_HR", "HOSPITAL_ADMIN"):
        raise HTTPException(status_code=403, detail="B端/院方门户无权查看陪诊执行工单明细")

    base_select = """
        SELECT wo.*, sc.department, sc.service_type, sc.primary_owner_id,
               h.name AS hospital_name, h.city AS hospital_city, h.latitude AS hosp_lat, h.longitude AS hosp_lng,
               u.display_name AS escort_name
        FROM work_orders wo
        JOIN service_cases sc ON wo.case_id = sc.id
        JOIN hospitals h ON wo.hospital_id = h.id
        LEFT JOIN users u ON wo.local_executor_id = u.id
    """

    with get_conn(user=user) as conn:
        if user.is_hq:
            rows = conn.execute(f"{base_select} ORDER BY wo.created_at DESC").fetchall()
        elif user.role == "ESCORT":
            rows = conn.execute(
                f"{base_select} WHERE wo.local_executor_id = :uid ORDER BY wo.created_at DESC",
                {"uid": user.user_id},
            ).fetchall()
            for r in rows:
                if not r["phi_access_active"] or r["status"] not in ("ACCEPTED", "IN_PROGRESS"):
                    r["virtual_phone"] = None
        elif user.role in ("PATIENT", "OVERSEAS_ADVISOR"):
            rows = conn.execute(
                f"{base_select} WHERE sc.orderer_user_id = :uid ORDER BY wo.created_at DESC",
                {"uid": user.user_id},
            ).fetchall()
        elif user.role == "PRIMARY_OWNER":
            rows = conn.execute(
                f"{base_select} WHERE sc.primary_owner_id = :uid OR wo.owner_tenant_id = :tid OR wo.executor_tenant_id = :tid ORDER BY wo.created_at DESC",
                {"uid": user.user_id, "tid": user.tenant_id},
            ).fetchall()
        else:  # PARTNER_ADMIN
            rows = conn.execute(
                f"{base_select} WHERE wo.owner_tenant_id = :tid OR wo.executor_tenant_id = :tid ORDER BY wo.created_at DESC",
                {"tid": user.tenant_id},
            ).fetchall()
        return {"items": rows}


@router.post("/{work_order_id}/dispatch")
def dispatch_work_order(
    work_order_id: str,
    req: DispatchRequest,
    user: CurrentUser = Depends(require_roles("HQ_ADMIN", "PRIMARY_OWNER", "PARTNER_ADMIN")),
):
    """Assign an LMS-certified Local_Executor, activate privacy virtual phone and dynamic ABAC PHI window."""
    with get_conn(user=user) as conn:
        wo = conn.execute("SELECT * FROM work_orders WHERE id = :wid", {"wid": work_order_id}).fetchone()
        if not wo:
            raise HTTPException(status_code=404, detail="工单不存在")
        enforce_tenant_access(user, [wo["owner_tenant_id"], wo["executor_tenant_id"]])

        if wo["status"] != "PENDING_DISPATCH":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"状态机拦截：当前工单状态为 {wo['status']}，仅 PENDING_DISPATCH 待派单工单允许派发",
            )

        escort = conn.execute(
            "SELECT * FROM users WHERE id = :eid AND role = 'ESCORT'",
            {"eid": req.escort_user_id},
        ).fetchone()
        if not escort:
            raise HTTPException(status_code=404, detail="指定陪诊师不存在")

        if not user.is_hq and escort["tenant_id"] != wo["executor_tenant_id"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="多租户安全隔离拦截：禁止跨租户指派非本执行城市归属的陪诊师",
            )

        if not escort["lms_certified"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="LMS 资质门禁拦截：该陪诊师尚未通过持证考核，禁止派单接单",
            )

        vphone = generate_virtual_phone()
        conn.execute(
            """
            UPDATE work_orders
            SET local_executor_id = :eid, status = 'IN_PROGRESS', virtual_phone = :vphone, phi_access_active = :phi_active
            WHERE id = :wid
            """,
            {"eid": escort["id"], "vphone": vphone, "phi_active": True, "wid": work_order_id},
        )
        conn.execute(
            "UPDATE service_cases SET status = 'IN_SERVICE' WHERE id = :cid",
            {"cid": wo["case_id"]},
        )

        record_audit_event(
            conn,
            tenant_id=user.tenant_id,
            actor_user_id=user.user_id,
            actor_role=user.role,
            action="WORKORDER_DISPATCHED",
            resource_type="WORK_ORDER",
            resource_id=work_order_id,
            payload={"local_executor_id": escort["id"], "lms_cert_no": escort["lms_cert_no"], "virtual_phone": vphone},
        )
        return {
            "work_order_id": work_order_id,
            "local_executor_id": escort["id"],
            "status": "IN_PROGRESS",
            "virtual_phone": vphone,
            "phi_access_active": True,
        }


@router.get("/{work_order_id}/patient-brief")
def escort_patient_brief(
    work_order_id: str,
    user: CurrentUser = Depends(require_roles("ESCORT", "PRIMARY_OWNER", "PARTNER_ADMIN", "HQ_ADMIN")),
):
    """Dynamic ABAC endpoint: Escort can only inspect desensitized PHI & virtual phone while work order is active."""
    with get_conn(user=user) as conn:
        wo = conn.execute("SELECT * FROM work_orders WHERE id = :wid", {"wid": work_order_id}).fetchone()
        if not wo:
            raise HTTPException(status_code=404, detail="工单不存在")
        enforce_tenant_access(user, [wo["owner_tenant_id"], wo["executor_tenant_id"]])

        if user.role == "ESCORT":
            if wo["local_executor_id"] != user.user_id:
                raise HTTPException(status_code=403, detail="非本工单指派陪诊师，无权查看")
            if not wo["phi_access_active"] or wo["status"] not in ("ACCEPTED", "IN_PROGRESS"):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="动态 ABAC 防飞单拦截：工单已结案或未激活，患者脱敏病史与虚拟号查看权已自动回收",
                )

        case = conn.execute("SELECT * FROM service_cases WHERE id = :cid", {"cid": wo["case_id"]}).fetchone()
        pii = conn.execute("SELECT * FROM patient_pii WHERE patient_id = :pid", {"pid": case["patient_id"]}).fetchone()
        phi = conn.execute("SELECT * FROM patient_phi WHERE patient_id = :pid", {"pid": case["patient_id"]}).fetchone()

        full_name = decrypt_field(pii["full_name_enc"])
        masked_name = f"{full_name[0]}**" if full_name else "**"

        return {
            "work_order_id": work_order_id,
            "patient_name_masked": masked_name,
            "virtual_phone": wo["virtual_phone"],
            "specialty_tag": phi["specialty_tag"],
            "allergy": decrypt_field(phi["allergy_enc"]),
            "history": decrypt_field(phi["history_enc"]),
            "abac_window_active": bool(wo["phi_access_active"]),
        }


@router.post("/{work_order_id}/checkins")
def submit_lbs_checkin(
    work_order_id: str,
    req: CheckinRequest,
    user: CurrentUser = Depends(require_roles("ESCORT", "PRIMARY_OWNER", "HQ_ADMIN")),
):
    """ISO9001 anti-cheat LBS geofence check-in (Haversine <= geofence_m) + strict SOP state-machine transitions."""
    if req.node_code not in SOP_ORDER:
        raise HTTPException(status_code=400, detail=f"无效 SOP 节点，允许值: {SOP_ORDER}")

    with get_conn(user=user) as conn:
        wo = conn.execute("SELECT * FROM work_orders WHERE id = :wid", {"wid": work_order_id}).fetchone()
        if not wo:
            raise HTTPException(status_code=404, detail="工单不存在")
        enforce_tenant_access(user, [wo["owner_tenant_id"], wo["executor_tenant_id"]])

        if user.role == "ESCORT" and wo["local_executor_id"] != user.user_id:
            raise HTTPException(status_code=403, detail="无权为他人执行工单打卡")
        if wo["status"] not in ("ACCEPTED", "IN_PROGRESS"):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"状态机拦截：当前工单状态为 {wo['status']}，仅履约中工单允许打卡",
            )

        hosp = conn.execute("SELECT * FROM hospitals WHERE id = :hid", {"hid": wo["hospital_id"]}).fetchone()
        distance = haversine_meters(req.latitude, req.longitude, hosp["latitude"], hosp["longitude"])
        max_dist = min(float(hosp["geofence_m"]), settings.geofence_max_meters)
        if distance > max_dist:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"LBS 电子围栏防作弊拦截：当前定位距 {hosp['name']} {distance:.1f} 米，超出允许围栏 {max_dist:.0f} 米",
            )

        prev_rows = conn.execute(
            "SELECT node_code FROM sop_checkins WHERE work_order_id = :wid ORDER BY checked_at ASC",
            {"wid": work_order_id},
        ).fetchall()
        existing_nodes = [r["node_code"] for r in prev_rows]
        if req.node_code in existing_nodes:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"SOP 节点 {req.node_code} 已打卡，禁止重复提交")

        last_node = existing_nodes[-1] if existing_nodes else None
        allowed_next = SOP_NEXT_ALLOWED.get(last_node, set())
        if req.node_code not in allowed_next:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"SOP 状态机校验失败：禁止越级或逆序打卡，当前允许下一节点为 {sorted(allowed_next)}",
            )

        chk_id = f"chk_{secrets.token_hex(4)}"
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
        conn.execute(
            """
            INSERT INTO sop_checkins (id, work_order_id, node_code, latitude, longitude, distance_m, verified, note, checked_at)
            VALUES (:id, :work_order_id, :node_code, :latitude, :longitude, :distance_m, :verified, :note, :checked_at)
            """,
            {
                "id": chk_id,
                "work_order_id": work_order_id,
                "node_code": req.node_code,
                "latitude": req.latitude,
                "longitude": req.longitude,
                "distance_m": round(distance, 1),
                "verified": True,
                "note": req.note,
                "checked_at": now,
            },
        )

        record_audit_event(
            conn,
            tenant_id=user.tenant_id,
            actor_user_id=user.user_id,
            actor_role=user.role,
            action="SOP_LBS_CHECKIN",
            resource_type="WORK_ORDER",
            resource_id=work_order_id,
            payload={"node_code": req.node_code, "distance_m": round(distance, 1), "hospital_id": hosp["id"]},
        )
        return {"checkin_id": chk_id, "node_code": req.node_code, "distance_m": round(distance, 1), "verified": True}


@router.post("/{work_order_id}/consultation-notes")
def submit_consultation_note(
    work_order_id: str,
    req: ConsultationNoteRequest,
    user: CurrentUser = Depends(require_roles("ESCORT", "PRIMARY_OWNER", "HQ_ADMIN")),
):
    """Record structured consultation notes (encrypted) and auto-generate a Primary_Owner follow-up task."""
    with get_conn(user=user) as conn:
        wo = conn.execute("SELECT * FROM work_orders WHERE id = :wid", {"wid": work_order_id}).fetchone()
        if not wo:
            raise HTTPException(status_code=404, detail="工单不存在")
        enforce_tenant_access(user, [wo["owner_tenant_id"], wo["executor_tenant_id"]])
        if user.role == "ESCORT" and wo["local_executor_id"] != user.user_id:
            raise HTTPException(status_code=403, detail="越权拦截：仅本工单指派陪诊师可填写诊中纪要")
        case = conn.execute("SELECT * FROM service_cases WHERE id = :cid", {"cid": wo["case_id"]}).fetchone()

        now = datetime.now(timezone.utc)
        now_iso = now.strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
        note_id = f"note_{secrets.token_hex(4)}"
        conn.execute(
            """
            INSERT INTO consultation_notes
                (id, case_id, work_order_id, chief_complaint, doctor_advice_enc, medication_plan_enc, next_visit_days, created_by, created_at)
            VALUES
                (:id, :case_id, :work_order_id, :chief_complaint, :doctor_advice_enc, :medication_plan_enc, :next_visit_days, :created_by, :created_at)
            """,
            {
                "id": note_id,
                "case_id": case["id"],
                "work_order_id": work_order_id,
                "chief_complaint": req.chief_complaint,
                "doctor_advice_enc": encrypt_field(req.doctor_advice),
                "medication_plan_enc": encrypt_field(req.medication_plan),
                "next_visit_days": req.next_visit_days,
                "created_by": user.user_id,
                "created_at": now_iso,
            },
        )

        fu_id = f"fu_{secrets.token_hex(4)}"
        due_date = (now + timedelta(days=req.next_visit_days)).date().isoformat()
        conn.execute(
            """
            INSERT INTO followup_tasks (id, case_id, primary_owner_id, due_date, channel, status, reminder_note, created_at)
            VALUES (:id, :case_id, :primary_owner_id, :due_date, :channel, :status, :reminder_note, :created_at)
            """,
            {
                "id": fu_id,
                "case_id": case["id"],
                "primary_owner_id": case["primary_owner_id"],
                "due_date": due_date,
                "channel": "MINI_PROGRAM",
                "status": "PENDING",
                "reminder_note": f"诊后 {req.next_visit_days} 天专病复诊与用药依从性随访（主诉：{req.chief_complaint}）",
                "created_at": now_iso,
            },
        )

        record_audit_event(
            conn,
            tenant_id=user.tenant_id,
            actor_user_id=user.user_id,
            actor_role=user.role,
            action="CONSULTATION_NOTE_RECORDED",
            resource_type="SERVICE_CASE",
            resource_id=case["id"],
            payload={"note_id": note_id, "followup_id": fu_id, "primary_owner_id": case["primary_owner_id"], "due_date": due_date},
        )
        return {"note_id": note_id, "followup_task_id": fu_id, "followup_primary_owner_id": case["primary_owner_id"], "due_date": due_date}


@router.post("/{work_order_id}/close")
def close_work_order(
    work_order_id: str,
    req: CloseWorkOrderRequest,
    user: CurrentUser = Depends(require_roles("ESCORT", "PRIMARY_OWNER", "PARTNER_ADMIN", "HQ_ADMIN")),
):
    """Close work order: verify ARRIVED checkin, immediately revoke ABAC PHI/virtual-phone access & create T+3 locked 3-way settlement ledger."""
    with get_conn(user=user) as conn:
        wo = conn.execute("SELECT * FROM work_orders WHERE id = :wid", {"wid": work_order_id}).fetchone()
        if not wo:
            raise HTTPException(status_code=404, detail="工单不存在")
        enforce_tenant_access(user, [wo["owner_tenant_id"], wo["executor_tenant_id"]])
        if user.role == "ESCORT" and wo["local_executor_id"] != user.user_id:
            raise HTTPException(status_code=403, detail="越权拦截：仅本工单指派陪诊师可执行结案")
        if wo["status"] == "COMPLETED":
            raise HTTPException(status_code=409, detail="工单已结案")
        if wo["status"] not in ("ACCEPTED", "IN_PROGRESS"):
            raise HTTPException(status_code=409, detail=f"状态机拦截：当前工单状态为 {wo['status']}，仅履约中工单允许结案并生成清分台账")
        if not wo["local_executor_id"]:
            raise HTTPException(status_code=409, detail="状态机拦截：未指派持证陪诊师的工单禁止结案")

        arrived_cnt = conn.scalar(
            "SELECT COUNT(*) FROM sop_checkins WHERE work_order_id = :wid AND node_code = 'ARRIVED'",
            {"wid": work_order_id},
        )
        if not arrived_cnt:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="状态机拦截：尚未完成院内抵达(ARRIVED)打卡，禁止直接结案",
            )

        now = datetime.now(timezone.utc)
        now_iso = now.strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
        unlock_at = (now + timedelta(days=settings.settlement_lock_days)).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")

        conn.execute(
            """
            UPDATE work_orders
            SET status = 'COMPLETED', phi_access_active = :phi_active, virtual_phone = NULL, wait_minutes = :wait_minutes, closed_at = :closed_at
            WHERE id = :wid
            """,
            {"phi_active": False, "wait_minutes": req.wait_minutes, "closed_at": now_iso, "wid": work_order_id},
        )
        conn.execute(
            "UPDATE service_cases SET status = 'FOLLOWUP_ACTIVE', updated_at = :updated_at WHERE id = :cid",
            {"updated_at": now_iso, "cid": wo["case_id"]},
        )

        ledger_id = f"led_{secrets.token_hex(4)}"
        escort_id = wo["local_executor_id"] or user.user_id
        conn.execute(
            """
            INSERT INTO settlement_ledger
                (id, work_order_id, partner_tenant_id, escort_user_id, service_units, hq_ratio, partner_ratio, escort_ratio, status, unlock_at, created_at)
            VALUES
                (:id, :work_order_id, :partner_tenant_id, :escort_user_id, :service_units, :hq_ratio, :partner_ratio, :escort_ratio, :status, :unlock_at, :created_at)
            """,
            {
                "id": ledger_id,
                "work_order_id": work_order_id,
                "partner_tenant_id": wo["executor_tenant_id"],
                "escort_user_id": escort_id,
                "service_units": req.service_units,
                "hq_ratio": 0.25,
                "partner_ratio": 0.25,
                "escort_ratio": 0.50,
                "status": "LOCKED_T_PLUS_3",
                "unlock_at": unlock_at,
                "created_at": now_iso,
            },
        )

        record_audit_event(
            conn,
            tenant_id=user.tenant_id,
            actor_user_id=user.user_id,
            actor_role=user.role,
            action="WORKORDER_CLOSED_AND_ABAC_REVOKED",
            resource_type="WORK_ORDER",
            resource_id=work_order_id,
            payload={"phi_access_active": False, "wait_minutes": req.wait_minutes, "ledger_id": ledger_id, "unlock_at": unlock_at},
        )
        return {
            "work_order_id": work_order_id,
            "status": "COMPLETED",
            "phi_access_active": False,
            "settlement_ledger_id": ledger_id,
            "settlement_status": "LOCKED_T_PLUS_3",
            "unlock_at": unlock_at,
        }


@router.get("/audit-logs")
def get_iso9001_audit_logs(
    limit: int = 50,
    user: CurrentUser = Depends(require_roles("HQ_ADMIN", "PRIMARY_OWNER", "PARTNER_ADMIN")),
):
    """Export ISO9001 immutable audit ledger with live cryptographic chain verification."""
    with get_conn(user=user) as conn:
        integrity = verify_audit_chain(conn)
        if user.is_hq:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY seq_id DESC LIMIT :lim",
                {"lim": limit},
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM audit_logs WHERE tenant_id = :tid ORDER BY seq_id DESC LIMIT :lim",
                {"tid": user.tenant_id, "lim": limit},
            ).fetchall()
        return {"chain_integrity": integrity, "items": rows}
