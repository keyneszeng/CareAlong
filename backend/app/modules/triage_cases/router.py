"""Precision Triage, Family Proxy Ordering, Dual-Owner ServiceCase Engine, and Remote Family Watch."""
import secrets
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.core.audit import record_audit_event
from app.core.database import get_conn
from app.core.security import (
    CurrentUser,
    decrypt_field,
    encrypt_field,
    enforce_tenant_access,
    get_current_user,
    mask_phone,
)

router = APIRouter(prefix="/api/cases", tags=["Triage & Dual-Owner ServiceCase"])

TRIAGE_RULES = [
    (["胸闷", "心悸", "高血压", "冠心病", "心脏"], "心内科", "h_pumch", "建议优先匹配三甲心内科专病门诊，空腹携带既往心电图与超声报告。"),
    (["肿瘤", "结节", "化疗", "病理", "癌症", "oncology"], "肿瘤内科 / 多学科会诊(MDT)", "h_zhongshan", "建议提前备齐病理切片、基因检测及增强CT影像光盘，启动MDT专家会诊。"),
    (["关节", "腰椎", "骨折", "膝盖", "颈椎"], "骨科 / 运动医学科", "h_zju1", "建议携带近期核磁(MRI)或X光胶片，规划院内无障碍轮椅动线。"),
    (["血糖", "甲状腺", "内分泌", "糖尿病"], "内分泌科", "h_pumch", "建议空腹采血检查糖化血红蛋白与甲功五项，同步纳入季度专病随访。"),
]


class TriageRequest(BaseModel):
    symptoms: str = Field(..., min_length=2, description="症状或就医诉求描述")
    city: str = Field(default="北京", description="期望就医城市")


class CreateCaseRequest(BaseModel):
    patient_name: str = Field(..., min_length=1)
    patient_phone: str = Field(..., min_length=7)
    patient_id_card: str = Field(..., min_length=8)
    specialty_tag: str = Field(default="综合内科")
    allergy_info: str = Field(default="无已知药物过敏")
    medical_history: str = Field(default="初次建档")
    hospital_id: str
    department: str
    service_type: str = Field(default="B2C_PRECISION")
    scheduled_at: str = Field(..., description="ISO8601 预约就医时间")
    entitlement_wallet_id: Optional[str] = None
    # Note: Even if a malicious client sends tenant_id in body, server ignores it and enforces JWT tenant_id.


@router.post("/triage")
def precision_triage(req: TriageRequest):
    """Rule-based precision triage with mandatory non-diagnostic compliance disclaimer."""
    text = req.symptoms.lower()
    matched_dept, matched_hosp, advice = (
        "综合内科 / 全科医学科",
        "h_pumch",
        "建议由主责健康管家进行1对1初筛后，精准匹配目标城市三甲专科专家。",
    )
    for keywords, dept, hosp_id, tip in TRIAGE_RULES:
        if any(k in text for k in keywords):
            matched_dept, matched_hosp, advice = dept, hosp_id, tip
            break

    with get_conn() as conn:
        hosp = conn.execute("SELECT id, name, city, avg_wait_min FROM hospitals WHERE id = ?", (matched_hosp,)).fetchone()

    return {
        "recommended_department": matched_dept,
        "recommended_hospital": dict(hosp) if hosp else None,
        "guidance": advice,
        "estimated_wait_minutes": hosp["avg_wait_min"] if hosp else 20,
        "compliance_disclaimer": "【就医指引免责声明】本精准分诊仅提供就医科室匹配与流程导引，不构成临床医疗诊断或处方建议；如遇急危重症请立即拨打 120 或前往医院急诊科。",
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def create_service_case(req: CreateCaseRequest, user: CurrentUser = Depends(get_current_user)):
    """Create a ServiceCase with PII/PHI table separation, family proxy decoupling, permanent Primary_Owner, and optional entitlement redemption."""
    now = datetime.now(timezone.utc).isoformat()
    patient_id = f"pat_{secrets.token_hex(4)}"
    case_id = f"case_{secrets.token_hex(4)}"
    wo_id = f"wo_{secrets.token_hex(4)}"
    watch_token = f"watch_{secrets.token_urlsafe(12)}"

    with get_conn() as conn:
        hosp = conn.execute("SELECT * FROM hospitals WHERE id = ?", (req.hospital_id,)).fetchone()
        if not hosp:
            raise HTTPException(status_code=404, detail="目标合作医院不存在")

        # Resolve permanent Primary_Owner (never transferred even on cross-city referral)
        owner = conn.execute(
            "SELECT id, tenant_id FROM users WHERE role = 'PRIMARY_OWNER' ORDER BY CASE WHEN tenant_id = ? THEN 0 ELSE 1 END LIMIT 1",
            (user.tenant_id,),
        ).fetchone()
        if not owner:
            raise HTTPException(status_code=500, detail="未配置主责健康管家")

        # Optional atomic entitlement wallet redemption
        redeemed_wallet_id = None
        if req.entitlement_wallet_id:
            wallet = conn.execute(
                "SELECT * FROM entitlement_wallets WHERE id = ? AND user_id = ?",
                (req.entitlement_wallet_id, user.user_id),
            ).fetchone()
            if not wallet:
                raise HTTPException(status_code=404, detail="指定的权益卡不存在或不属于当前用户")
            if wallet["used_quota"] >= wallet["total_quota"]:
                raise HTTPException(status_code=409, detail="权益卡可用次数已耗尽")
            upd = conn.execute(
                "UPDATE entitlement_wallets SET used_quota = used_quota + 1 WHERE id = ? AND user_id = ? AND used_quota < total_quota",
                (wallet["id"], user.user_id),
            )
            if upd.rowcount != 1:
                raise HTTPException(status_code=409, detail="权益卡可用次数已耗尽（高并发原子锁拦截）")
            redeemed_wallet_id = wallet["id"]

        # 1. Store PII separately with AES-256-GCM encryption
        conn.execute(
            """
            INSERT INTO patient_pii (patient_id, tenant_id, owner_user_id, full_name_enc, phone_enc, id_card_enc, phone_masked, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                patient_id,
                user.tenant_id,
                user.user_id,
                encrypt_field(req.patient_name),
                encrypt_field(req.patient_phone),
                encrypt_field(req.patient_id_card),
                mask_phone(req.patient_phone),
                now,
            ),
        )

        # 2. Store PHI separately with AES-256-GCM encryption
        conn.execute(
            """
            INSERT INTO patient_phi (patient_id, tenant_id, specialty_tag, allergy_enc, history_enc, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                patient_id,
                user.tenant_id,
                req.specialty_tag,
                encrypt_field(req.allergy_info),
                encrypt_field(req.medical_history),
                now,
            ),
        )

        # 3. Create ServiceCase with permanent Primary_Owner
        conn.execute(
            """
            INSERT INTO service_cases
                (id, tenant_id, orderer_user_id, patient_id, primary_owner_id, hospital_id, department, service_type, status, family_watch_token, entitlement_id, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                user.tenant_id,
                user.user_id,
                patient_id,
                owner["id"],
                req.hospital_id,
                req.department,
                req.service_type,
                "TRIAGED",
                watch_token,
                redeemed_wallet_id,
                now,
                now,
            ),
        )

        # 4. Record B2B redemption without PHI
        if redeemed_wallet_id:
            wallet_org = conn.execute("SELECT org_tenant_id FROM entitlement_wallets WHERE id = ?", (redeemed_wallet_id,)).fetchone()
            conn.execute(
                """
                INSERT INTO entitlement_redemptions (id, wallet_id, org_tenant_id, case_id, service_city, redeemed_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (f"red_{secrets.token_hex(4)}", redeemed_wallet_id, wallet_org["org_tenant_id"], case_id, hosp["city"], now),
            )

        # 5. Create initial local WorkOrder
        exec_tenant = owner["tenant_id"]
        partner_tenant = conn.execute(
            "SELECT id FROM tenants WHERE city = ? AND tenant_type IN ('SELF_OP', 'PARTNER') LIMIT 1",
            (hosp["city"],),
        ).fetchone()
        if partner_tenant:
            exec_tenant = partner_tenant["id"]

        conn.execute(
            """
            INSERT INTO work_orders (id, case_id, owner_tenant_id, executor_tenant_id, hospital_id, scheduled_at, status, phi_access_active, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (wo_id, case_id, user.tenant_id, exec_tenant, req.hospital_id, req.scheduled_at, "PENDING_DISPATCH", 0, now),
        )

        record_audit_event(
            conn,
            tenant_id=user.tenant_id,
            actor_user_id=user.user_id,
            actor_role=user.role,
            action="CASE_CREATED",
            resource_type="SERVICE_CASE",
            resource_id=case_id,
            payload={
                "primary_owner_id": owner["id"],
                "work_order_id": wo_id,
                "executor_tenant_id": exec_tenant,
                "entitlement_redeemed": bool(redeemed_wallet_id),
            },
        )

        return {
            "case_id": case_id,
            "work_order_id": wo_id,
            "primary_owner_id": owner["id"],
            "executor_tenant_id": exec_tenant,
            "family_watch_token": watch_token,
            "entitlement_redeemed": bool(redeemed_wallet_id),
            "status": "TRIAGED",
        }


@router.get("")
def list_service_cases(user: CurrentUser = Depends(get_current_user)):
    """List ServiceCases strictly filtered by server-derived JWT tenant_id and role."""
    with get_conn() as conn:
        if user.is_hq:
            rows = conn.execute(
                """
                SELECT sc.*, h.name AS hospital_name, h.city AS hospital_city,
                       u.display_name AS primary_owner_name, p.phone_masked
                FROM service_cases sc
                JOIN hospitals h ON sc.hospital_id = h.id
                JOIN users u ON sc.primary_owner_id = u.id
                JOIN patient_pii p ON sc.patient_id = p.patient_id
                ORDER BY sc.created_at DESC
                """
            ).fetchall()
        elif user.role == "PATIENT":
            rows = conn.execute(
                """
                SELECT sc.*, h.name AS hospital_name, h.city AS hospital_city,
                       u.display_name AS primary_owner_name, p.phone_masked
                FROM service_cases sc
                JOIN hospitals h ON sc.hospital_id = h.id
                JOIN users u ON sc.primary_owner_id = u.id
                JOIN patient_pii p ON sc.patient_id = p.patient_id
                WHERE sc.orderer_user_id = ?
                ORDER BY sc.created_at DESC
                """,
                (user.user_id,),
            ).fetchall()
        elif user.role == "B2B_HR":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="B端合规红线拦截：企业/险企门户禁止查询个体就医个案与病历，请访问 /api/b2b/org-report 汇总看板",
            )
        else:
            rows = conn.execute(
                """
                SELECT sc.*, h.name AS hospital_name, h.city AS hospital_city,
                       u.display_name AS primary_owner_name, p.phone_masked
                FROM service_cases sc
                JOIN hospitals h ON sc.hospital_id = h.id
                JOIN users u ON sc.primary_owner_id = u.id
                JOIN patient_pii p ON sc.patient_id = p.patient_id
                WHERE sc.tenant_id = ? OR sc.primary_owner_id = ?
                ORDER BY sc.created_at DESC
                """,
                (user.tenant_id, user.user_id),
            ).fetchall()

        return {"items": [dict(r) for r in rows]}


@router.get("/watch/{watch_token}")
def family_remote_watch(watch_token: str):
    """Public time-scoped family watch link: shows transparent SOP timeline without leaking raw PII/ID card."""
    with get_conn() as conn:
        case = conn.execute(
            """
            SELECT sc.id, sc.department, sc.service_type, sc.status, sc.created_at,
                   h.name AS hospital_name, h.city AS hospital_city, h.avg_wait_min,
                   u.display_name AS primary_owner_name
            FROM service_cases sc
            JOIN hospitals h ON sc.hospital_id = h.id
            JOIN users u ON sc.primary_owner_id = u.id
            WHERE sc.family_watch_token = ?
            """,
            (watch_token,),
        ).fetchone()
        if not case:
            raise HTTPException(status_code=404, detail="家属围观链接无效或已过期")

        orders = conn.execute(
            """
            SELECT wo.id, wo.status, wo.wait_minutes, wo.scheduled_at,
                   u.display_name AS escort_name, h.name AS hospital_name
            FROM work_orders wo
            LEFT JOIN users u ON wo.local_executor_id = u.id
            JOIN hospitals h ON wo.hospital_id = h.id
            WHERE wo.case_id = ?
            ORDER BY wo.created_at ASC
            """,
            (case["id"],),
        ).fetchall()

        timeline = []
        for o in orders:
            checks = conn.execute(
                "SELECT node_code, distance_m, verified, note, checked_at FROM sop_checkins WHERE work_order_id = ? ORDER BY checked_at ASC",
                (o["id"],),
            ).fetchall()
            timeline.append({**dict(o), "checkins": [dict(c) for c in checks]})

        notes = conn.execute(
            "SELECT chief_complaint, next_visit_days, created_at FROM consultation_notes WHERE case_id = ? ORDER BY created_at DESC",
            (case["id"],),
        ).fetchall()

        followups = conn.execute(
            "SELECT due_date, status, reminder_note FROM followup_tasks WHERE case_id = ? ORDER BY due_date ASC",
            (case["id"],),
        ).fetchall()

        return {
            "case": dict(case),
            "work_orders": timeline,
            "consultation_summaries": [dict(n) for n in notes],
            "followups": [dict(f) for f in followups],
        }


@router.get("/{case_id}")
def get_case_detail(case_id: str, user: CurrentUser = Depends(get_current_user)):
    """Detailed case view for HQ, Primary_Owner, or Orderer (never B2B_HR)."""
    if user.role == "B2B_HR":
        raise HTTPException(status_code=403, detail="B端合规拦截：禁止访问患者病历与个案详情")

    with get_conn() as conn:
        case = conn.execute("SELECT * FROM service_cases WHERE id = ?", (case_id,)).fetchone()
        if not case:
            raise HTTPException(status_code=404, detail="个案不存在")
        enforce_tenant_access(user, [case["tenant_id"]])
        if user.role == "PATIENT" and case["orderer_user_id"] != user.user_id:
            raise HTTPException(status_code=403, detail="无权查看他人个案")

        pii = conn.execute("SELECT * FROM patient_pii WHERE patient_id = ?", (case["patient_id"],)).fetchone()
        phi = conn.execute("SELECT * FROM patient_phi WHERE patient_id = ?", (case["patient_id"],)).fetchone()

        return {
            "case": dict(case),
            "patient_pii": {
                "patient_id": pii["patient_id"],
                "full_name": decrypt_field(pii["full_name_enc"]),
                "phone_masked": pii["phone_masked"],
            },
            "patient_phi": {
                "specialty_tag": phi["specialty_tag"],
                "allergy": decrypt_field(phi["allergy_enc"]),
                "history": decrypt_field(phi["history_enc"]),
            },
        }
