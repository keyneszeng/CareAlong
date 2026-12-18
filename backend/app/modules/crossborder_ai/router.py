"""Phase 5: Overseas SCRM Partition, Cross-Border Consent Gate, Multilingual i18n, and AI Voice/OCR Helpers."""
import hashlib
import re
import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.core.audit import record_audit_event
from app.core.database import get_conn
from app.core.security import CurrentUser, encrypt_field, mask_phone, require_roles

router = APIRouter(prefix="/api/crossborder", tags=["Cross-Border SCRM, i18n & AI Helpers"])

I18N_BUNDLES = {
    "zh-CN": {
        "brand": "专业医疗陪诊与全病程管理平台",
        "hero_title": "找对医生 · 看上病 · 有人陪 · 管到底",
        "cta_triage": "开始精准分诊",
        "disclaimer": "本平台仅提供就医指引与陪诊服务，不构成医疗诊断。",
    },
    "zh-TW": {
        "brand": "專業醫療陪診與全病程管理平台",
        "hero_title": "找對醫生 · 看上病 · 有人陪 · 管到底",
        "cta_triage": "開始精準分診",
        "disclaimer": "本平台僅提供就醫指引與陪診服務，不構成醫療診斷。",
    },
    "en": {
        "brand": "Tier-3A Medical Escort & Full-Course Care Platform",
        "hero_title": "Right Specialist · Fast Access · Bilingual Escort · Full Follow-Up",
        "cta_triage": "Start Precision Triage",
        "disclaimer": "Medical navigation & escort guidance only; not a clinical diagnosis.",
    },
}


class CreateOverseasLeadRequest(BaseModel):
    source_channel: str = Field(default="YOUTUBE")
    locale: str = Field(default="en")
    timezone: str = Field(default="Asia/Singapore")
    client_alias: str = Field(..., min_length=1)
    intent_summary: str = Field(..., min_length=4)


class SignConsentRequest(BaseModel):
    signer_name: str = Field(..., min_length=1)
    consent_version: str = Field(default="CB-CONSENT-2026-V1")


class ConvertLeadRequest(BaseModel):
    patient_phone: str = Field(default="+65-91234567")
    passport_or_id: str = Field(default="E88219023")
    hospital_id: str = Field(default="h_zhongshan")
    department: str = Field(default="国际医疗部 / 肿瘤多学科会诊")
    scheduled_at: str = Field(default="2026-12-28T09:00:00+08:00")


class VoiceSummaryRequest(BaseModel):
    transcript: str = Field(..., min_length=5)


class OcrReportRequest(BaseModel):
    raw_report_text: str = Field(..., min_length=5)


@router.get("/i18n/{locale}")
def get_i18n_bundle(locale: str):
    return {"locale": locale if locale in I18N_BUNDLES else "zh-CN", "strings": I18N_BUNDLES.get(locale, I18N_BUNDLES["zh-CN"])}


@router.get("/leads")
def list_overseas_leads(user: CurrentUser = Depends(require_roles("HQ_ADMIN", "OVERSEAS_ADVISOR"))):
    with get_conn() as conn:
        rows = conn.execute("SELECT * FROM overseas_leads ORDER BY created_at DESC").fetchall()
        return {"items": [dict(r) for r in rows]}


@router.post("/leads", status_code=status.HTTP_201_CREATED)
def create_overseas_lead(
    req: CreateOverseasLeadRequest,
    user: CurrentUser = Depends(require_roles("HQ_ADMIN", "OVERSEAS_ADVISOR")),
):
    lead_id = f"lead_{secrets.token_hex(4)}"
    now = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO overseas_leads (id, advisor_id, source_channel, locale, timezone, client_alias, intent_summary, consent_signed, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0, 'NEW', ?)
            """,
            (lead_id, user.user_id, req.source_channel, req.locale, req.timezone, req.client_alias, req.intent_summary, now),
        )
        record_audit_event(
            conn,
            tenant_id=user.tenant_id,
            actor_user_id=user.user_id,
            actor_role=user.role,
            action="OVERSEAS_LEAD_CREATED",
            resource_type="OVERSEAS_LEAD",
            resource_id=lead_id,
            payload={"channel": req.source_channel, "locale": req.locale},
        )
        return {"lead_id": lead_id, "consent_signed": False, "status": "NEW"}


@router.post("/leads/{lead_id}/sign-consent")
def sign_cross_border_consent(
    lead_id: str,
    req: SignConsentRequest,
    user: CurrentUser = Depends(require_roles("HQ_ADMIN", "OVERSEAS_ADVISOR")),
):
    """Sign electronic Cross-Border Medical Data Authorization prior to domestic transfer."""
    now = datetime.now(timezone.utc).isoformat()
    consent_hash = hashlib.sha256(f"{lead_id}|{req.signer_name}|{req.consent_version}|{now}".encode("utf-8")).hexdigest()
    with get_conn() as conn:
        lead = conn.execute("SELECT * FROM overseas_leads WHERE id = ?", (lead_id,)).fetchone()
        if not lead:
            raise HTTPException(status_code=404, detail="海外线索不存在")
        conn.execute(
            "UPDATE overseas_leads SET consent_signed = 1, consent_hash = ?, consent_signed_at = ?, status = 'CONSENTED' WHERE id = ?",
            (consent_hash, now, lead_id),
        )
        record_audit_event(
            conn,
            tenant_id=user.tenant_id,
            actor_user_id=user.user_id,
            actor_role=user.role,
            action="CROSS_BORDER_CONSENT_SIGNED",
            resource_type="OVERSEAS_LEAD",
            resource_id=lead_id,
            payload={"consent_version": req.consent_version, "consent_hash": consent_hash},
        )
        return {"lead_id": lead_id, "consent_signed": True, "consent_hash": consent_hash, "signed_at": now}


@router.post("/leads/{lead_id}/convert")
def convert_lead_to_domestic_case(
    lead_id: str,
    req: ConvertLeadRequest,
    user: CurrentUser = Depends(require_roles("HQ_ADMIN", "OVERSEAS_ADVISOR")),
):
    """Hard Compliance Gate: block cross-border transfer to domestic medical DB unless electronic consent is signed."""
    now = datetime.now(timezone.utc).isoformat()
    with get_conn() as conn:
        lead = conn.execute("SELECT * FROM overseas_leads WHERE id = ?", (lead_id,)).fetchone()
        if not lead:
            raise HTTPException(status_code=404, detail="海外线索不存在")
        if not lead["consent_signed"]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="跨境合规门禁拦截：尚未签署《跨境医疗数据授权书》，禁止将海外线索同步至国内医疗主库",
            )
        if lead["domestic_case_id"]:
            raise HTTPException(status_code=409, detail="该线索已转入国内履约个案")

        owner = conn.execute("SELECT id, tenant_id FROM users WHERE role = 'PRIMARY_OWNER' LIMIT 1").fetchone()
        patient_id = f"pat_cb_{secrets.token_hex(4)}"
        case_id = f"case_cb_{secrets.token_hex(4)}"
        wo_id = f"wo_cb_{secrets.token_hex(4)}"
        watch_token = f"watch_cb_{secrets.token_urlsafe(10)}"

        conn.execute(
            "INSERT INTO patient_pii (patient_id, tenant_id, owner_user_id, full_name_enc, phone_enc, id_card_enc, phone_masked, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (patient_id, owner["tenant_id"], user.user_id, encrypt_field(lead["client_alias"]), encrypt_field(req.patient_phone), encrypt_field(req.passport_or_id), mask_phone(req.patient_phone), now),
        )
        conn.execute(
            "INSERT INTO patient_phi (patient_id, tenant_id, specialty_tag, allergy_enc, history_enc, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            (patient_id, owner["tenant_id"], "跨境国际医疗", encrypt_field("待面诊核实"), encrypt_field(lead["intent_summary"]), now),
        )
        conn.execute(
            """
            INSERT INTO service_cases (id, tenant_id, orderer_user_id, patient_id, primary_owner_id, hospital_id, department, service_type, status, family_watch_token, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (case_id, owner["tenant_id"], user.user_id, patient_id, owner["id"], req.hospital_id, req.department, "CROSS_BORDER", "TRIAGED", watch_token, now, now),
        )
        conn.execute(
            """
            INSERT INTO work_orders (id, case_id, owner_tenant_id, executor_tenant_id, hospital_id, scheduled_at, status, phi_access_active, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (wo_id, case_id, owner["tenant_id"], owner["tenant_id"], req.hospital_id, req.scheduled_at, "PENDING_DISPATCH", now),
        )
        conn.execute("UPDATE overseas_leads SET domestic_case_id = ?, status = 'CONVERTED' WHERE id = ?", (case_id, lead_id))

        record_audit_event(
            conn,
            tenant_id=user.tenant_id,
            actor_user_id=user.user_id,
            actor_role=user.role,
            action="CROSS_BORDER_LEAD_CONVERTED",
            resource_type="SERVICE_CASE",
            resource_id=case_id,
            payload={"lead_id": lead_id, "consent_hash": lead["consent_hash"]},
        )
        return {"lead_id": lead_id, "domestic_case_id": case_id, "work_order_id": wo_id, "family_watch_token": watch_token}


@router.post("/ai/voice-summary")
def ai_voice_to_structured_summary(req: VoiceSummaryRequest):
    """Deterministic structured clinical note extraction from escort voice transcript (cuts recording time >50%)."""
    text = req.transcript.strip()
    days_match = re.search(r"(\d+)\s*(天|周|个月)", text)
    next_days = 14
    if days_match:
        val, unit = int(days_match.group(1)), days_match.group(2)
        next_days = val if unit == "天" else (val * 7 if unit == "周" else val * 30)

    med_sentences = [s for s in re.split(r"[。；;!！\n]", text) if any(k in s for k in ["药", "片", "胶囊", "mg", "口服", "每日"])]
    return {
        "chief_complaint": text[:60] + ("..." if len(text) > 60 else ""),
        "doctor_advice": text,
        "medication_plan": "；".join(med_sentences) if med_sentences else "遵医嘱规范用药，注意监测生命体征",
        "suggested_next_visit_days": next_days,
        "ai_engine": "Structured-Note-Extractor-v1",
    }


@router.post("/ai/ocr-report")
def ai_ocr_medical_report(req: OcrReportRequest):
    """Extract abnormal lab indicators from OCR report text with patient-friendly explanation."""
    text = req.raw_report_text
    indicators = []
    patterns = [
        ("空腹血糖 (GLU)", r"血糖[^\d]*(\d+(?:\.\d+)?)", 6.1, "mmol/L"),
        ("低密度脂蛋白 (LDL-C)", r"LDL[^\d]*(\d+(?:\.\d+)?)", 3.4, "mmol/L"),
        ("收缩压 (SBP)", r"(?:收缩压|血压|SBP)[^\d]*(\d{2,3})", 140.0, "mmHg"),
        ("糖化血红蛋白 (HbA1c)", r"HbA1c[^\d]*(\d+(?:\.\d+)?)", 6.5, "%"),
    ]
    for label, pat, threshold, unit in patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            val = float(m.group(1))
            indicators.append(
                {
                    "indicator": label,
                    "value": f"{val} {unit}",
                    "status": "偏高需关注" if val > threshold else "参考范围内",
                }
            )
    return {
        "extracted_indicators": indicators,
        "summary": "已完成检验报告结构化提取，建议由主责健康管家结合既往史安排三甲专科医生解读。",
        "compliance_disclaimer": "【辅助解读提示】本报告提取仅作健康档案归档与沟通辅助，不替代临床医师诊断。",
    }
