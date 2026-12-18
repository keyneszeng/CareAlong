"""SQLite local/test database initialization, immutable audit triggers, and realistic seed data."""
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Iterator, Optional

from app.core.audit import record_audit_event
from app.core.config import settings
from app.core.security import encrypt_field, hash_password, mask_phone


SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS tenants (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    tenant_type TEXT NOT NULL,
    city TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL,
    user_persona TEXT NOT NULL DEFAULT 'PERSONAL',
    city TEXT NOT NULL,
    lms_certified INTEGER NOT NULL DEFAULT 0,
    lms_cert_no TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hospitals (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    city TEXT NOT NULL,
    tier TEXT NOT NULL DEFAULT '公立三甲',
    latitude REAL NOT NULL,
    longitude REAL NOT NULL,
    geofence_m INTEGER NOT NULL DEFAULT 500,
    residency_step TEXT NOT NULL DEFAULT 'OPERATING',
    avg_wait_min INTEGER NOT NULL DEFAULT 20
);

CREATE TABLE IF NOT EXISTS patient_pii (
    patient_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    owner_user_id TEXT NOT NULL REFERENCES users(id),
    full_name_enc TEXT NOT NULL,
    phone_enc TEXT NOT NULL,
    id_card_enc TEXT NOT NULL,
    phone_masked TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS patient_phi (
    patient_id TEXT PRIMARY KEY REFERENCES patient_pii(patient_id),
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    specialty_tag TEXT NOT NULL DEFAULT '综合内科',
    allergy_enc TEXT NOT NULL,
    history_enc TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS service_cases (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    orderer_user_id TEXT NOT NULL REFERENCES users(id),
    patient_id TEXT NOT NULL REFERENCES patient_pii(patient_id),
    primary_owner_id TEXT NOT NULL REFERENCES users(id),
    hospital_id TEXT NOT NULL REFERENCES hospitals(id),
    department TEXT NOT NULL,
    service_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'TRIAGED',
    family_watch_token TEXT UNIQUE NOT NULL,
    entitlement_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS work_orders (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES service_cases(id),
    owner_tenant_id TEXT NOT NULL REFERENCES tenants(id),
    executor_tenant_id TEXT NOT NULL REFERENCES tenants(id),
    local_executor_id TEXT REFERENCES users(id),
    hospital_id TEXT NOT NULL REFERENCES hospitals(id),
    scheduled_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING_DISPATCH',
    virtual_phone TEXT,
    phi_access_active INTEGER NOT NULL DEFAULT 0,
    wait_minutes INTEGER,
    created_at TEXT NOT NULL,
    closed_at TEXT
);

CREATE TABLE IF NOT EXISTS sop_checkins (
    id TEXT PRIMARY KEY,
    work_order_id TEXT NOT NULL REFERENCES work_orders(id),
    node_code TEXT NOT NULL,
    latitude REAL NOT NULL,
    longitude REAL NOT NULL,
    distance_m REAL NOT NULL,
    verified INTEGER NOT NULL DEFAULT 1,
    note TEXT,
    checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS consultation_notes (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES service_cases(id),
    work_order_id TEXT NOT NULL REFERENCES work_orders(id),
    chief_complaint TEXT NOT NULL,
    doctor_advice_enc TEXT NOT NULL,
    medication_plan_enc TEXT NOT NULL,
    next_visit_days INTEGER NOT NULL DEFAULT 14,
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS followup_tasks (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES service_cases(id),
    primary_owner_id TEXT NOT NULL REFERENCES users(id),
    due_date TEXT NOT NULL,
    channel TEXT NOT NULL DEFAULT 'MINI_PROGRAM',
    status TEXT NOT NULL DEFAULT 'PENDING',
    reminder_note TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS b2h_residency_projects (
    id TEXT PRIMARY KEY,
    hospital_id TEXT NOT NULL REFERENCES hospitals(id),
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    stage TEXT NOT NULL,
    lead_name TEXT NOT NULL,
    monthly_cases INTEGER NOT NULL DEFAULT 0,
    satisfaction REAL NOT NULL DEFAULT 99.2,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS public_welfare_events (
    id TEXT PRIMARY KEY,
    hospital_id TEXT NOT NULL REFERENCES hospitals(id),
    event_type TEXT NOT NULL,
    title TEXT NOT NULL,
    event_date TEXT NOT NULL,
    participants INTEGER NOT NULL DEFAULT 0,
    leads_converted INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS entitlement_wallets (
    id TEXT PRIMARY KEY,
    org_tenant_id TEXT NOT NULL REFERENCES tenants(id),
    user_id TEXT NOT NULL REFERENCES users(id),
    program_name TEXT NOT NULL,
    program_type TEXT NOT NULL,
    total_quota INTEGER NOT NULL,
    used_quota INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS entitlement_redemptions (
    id TEXT PRIMARY KEY,
    wallet_id TEXT NOT NULL REFERENCES entitlement_wallets(id),
    org_tenant_id TEXT NOT NULL REFERENCES tenants(id),
    case_id TEXT NOT NULL REFERENCES service_cases(id),
    service_city TEXT NOT NULL,
    redeemed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settlement_ledger (
    id TEXT PRIMARY KEY,
    work_order_id TEXT UNIQUE NOT NULL REFERENCES work_orders(id),
    partner_tenant_id TEXT NOT NULL REFERENCES tenants(id),
    escort_user_id TEXT NOT NULL REFERENCES users(id),
    service_units REAL NOT NULL DEFAULT 1.0,
    hq_ratio REAL NOT NULL DEFAULT 0.25,
    partner_ratio REAL NOT NULL DEFAULT 0.25,
    escort_ratio REAL NOT NULL DEFAULT 0.50,
    status TEXT NOT NULL DEFAULT 'LOCKED_T_PLUS_3',
    unlock_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS overseas_leads (
    id TEXT PRIMARY KEY,
    advisor_id TEXT NOT NULL REFERENCES users(id),
    source_channel TEXT NOT NULL,
    locale TEXT NOT NULL DEFAULT 'en',
    timezone TEXT NOT NULL DEFAULT 'UTC+8',
    client_alias TEXT NOT NULL,
    intent_summary TEXT NOT NULL,
    consent_signed INTEGER NOT NULL DEFAULT 0,
    consent_hash TEXT,
    consent_signed_at TEXT,
    domestic_case_id TEXT,
    status TEXT NOT NULL DEFAULT 'NEW',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL,
    actor_user_id TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
BEFORE UPDATE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'ISO9001 Compliance Violation: audit_logs is immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
BEFORE DELETE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'ISO9001 Compliance Violation: audit_logs is immutable');
END;
"""

_db_path_override: Optional[str] = None


def set_database_path(path: str) -> None:
    global _db_path_override
    _db_path_override = path


def get_database_path() -> str:
    return _db_path_override or settings.database_path


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    path = get_database_path()
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    conn = sqlite3.connect(path, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 30000;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(seed: bool = True) -> None:
    with get_conn() as conn:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.executescript(SCHEMA_SQL)
        if seed:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM tenants").fetchone()
            if row["cnt"] == 0:
                _seed_initial_data(conn)


def _seed_initial_data(conn: sqlite3.Connection) -> None:
    now = datetime.now(timezone.utc).isoformat()
    pwd = hash_password("Demo@2026")

    # 1. Tenants: HQ, 4 Self-Operated Cities, 2 City Partners, 1 Insurance B2B Org, 1 Hospital
    tenants = [
        ("t_hq", "平台总部总控中心", "HQ", "北京"),
        ("t_bj", "北京自营医疗服务中心", "SELF_OP", "北京"),
        ("t_sh", "上海自营医疗服务中心", "SELF_OP", "上海"),
        ("t_gz", "广州自营医疗服务中心", "SELF_OP", "广州"),
        ("t_cd", "成都自营医疗服务中心", "SELF_OP", "成都"),
        ("t_partner_hz", "杭州城市合伙人中心", "PARTNER", "杭州"),
        ("t_partner_nj", "南京城市合伙人中心", "PARTNER", "南京"),
        ("t_b2b_ins", "鼎盛人寿高端健康权益部", "B2B_ORG", "上海"),
        ("t_hosp_pumch", "北京协和医院驻点合作部", "HOSPITAL", "北京"),
    ]
    conn.executemany(
        "INSERT INTO tenants (id, name, tenant_type, city, created_at) VALUES (?, ?, ?, ?, ?)",
        [(tid, name, ttype, city, now) for tid, name, ttype, city in tenants],
    )

    # 2. Users across all 6 terminals
    users = [
        ("u_hq", "t_hq", "hq_admin", "总部总控管理员", "HQ_ADMIN", "PERSONAL", "北京", 1, "HQ-ISO-001"),
        ("u_owner_bj", "t_bj", "owner_bj", "林婉清（主责健康管家）", "PRIMARY_OWNER", "PERSONAL", "北京", 1, "CM-BJ-2026-01"),
        ("u_escort_bj", "t_bj", "escort_bj", "陈思远（三甲驻点陪诊师）", "ESCORT", "PERSONAL", "北京", 1, "LMS-BJ-2026-88"),
        ("u_escort_hz", "t_partner_hz", "escort_hz", "周明哲（杭州持证陪诊师）", "ESCORT", "PERSONAL", "杭州", 1, "LMS-HZ-2026-19"),
        ("u_escort_uncert", "t_partner_hz", "escort_uncert", "赵实习（未持证陪诊员）", "ESCORT", "PERSONAL", "杭州", 0, None),
        ("u_partner_hz", "t_partner_hz", "partner_hz", "杭州合伙人负责人", "PARTNER_ADMIN", "PERSONAL", "杭州", 1, "PT-HZ-01"),
        ("u_partner_nj", "t_partner_nj", "partner_nj", "南京合伙人负责人", "PARTNER_ADMIN", "PERSONAL", "南京", 1, "PT-NJ-01"),
        ("u_b2b_hr", "t_b2b_ins", "b2b_ins", "鼎盛人寿权益运营官", "B2B_HR", "B2B_VIP", "上海", 0, None),
        ("u_hosp_admin", "t_hosp_pumch", "hosp_pumch", "三甲院方科教联络员", "HOSPITAL_ADMIN", "SPECIALTY_MEMBER", "北京", 0, None),
        ("u_overseas_adv", "t_hq", "overseas_adv", "Sophia Chen（海外咨询顾问）", "OVERSEAS_ADVISOR", "OVERSEAS", "新加坡", 1, "INTL-007"),
        ("u_patient_1", "t_bj", "patient_family", "张先生（子女代下单）", "PATIENT", "PERSONAL", "北京", 0, None),
        ("u_patient_vip", "t_b2b_ins", "patient_vip", "王女士（险企高客）", "PATIENT", "B2B_VIP", "上海", 0, None),
    ]
    conn.executemany(
        """
        INSERT INTO users (id, tenant_id, username, password_hash, display_name, role, user_persona, city, lms_certified, lms_cert_no, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [(uid, tid, uname, pwd, dname, role, persona, city, cert, cert_no, now) for uid, tid, uname, dname, role, persona, city, cert, cert_no in users],
    )

    # 3. Hospitals with real Tier-3A coordinates for LBS geofence checks
    hospitals = [
        ("h_pumch", "北京协和医院（东单院区）", "北京", "公立三甲", 39.9125, 116.4167, 500, "OPERATING", 20),
        ("h_zhongshan", "复旦大学附属中山医院", "上海", "公立三甲", 31.1973, 121.4565, 500, "OPERATING", 18),
        ("h_zju1", "浙江大学医学院附属第一医院", "杭州", "公立三甲", 30.2591, 120.1751, 500, "STATIONED", 22),
        ("h_hx", "四川大学华西医院", "成都", "公立三甲", 30.6416, 104.0609, 500, "DESIGN", 21),
    ]
    conn.executemany(
        "INSERT INTO hospitals (id, name, city, tier, latitude, longitude, geofence_m, residency_step, avg_wait_min) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        hospitals,
    )

    # 4. Seed Patient PII & PHI (Encrypted & Table-Separated)
    conn.execute(
        "INSERT INTO patient_pii (patient_id, tenant_id, owner_user_id, full_name_enc, phone_enc, id_card_enc, phone_masked, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ("pat_001", "t_bj", "u_patient_1", encrypt_field("张建国"), encrypt_field("13811223344"), encrypt_field("110101195508121234"), mask_phone("13811223344"), now),
    )
    conn.execute(
        "INSERT INTO patient_phi (patient_id, tenant_id, specialty_tag, allergy_enc, history_enc, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
        ("pat_001", "t_bj", "心内科专病管理", encrypt_field("青霉素过敏"), encrypt_field("高血压3年，规律服药，近期偶发胸闷需复查冠脉CTA"), now),
    )

    # 5. Seed ServiceCase + WorkOrder
    conn.execute(
        """
        INSERT INTO service_cases (id, tenant_id, orderer_user_id, patient_id, primary_owner_id, hospital_id, department, service_type, status, family_watch_token, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        ("case_001", "t_bj", "u_patient_1", "pat_001", "u_owner_bj", "h_pumch", "心内科", "SPECIALTY_FULL", "IN_SERVICE", "watch_demo_2026_001", now, now),
    )
    conn.execute(
        """
        INSERT INTO work_orders (id, case_id, owner_tenant_id, executor_tenant_id, local_executor_id, hospital_id, scheduled_at, status, virtual_phone, phi_access_active, wait_minutes, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        ("wo_001", "case_001", "t_bj", "t_bj", "u_escort_bj", "h_pumch", now, "IN_PROGRESS", "95013-8821-4092", 1, 19, now),
    )
    conn.execute(
        "INSERT INTO sop_checkins (id, work_order_id, node_code, latitude, longitude, distance_m, verified, note, checked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ("chk_001", "wo_001", "ARRIVED", 39.9126, 116.4168, 14.2, 1, "已抵达门诊楼一层驻点服务台与就诊人会合", now),
    )

    # 6. Seed B2H Residency & Public Welfare Events
    conn.execute(
        "INSERT INTO b2h_residency_projects (id, hospital_id, tenant_id, stage, lead_name, monthly_cases, satisfaction, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ("b2h_001", "h_pumch", "t_hosp_pumch", "OPERATING", "李主任（驻点运营负责人）", 186, 99.4, now),
    )
    conn.execute(
        "INSERT INTO public_welfare_events (id, hospital_id, event_type, title, event_date, participants, leads_converted) VALUES (?, ?, ?, ?, ?, ?, ?)",
        ("evt_001", "h_pumch", "TCM_NIGHT_MARKET", "冬季中医药养生文化夜市暨三甲专家义诊", "2026-12-12", 420, 38),
    )

    # 7. Seed Unified Entitlement Wallets
    exp = (datetime.now(timezone.utc) + timedelta(days=365)).date().isoformat()
    conn.execute(
        "INSERT INTO entitlement_wallets (id, org_tenant_id, user_id, program_name, program_type, total_quota, used_quota, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ("wal_vip_001", "t_b2b_ins", "u_patient_vip", "鼎盛人寿私行VIP全年三甲绿通与陪诊权益", "INSURANCE_VIP", 6, 1, exp),
    )
    conn.execute(
        "INSERT INTO entitlement_wallets (id, org_tenant_id, user_id, program_name, program_type, total_quota, used_quota, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ("wal_spec_001", "t_bj", "u_patient_1", "心内科专病全年全程管理会员", "SPECIALTY_VIP", 12, 2, exp),
    )

    # 8. Seed Overseas SCRM Lead
    conn.execute(
        """
        INSERT INTO overseas_leads (id, advisor_id, source_channel, locale, timezone, client_alias, intent_summary, consent_signed, status, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        ("lead_intl_001", "u_overseas_adv", "YOUTUBE", "en", "Asia/Singapore", "Mr. David Tan", "Seeking Tier-3A oncology second opinion & bilingual escort in Shanghai", 0, "QUALIFIED", now),
    )

    # 9. Initial Audit Genesis Entry
    record_audit_event(
        conn,
        tenant_id="t_hq",
        actor_user_id="u_hq",
        actor_role="HQ_ADMIN",
        action="SYSTEM_GENESIS",
        resource_type="PLATFORM",
        resource_id="v1.0.0",
        payload={"iso9001": True, "multi_tenant_rls": True},
    )
