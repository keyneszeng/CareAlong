-- ============================================================================
-- 陪诊服务平台 · 生产级 PostgreSQL 16 数据库架构与安全策略
-- 特性：PII/PHI 分表分离、多租户行级安全 (RLS)、ISO9001 不可篡改审计链
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 1. 租户与组织架构（总部 / 自营城 / 城市合伙人 / B2B 机构 / 合作三甲医院）
CREATE TABLE IF NOT EXISTS tenants (
    id              VARCHAR(64) PRIMARY KEY,
    name            VARCHAR(128) NOT NULL,
    tenant_type     VARCHAR(32) NOT NULL CHECK (tenant_type IN ('HQ', 'SELF_OP', 'PARTNER', 'B2B_ORG', 'HOSPITAL')),
    city            VARCHAR(64) NOT NULL,
    status          VARCHAR(16) NOT NULL DEFAULT 'ACTIVE',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. 系统用户与 RBAC 角色（含陪诊师 LMS 持证状态）
CREATE TABLE IF NOT EXISTS users (
    id              VARCHAR(64) PRIMARY KEY,
    tenant_id       VARCHAR(64) NOT NULL REFERENCES tenants(id),
    username        VARCHAR(64) UNIQUE NOT NULL,
    password_hash   VARCHAR(256) NOT NULL,
    display_name    VARCHAR(64) NOT NULL,
    role            VARCHAR(32) NOT NULL CHECK (role IN (
                        'HQ_ADMIN', 'PRIMARY_OWNER', 'ESCORT', 'PARTNER_ADMIN',
                        'B2B_HR', 'HOSPITAL_ADMIN', 'OVERSEAS_ADVISOR', 'PATIENT'
                    )),
    user_persona    VARCHAR(32) DEFAULT 'PERSONAL', -- PERSONAL / SPECIALTY_MEMBER / B2B_VIP / OVERSEAS
    city            VARCHAR(64) NOT NULL,
    lms_certified   BOOLEAN NOT NULL DEFAULT FALSE,
    lms_cert_no     VARCHAR(64),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. 公立三甲医院与院内动线坐标库（LBS 电子围栏基准）
CREATE TABLE IF NOT EXISTS hospitals (
    id              VARCHAR(64) PRIMARY KEY,
    name            VARCHAR(128) NOT NULL,
    city            VARCHAR(64) NOT NULL,
    tier            VARCHAR(32) NOT NULL DEFAULT '公立三甲',
    latitude        DOUBLE PRECISION NOT NULL,
    longitude       DOUBLE PRECISION NOT NULL,
    geofence_m      INTEGER NOT NULL DEFAULT 500,
    residency_step  VARCHAR(32) NOT NULL DEFAULT 'OPERATING', -- ASSESSMENT / DESIGN / STATIONED / OPERATING
    avg_wait_min    INTEGER NOT NULL DEFAULT 20
);

-- 4. 患者身份信息库 (PII) —— AES-256-GCM / SM4 加密存储，与健康档案物理分表
CREATE TABLE IF NOT EXISTS patient_pii (
    patient_id      VARCHAR(64) PRIMARY KEY,
    tenant_id       VARCHAR(64) NOT NULL REFERENCES tenants(id),
    owner_user_id   VARCHAR(64) NOT NULL REFERENCES users(id),
    full_name_enc   TEXT NOT NULL,
    phone_enc       TEXT NOT NULL,
    id_card_enc     TEXT NOT NULL,
    phone_masked    VARCHAR(32) NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. 患者健康档案库 (PHI) —— 独立加密表，B端门户物理不可访问
CREATE TABLE IF NOT EXISTS patient_phi (
    patient_id      VARCHAR(64) PRIMARY KEY REFERENCES patient_pii(patient_id),
    tenant_id       VARCHAR(64) NOT NULL REFERENCES tenants(id),
    specialty_tag   VARCHAR(64),
    allergy_enc     TEXT NOT NULL,
    history_enc     TEXT NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 6. 全病程服务个案 (ServiceCase) —— “不断档”双责任人核心主表
CREATE TABLE IF NOT EXISTS service_cases (
    id                  VARCHAR(64) PRIMARY KEY,
    tenant_id           VARCHAR(64) NOT NULL REFERENCES tenants(id),
    orderer_user_id     VARCHAR(64) NOT NULL REFERENCES users(id), -- 下单人（支持子女代父母下单）
    patient_id          VARCHAR(64) NOT NULL REFERENCES patient_pii(patient_id),
    primary_owner_id    VARCHAR(64) NOT NULL REFERENCES users(id), -- 唯一主责健康管家（全程不转移）
    hospital_id         VARCHAR(64) NOT NULL REFERENCES hospitals(id),
    department          VARCHAR(64) NOT NULL,
    service_type        VARCHAR(32) NOT NULL, -- B2C_PRECISION / SPECIALTY_FULL / B2B_GREEN / CROSS_BORDER
    status              VARCHAR(32) NOT NULL DEFAULT 'TRIAGED',
    family_watch_token  VARCHAR(128) UNIQUE NOT NULL,
    entitlement_id      VARCHAR(64),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 7. 属地执行工单 (WorkOrder) —— 跨城转诊仅派发执行权，不转移主责权
CREATE TABLE IF NOT EXISTS work_orders (
    id                  VARCHAR(64) PRIMARY KEY,
    case_id             VARCHAR(64) NOT NULL REFERENCES service_cases(id),
    owner_tenant_id     VARCHAR(64) NOT NULL REFERENCES tenants(id),
    executor_tenant_id  VARCHAR(64) NOT NULL REFERENCES tenants(id),
    local_executor_id   VARCHAR(64) REFERENCES users(id),
    hospital_id         VARCHAR(64) NOT NULL REFERENCES hospitals(id),
    scheduled_at        TIMESTAMPTZ NOT NULL,
    status              VARCHAR(32) NOT NULL DEFAULT 'PENDING_DISPATCH',
    virtual_phone       VARCHAR(32),
    phi_access_active   BOOLEAN NOT NULL DEFAULT FALSE, -- 结案自动置 FALSE 回收权限
    wait_minutes        INTEGER,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    closed_at           TIMESTAMPTZ
);

-- 8. ISO9001 SOP 院内 LBS 打卡节点留痕
CREATE TABLE IF NOT EXISTS sop_checkins (
    id              VARCHAR(64) PRIMARY KEY,
    work_order_id   VARCHAR(64) NOT NULL REFERENCES work_orders(id),
    node_code       VARCHAR(32) NOT NULL, -- ARRIVED / REGISTERED / WAITING / IN_CONSULT / EXAM / COMPLETED
    latitude        DOUBLE PRECISION NOT NULL,
    longitude       DOUBLE PRECISION NOT NULL,
    distance_m      DOUBLE PRECISION NOT NULL,
    verified        BOOLEAN NOT NULL DEFAULT TRUE,
    note            TEXT,
    checked_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 9. 结构化诊中记录与专病自动随访工单
CREATE TABLE IF NOT EXISTS consultation_notes (
    id                  VARCHAR(64) PRIMARY KEY,
    case_id             VARCHAR(64) NOT NULL REFERENCES service_cases(id),
    work_order_id       VARCHAR(64) NOT NULL REFERENCES work_orders(id),
    chief_complaint     TEXT NOT NULL,
    doctor_advice_enc   TEXT NOT NULL,
    medication_plan_enc TEXT NOT NULL,
    next_visit_days     INTEGER NOT NULL DEFAULT 14,
    created_by          VARCHAR(64) NOT NULL REFERENCES users(id),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS followup_tasks (
    id              VARCHAR(64) PRIMARY KEY,
    case_id         VARCHAR(64) NOT NULL REFERENCES service_cases(id),
    primary_owner_id VARCHAR(64) NOT NULL REFERENCES users(id),
    due_date        DATE NOT NULL,
    channel         VARCHAR(32) NOT NULL DEFAULT 'MINI_PROGRAM',
    status          VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    reminder_note   TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 10. B2H 院内四步入驻项目与院外公益活动台账
CREATE TABLE IF NOT EXISTS b2h_residency_projects (
    id              VARCHAR(64) PRIMARY KEY,
    hospital_id     VARCHAR(64) NOT NULL REFERENCES hospitals(id),
    tenant_id       VARCHAR(64) NOT NULL REFERENCES tenants(id),
    stage           VARCHAR(32) NOT NULL CHECK (stage IN ('ASSESSMENT', 'DESIGN', 'STATIONED', 'OPERATING')),
    lead_name       VARCHAR(64) NOT NULL,
    monthly_cases   INTEGER NOT NULL DEFAULT 0,
    satisfaction    NUMERIC(4,2) NOT NULL DEFAULT 99.20,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public_welfare_events (
    id              VARCHAR(64) PRIMARY KEY,
    hospital_id     VARCHAR(64) NOT NULL REFERENCES hospitals(id),
    event_type      VARCHAR(32) NOT NULL, -- FREE_CLINIC / SCHOOL_LECTURE / TCM_NIGHT_MARKET
    title           VARCHAR(128) NOT NULL,
    event_date      DATE NOT NULL,
    participants    INTEGER NOT NULL DEFAULT 0,
    leads_converted INTEGER NOT NULL DEFAULT 0
);

-- 11. 统一权益钱包（专病会籍 / 险企高客 / 企业福利）与核销流水
CREATE TABLE IF NOT EXISTS entitlement_wallets (
    id              VARCHAR(64) PRIMARY KEY,
    org_tenant_id   VARCHAR(64) NOT NULL REFERENCES tenants(id),
    user_id         VARCHAR(64) NOT NULL REFERENCES users(id),
    program_name    VARCHAR(128) NOT NULL,
    program_type    VARCHAR(32) NOT NULL, -- SPECIALTY_VIP / INSURANCE_VIP / CORP_WELLNESS
    total_quota     INTEGER NOT NULL,
    used_quota      INTEGER NOT NULL DEFAULT 0,
    expires_at      DATE NOT NULL
);

CREATE TABLE IF NOT EXISTS entitlement_redemptions (
    id              VARCHAR(64) PRIMARY KEY,
    wallet_id       VARCHAR(64) NOT NULL REFERENCES entitlement_wallets(id),
    org_tenant_id   VARCHAR(64) NOT NULL REFERENCES tenants(id),
    case_id         VARCHAR(64) NOT NULL REFERENCES service_cases(id),
    service_city    VARCHAR(64) NOT NULL,
    redeemed_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 12. 三方清分与 T+3 锁定期台账（仅记录分润比例与点数，不含敏感定价展示）
CREATE TABLE IF NOT EXISTS settlement_ledger (
    id                  VARCHAR(64) PRIMARY KEY,
    work_order_id       VARCHAR(64) UNIQUE NOT NULL REFERENCES work_orders(id),
    partner_tenant_id   VARCHAR(64) NOT NULL REFERENCES tenants(id),
    escort_user_id      VARCHAR(64) NOT NULL REFERENCES users(id),
    service_units       NUMERIC(10,2) NOT NULL DEFAULT 1.00,
    hq_ratio            NUMERIC(5,4) NOT NULL DEFAULT 0.2500,
    partner_ratio       NUMERIC(5,4) NOT NULL DEFAULT 0.2500,
    escort_ratio        NUMERIC(5,4) NOT NULL DEFAULT 0.5000,
    status              VARCHAR(32) NOT NULL DEFAULT 'LOCKED_T_PLUS_3',
    unlock_at           TIMESTAMPTZ NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 13. 海外获客 SCRM 独立分区线索库（跨境授权前置门禁）
CREATE TABLE IF NOT EXISTS overseas_leads (
    id                  VARCHAR(64) PRIMARY KEY,
    advisor_id          VARCHAR(64) NOT NULL REFERENCES users(id),
    source_channel      VARCHAR(64) NOT NULL, -- YOUTUBE / INSTAGRAM / XIAOHONGSHU_INTL
    locale              VARCHAR(16) NOT NULL DEFAULT 'en', -- zh-CN / zh-TW / en
    timezone            VARCHAR(64) NOT NULL DEFAULT 'UTC+8',
    client_alias        VARCHAR(64) NOT NULL,
    intent_summary      TEXT NOT NULL,
    consent_signed      BOOLEAN NOT NULL DEFAULT FALSE,
    consent_hash        VARCHAR(128),
    consent_signed_at   TIMESTAMPTZ,
    domestic_case_id    VARCHAR(64),
    status              VARCHAR(32) NOT NULL DEFAULT 'NEW',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 14. ISO9001 不可篡改审计日志（哈希链 + 物理禁止 UPDATE / DELETE）
CREATE TABLE IF NOT EXISTS audit_logs (
    seq_id          BIGSERIAL PRIMARY KEY,
    tenant_id       VARCHAR(64) NOT NULL,
    actor_user_id   VARCHAR(64) NOT NULL,
    actor_role      VARCHAR(32) NOT NULL,
    action          VARCHAR(64) NOT NULL,
    resource_type   VARCHAR(64) NOT NULL,
    resource_id     VARCHAR(64) NOT NULL,
    payload_json    JSONB NOT NULL,
    prev_hash       VARCHAR(64) NOT NULL,
    entry_hash      VARCHAR(64) NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE OR REPLACE FUNCTION prevent_audit_modification()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'ISO9001 Compliance Violation: audit_logs is append-only and immutable';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_immutable ON audit_logs;
CREATE TRIGGER trg_audit_immutable
BEFORE UPDATE OR DELETE ON audit_logs
FOR EACH ROW EXECUTE FUNCTION prevent_audit_modification();

-- 15. PostgreSQL 行级安全策略 (RLS) —— 强制多租户硬隔离
ALTER TABLE patient_pii ENABLE ROW LEVEL SECURITY;
ALTER TABLE patient_phi ENABLE ROW LEVEL SECURITY;
ALTER TABLE service_cases ENABLE ROW LEVEL SECURITY;
ALTER TABLE work_orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE entitlement_redemptions ENABLE ROW LEVEL SECURITY;

CREATE POLICY rls_service_cases_tenant ON service_cases
USING (
    current_setting('app.current_role', true) = 'HQ_ADMIN'
    OR tenant_id = current_setting('app.current_tenant_id', true)
);

CREATE POLICY rls_work_orders_tenant ON work_orders
USING (
    current_setting('app.current_role', true) = 'HQ_ADMIN'
    OR owner_tenant_id = current_setting('app.current_tenant_id', true)
    OR executor_tenant_id = current_setting('app.current_tenant_id', true)
);
