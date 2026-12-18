-- ============================================================================
-- 陪诊服务平台 · 生产级 PostgreSQL 16 数据库架构与安全策略（与 Alembic 0001 同步）
-- 特性：PII/PHI 分表分离、全表多租户强制行级安全 (FORCE RLS)、ISO9001 不可篡改审计链
-- 角色分离：escort_app（迁移/所有者） vs escort_runtime（应用运行时 NOSUPERUSER NOBYPASSRLS）
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'escort_runtime') THEN
        CREATE ROLE escort_runtime
            LOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOBYPASSRLS
            PASSWORD 'RuntimePwd_ChangeMe_2026!';
    END IF;
END $$;

-- 1. 租户与组织架构
CREATE TABLE IF NOT EXISTS tenants (
    id              VARCHAR(64) PRIMARY KEY,
    name            VARCHAR(128) NOT NULL,
    tenant_type     VARCHAR(32) NOT NULL CHECK (tenant_type IN ('HQ', 'SELF_OP', 'PARTNER', 'B2B_ORG', 'HOSPITAL')),
    city            VARCHAR(64) NOT NULL,
    status          VARCHAR(16) NOT NULL DEFAULT 'ACTIVE',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. 系统用户与 RBAC 角色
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
    user_persona    VARCHAR(32) NOT NULL DEFAULT 'PERSONAL',
    city            VARCHAR(64) NOT NULL,
    lms_certified   BOOLEAN NOT NULL DEFAULT FALSE,
    lms_cert_no     VARCHAR(64),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. 公立三甲医院与院内动线坐标库
CREATE TABLE IF NOT EXISTS hospitals (
    id              VARCHAR(64) PRIMARY KEY,
    name            VARCHAR(128) NOT NULL,
    city            VARCHAR(64) NOT NULL,
    tier            VARCHAR(32) NOT NULL DEFAULT '公立三甲',
    latitude        DOUBLE PRECISION NOT NULL,
    longitude       DOUBLE PRECISION NOT NULL,
    geofence_m      INTEGER NOT NULL DEFAULT 500,
    residency_step  VARCHAR(32) NOT NULL DEFAULT 'OPERATING',
    avg_wait_min    INTEGER NOT NULL DEFAULT 20
);

-- 4. 患者身份信息库 (PII)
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

-- 5. 患者健康档案库 (PHI)
CREATE TABLE IF NOT EXISTS patient_phi (
    patient_id      VARCHAR(64) PRIMARY KEY REFERENCES patient_pii(patient_id),
    tenant_id       VARCHAR(64) NOT NULL REFERENCES tenants(id),
    specialty_tag   VARCHAR(64) NOT NULL DEFAULT '综合内科',
    allergy_enc     TEXT NOT NULL,
    history_enc     TEXT NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 6. 全病程服务个案 (ServiceCase)
CREATE TABLE IF NOT EXISTS service_cases (
    id                     VARCHAR(64) PRIMARY KEY,
    tenant_id              VARCHAR(64) NOT NULL REFERENCES tenants(id),
    orderer_user_id        VARCHAR(64) NOT NULL REFERENCES users(id),
    patient_id             VARCHAR(64) NOT NULL REFERENCES patient_pii(patient_id),
    primary_owner_id       VARCHAR(64) NOT NULL REFERENCES users(id),
    hospital_id            VARCHAR(64) NOT NULL REFERENCES hospitals(id),
    department             VARCHAR(64) NOT NULL,
    service_type           VARCHAR(32) NOT NULL,
    status                 VARCHAR(32) NOT NULL DEFAULT 'TRIAGED',
    family_watch_token     VARCHAR(128) UNIQUE NOT NULL,
    watch_token_expires_at TIMESTAMPTZ NOT NULL,
    entitlement_id         VARCHAR(64),
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 7. 属地执行工单 (WorkOrder)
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
    phi_access_active   BOOLEAN NOT NULL DEFAULT FALSE,
    wait_minutes        INTEGER,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    closed_at           TIMESTAMPTZ
);

-- 8. ISO9001 SOP 院内 LBS 打卡节点留痕（同工单同节点唯一）
CREATE TABLE IF NOT EXISTS sop_checkins (
    id              VARCHAR(64) PRIMARY KEY,
    work_order_id   VARCHAR(64) NOT NULL REFERENCES work_orders(id),
    node_code       VARCHAR(32) NOT NULL,
    latitude        DOUBLE PRECISION NOT NULL,
    longitude       DOUBLE PRECISION NOT NULL,
    distance_m      DOUBLE PRECISION NOT NULL,
    verified        BOOLEAN NOT NULL DEFAULT TRUE,
    note            TEXT,
    checked_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_sop_checkins_wo_node UNIQUE (work_order_id, node_code)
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
    id               VARCHAR(64) PRIMARY KEY,
    case_id          VARCHAR(64) NOT NULL REFERENCES service_cases(id),
    primary_owner_id VARCHAR(64) NOT NULL REFERENCES users(id),
    due_date         DATE NOT NULL,
    channel          VARCHAR(32) NOT NULL DEFAULT 'MINI_PROGRAM',
    status           VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    reminder_note    TEXT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 10. B2H 院内四步入驻项目与院外公益活动台账
CREATE TABLE IF NOT EXISTS b2h_residency_projects (
    id              VARCHAR(64) PRIMARY KEY,
    hospital_id     VARCHAR(64) NOT NULL REFERENCES hospitals(id),
    tenant_id       VARCHAR(64) NOT NULL REFERENCES tenants(id),
    stage           VARCHAR(32) NOT NULL CHECK (stage IN ('ASSESSMENT', 'DESIGN', 'STATIONED', 'OPERATING')),
    lead_name       VARCHAR(64) NOT NULL,
    monthly_cases   INTEGER NOT NULL DEFAULT 0,
    satisfaction    DOUBLE PRECISION NOT NULL DEFAULT 99.2,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS public_welfare_events (
    id              VARCHAR(64) PRIMARY KEY,
    hospital_id     VARCHAR(64) NOT NULL REFERENCES hospitals(id),
    tenant_id       VARCHAR(64) NOT NULL REFERENCES tenants(id),
    event_type      VARCHAR(32) NOT NULL,
    title           VARCHAR(128) NOT NULL,
    event_date      DATE NOT NULL,
    participants    INTEGER NOT NULL DEFAULT 0,
    leads_converted INTEGER NOT NULL DEFAULT 0
);

-- 11. 统一权益钱包与核销流水
CREATE TABLE IF NOT EXISTS entitlement_wallets (
    id              VARCHAR(64) PRIMARY KEY,
    org_tenant_id   VARCHAR(64) NOT NULL REFERENCES tenants(id),
    user_id         VARCHAR(64) NOT NULL REFERENCES users(id),
    program_name    VARCHAR(128) NOT NULL,
    program_type    VARCHAR(32) NOT NULL,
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

-- 12. 三方清分与 T+3 锁定期台账
CREATE TABLE IF NOT EXISTS settlement_ledger (
    id                  VARCHAR(64) PRIMARY KEY,
    work_order_id       VARCHAR(64) UNIQUE NOT NULL REFERENCES work_orders(id),
    partner_tenant_id   VARCHAR(64) NOT NULL REFERENCES tenants(id),
    escort_user_id      VARCHAR(64) NOT NULL REFERENCES users(id),
    service_units       DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    hq_ratio            DOUBLE PRECISION NOT NULL DEFAULT 0.25,
    partner_ratio       DOUBLE PRECISION NOT NULL DEFAULT 0.25,
    escort_ratio        DOUBLE PRECISION NOT NULL DEFAULT 0.50,
    status              VARCHAR(32) NOT NULL DEFAULT 'LOCKED_T_PLUS_3',
    unlock_at           TIMESTAMPTZ NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 13. 海外获客 SCRM 独立分区线索库
CREATE TABLE IF NOT EXISTS overseas_leads (
    id                  VARCHAR(64) PRIMARY KEY,
    advisor_id          VARCHAR(64) NOT NULL REFERENCES users(id),
    source_channel      VARCHAR(64) NOT NULL,
    locale              VARCHAR(16) NOT NULL DEFAULT 'en',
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

-- 14. ISO9001 不可篡改审计日志
CREATE TABLE IF NOT EXISTS audit_logs (
    seq_id          BIGSERIAL PRIMARY KEY,
    tenant_id       VARCHAR(64) NOT NULL,
    actor_user_id   VARCHAR(64) NOT NULL,
    actor_role      VARCHAR(32) NOT NULL,
    action          VARCHAR(64) NOT NULL,
    resource_type   VARCHAR(64) NOT NULL,
    resource_id     VARCHAR(64) NOT NULL,
    payload_json    TEXT NOT NULL,
    prev_hash       VARCHAR(64) NOT NULL,
    entry_hash      VARCHAR(64) NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_service_cases_tenant ON service_cases (tenant_id);
CREATE INDEX IF NOT EXISTS idx_work_orders_exec_tenant ON work_orders (executor_tenant_id);
CREATE INDEX IF NOT EXISTS idx_work_orders_owner_tenant ON work_orders (owner_tenant_id);
CREATE INDEX IF NOT EXISTS idx_work_orders_case ON work_orders (case_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_tenant ON audit_logs (tenant_id);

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

-- 15. SECURITY DEFINER 辅助函数
CREATE OR REPLACE FUNCTION get_latest_audit_hash()
RETURNS VARCHAR(64)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT COALESCE(
        (SELECT entry_hash FROM audit_logs ORDER BY seq_id DESC LIMIT 1),
        repeat('0', 64)
    );
$$;

CREATE OR REPLACE FUNCTION verify_audit_chain_pg()
RETURNS TABLE(valid BOOLEAN, broken_at_seq_id BIGINT, total_entries BIGINT, latest_hash VARCHAR(64))
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    r RECORD;
    v_prev VARCHAR(64) := repeat('0', 64);
    v_cnt BIGINT := 0;
    v_ts TEXT;
    v_input TEXT;
    v_expected VARCHAR(64);
BEGIN
    FOR r IN SELECT * FROM audit_logs ORDER BY seq_id ASC LOOP
        v_cnt := v_cnt + 1;
        IF r.prev_hash <> v_prev THEN
            RETURN QUERY SELECT FALSE, r.seq_id::BIGINT, (SELECT COUNT(*) FROM audit_logs)::BIGINT, v_prev;
            RETURN;
        END IF;
        v_ts := to_char(r.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"+00:00"');
        v_input := r.prev_hash || '|' || r.tenant_id || '|' || r.actor_user_id || '|' || r.action || '|' || r.resource_type || '|' || r.resource_id || '|' || r.payload_json || '|' || v_ts;
        v_expected := encode(digest(convert_to(v_input, 'UTF8'), 'sha256'), 'hex');
        IF v_expected <> r.entry_hash THEN
            RETURN QUERY SELECT FALSE, r.seq_id::BIGINT, (SELECT COUNT(*) FROM audit_logs)::BIGINT, v_prev;
            RETURN;
        END IF;
        v_prev := r.entry_hash;
    END LOOP;
    RETURN QUERY SELECT TRUE, NULL::BIGINT, v_cnt, v_prev;
END;
$$;

CREATE OR REPLACE FUNCTION app_can_access_case(p_case_id VARCHAR)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT EXISTS (
        SELECT 1 FROM service_cases sc
        WHERE sc.id = p_case_id
          AND current_setting('app.current_role', true) <> 'B2B_HR'
          AND (
            current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
            OR (current_setting('app.current_role', true) = 'PUBLIC_WATCH'
                AND sc.family_watch_token = current_setting('app.watch_token', true))
            OR (current_setting('app.current_role', true) = 'PATIENT'
                AND sc.orderer_user_id = current_setting('app.current_user_id', true))
            OR (current_setting('app.current_role', true) = 'PRIMARY_OWNER'
                AND (sc.primary_owner_id = current_setting('app.current_user_id', true)
                     OR sc.tenant_id = current_setting('app.current_tenant_id', true)))
            OR (current_setting('app.current_role', true) = 'PARTNER_ADMIN'
                AND sc.tenant_id = current_setting('app.current_tenant_id', true))
            OR (current_setting('app.current_role', true) = 'OVERSEAS_ADVISOR'
                AND sc.orderer_user_id = current_setting('app.current_user_id', true))
            OR EXISTS (
                SELECT 1 FROM work_orders wo
                WHERE wo.case_id = sc.id
                  AND (
                    (current_setting('app.current_role', true) = 'ESCORT'
                     AND wo.local_executor_id = current_setting('app.current_user_id', true))
                    OR (current_setting('app.current_role', true) = 'PARTNER_ADMIN'
                        AND (wo.owner_tenant_id = current_setting('app.current_tenant_id', true)
                             OR wo.executor_tenant_id = current_setting('app.current_tenant_id', true)))
                  )
            )
          )
    );
$$;

CREATE OR REPLACE FUNCTION app_can_access_work_order(p_wo_id VARCHAR)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT EXISTS (
        SELECT 1 FROM work_orders wo
        WHERE wo.id = p_wo_id
          AND current_setting('app.current_role', true) <> 'B2B_HR'
          AND (
            current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
            OR (current_setting('app.current_role', true) = 'ESCORT'
                AND wo.local_executor_id = current_setting('app.current_user_id', true))
            OR (current_setting('app.current_role', true) IN ('PRIMARY_OWNER', 'PARTNER_ADMIN')
                AND (wo.owner_tenant_id = current_setting('app.current_tenant_id', true)
                     OR wo.executor_tenant_id = current_setting('app.current_tenant_id', true)))
            OR app_can_access_case(wo.case_id)
          )
    );
$$;

CREATE OR REPLACE FUNCTION app_can_access_patient(p_patient_id VARCHAR)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT EXISTS (
        SELECT 1 FROM patient_pii p
        WHERE p.patient_id = p_patient_id
          AND current_setting('app.current_role', true) <> 'B2B_HR'
          AND (
            current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
            OR (current_setting('app.current_role', true) IN ('PATIENT', 'OVERSEAS_ADVISOR')
                AND p.owner_user_id = current_setting('app.current_user_id', true))
            OR (current_setting('app.current_role', true) = 'PRIMARY_OWNER'
                AND (p.tenant_id = current_setting('app.current_tenant_id', true)
                     OR EXISTS (
                         SELECT 1 FROM service_cases sc
                         WHERE sc.patient_id = p.patient_id
                           AND sc.primary_owner_id = current_setting('app.current_user_id', true)
                     )))
            OR (current_setting('app.current_role', true) = 'PARTNER_ADMIN'
                AND (p.tenant_id = current_setting('app.current_tenant_id', true)
                     OR EXISTS (
                         SELECT 1 FROM service_cases sc
                         JOIN work_orders wo ON wo.case_id = sc.id
                         WHERE sc.patient_id = p.patient_id
                           AND (wo.owner_tenant_id = current_setting('app.current_tenant_id', true)
                                OR wo.executor_tenant_id = current_setting('app.current_tenant_id', true))
                     )))
            OR (current_setting('app.current_role', true) = 'ESCORT'
                AND EXISTS (
                    SELECT 1 FROM service_cases sc
                    JOIN work_orders wo ON wo.case_id = sc.id
                    WHERE sc.patient_id = p.patient_id
                      AND wo.local_executor_id = current_setting('app.current_user_id', true)
                      AND wo.phi_access_active = TRUE
                      AND wo.status IN ('ACCEPTED', 'IN_PROGRESS')
                ))
          )
    );
$$;

CREATE OR REPLACE FUNCTION app_can_access_wallet(p_wallet_id VARCHAR)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT EXISTS (
        SELECT 1 FROM entitlement_wallets w
        WHERE w.id = p_wallet_id
          AND (
            current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
            OR (current_setting('app.current_role', true) = 'B2B_HR'
                AND w.org_tenant_id = current_setting('app.current_tenant_id', true))
            OR w.user_id = current_setting('app.current_user_id', true)
          )
    );
$$;

-- 16. 全部 14 张租户/敏感表强制开启行级安全策略 (ENABLE + FORCE RLS)
ALTER TABLE patient_pii ENABLE ROW LEVEL SECURITY;
ALTER TABLE patient_pii FORCE ROW LEVEL SECURITY;
ALTER TABLE patient_phi ENABLE ROW LEVEL SECURITY;
ALTER TABLE patient_phi FORCE ROW LEVEL SECURITY;
ALTER TABLE service_cases ENABLE ROW LEVEL SECURITY;
ALTER TABLE service_cases FORCE ROW LEVEL SECURITY;
ALTER TABLE work_orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE work_orders FORCE ROW LEVEL SECURITY;
ALTER TABLE sop_checkins ENABLE ROW LEVEL SECURITY;
ALTER TABLE sop_checkins FORCE ROW LEVEL SECURITY;
ALTER TABLE consultation_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE consultation_notes FORCE ROW LEVEL SECURITY;
ALTER TABLE followup_tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE followup_tasks FORCE ROW LEVEL SECURITY;
ALTER TABLE b2h_residency_projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE b2h_residency_projects FORCE ROW LEVEL SECURITY;
ALTER TABLE public_welfare_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public_welfare_events FORCE ROW LEVEL SECURITY;
ALTER TABLE entitlement_wallets ENABLE ROW LEVEL SECURITY;
ALTER TABLE entitlement_wallets FORCE ROW LEVEL SECURITY;
ALTER TABLE entitlement_redemptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE entitlement_redemptions FORCE ROW LEVEL SECURITY;
ALTER TABLE settlement_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE settlement_ledger FORCE ROW LEVEL SECURITY;
ALTER TABLE overseas_leads ENABLE ROW LEVEL SECURITY;
ALTER TABLE overseas_leads FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;

CREATE POLICY rls_patient_pii_access ON patient_pii
USING (
    current_setting('app.current_role', true) <> 'B2B_HR'
    AND (
        current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
        OR (current_setting('app.current_role', true) IN ('PATIENT', 'OVERSEAS_ADVISOR')
            AND owner_user_id = current_setting('app.current_user_id', true))
        OR (current_setting('app.current_role', true) = 'PRIMARY_OWNER'
            AND tenant_id = current_setting('app.current_tenant_id', true))
        OR app_can_access_patient(patient_id)
    )
)
WITH CHECK (
    current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
    OR (current_setting('app.current_role', true) IN ('PATIENT', 'OVERSEAS_ADVISOR')
        AND owner_user_id = current_setting('app.current_user_id', true))
    OR (current_setting('app.current_role', true) = 'PRIMARY_OWNER'
        AND tenant_id = current_setting('app.current_tenant_id', true))
);

CREATE POLICY rls_patient_phi_access ON patient_phi
USING (
    current_setting('app.current_role', true) <> 'B2B_HR'
    AND app_can_access_patient(patient_id)
)
WITH CHECK (
    current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
    OR app_can_access_patient(patient_id)
);

CREATE POLICY rls_service_cases_access ON service_cases
USING (
    current_setting('app.current_role', true) <> 'B2B_HR'
    AND app_can_access_case(id)
)
WITH CHECK (
    current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
    OR (current_setting('app.current_role', true) IN ('PATIENT', 'OVERSEAS_ADVISOR')
        AND orderer_user_id = current_setting('app.current_user_id', true))
    OR (current_setting('app.current_role', true) = 'PRIMARY_OWNER'
        AND tenant_id = current_setting('app.current_tenant_id', true))
);

CREATE POLICY rls_work_orders_access ON work_orders
USING (
    current_setting('app.current_role', true) <> 'B2B_HR'
    AND app_can_access_work_order(id)
)
WITH CHECK (
    current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
    OR (current_setting('app.current_role', true) = 'ESCORT'
        AND local_executor_id = current_setting('app.current_user_id', true))
    OR (current_setting('app.current_role', true) IN ('PRIMARY_OWNER', 'PARTNER_ADMIN')
        AND (owner_tenant_id = current_setting('app.current_tenant_id', true)
             OR executor_tenant_id = current_setting('app.current_tenant_id', true)))
    OR app_can_access_case(case_id)
);

CREATE POLICY rls_sop_checkins_access ON sop_checkins
USING (
    current_setting('app.current_role', true) <> 'B2B_HR'
    AND app_can_access_work_order(work_order_id)
)
WITH CHECK (
    current_setting('app.current_role', true) <> 'B2B_HR'
    AND app_can_access_work_order(work_order_id)
);

CREATE POLICY rls_consultation_notes_access ON consultation_notes
USING (
    current_setting('app.current_role', true) <> 'B2B_HR'
    AND (app_can_access_case(case_id) OR app_can_access_work_order(work_order_id))
)
WITH CHECK (
    current_setting('app.current_role', true) <> 'B2B_HR'
    AND app_can_access_work_order(work_order_id)
);

CREATE POLICY rls_followup_tasks_access ON followup_tasks
USING (
    current_setting('app.current_role', true) <> 'B2B_HR'
    AND (
        current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
        OR primary_owner_id = current_setting('app.current_user_id', true)
        OR app_can_access_case(case_id)
    )
)
WITH CHECK (
    current_setting('app.current_role', true) <> 'B2B_HR'
    AND app_can_access_case(case_id)
);

CREATE POLICY rls_b2h_projects_access ON b2h_residency_projects
USING (
    current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM', 'PRIMARY_OWNER')
    OR (current_setting('app.current_role', true) = 'HOSPITAL_ADMIN'
        AND tenant_id = current_setting('app.current_tenant_id', true))
)
WITH CHECK (
    current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
    OR (current_setting('app.current_role', true) = 'HOSPITAL_ADMIN'
        AND tenant_id = current_setting('app.current_tenant_id', true))
);

CREATE POLICY rls_welfare_events_access ON public_welfare_events
USING (
    current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM', 'PRIMARY_OWNER')
    OR (current_setting('app.current_role', true) = 'HOSPITAL_ADMIN'
        AND tenant_id = current_setting('app.current_tenant_id', true))
)
WITH CHECK (
    current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM', 'PRIMARY_OWNER')
    OR (current_setting('app.current_role', true) = 'HOSPITAL_ADMIN'
        AND tenant_id = current_setting('app.current_tenant_id', true))
);

CREATE POLICY rls_entitlement_wallets_access ON entitlement_wallets
USING (
    current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
    OR (current_setting('app.current_role', true) = 'B2B_HR'
        AND org_tenant_id = current_setting('app.current_tenant_id', true))
    OR user_id = current_setting('app.current_user_id', true)
)
WITH CHECK (
    current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
    OR user_id = current_setting('app.current_user_id', true)
);

CREATE POLICY rls_entitlement_redemptions_access ON entitlement_redemptions
USING (
    current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
    OR (current_setting('app.current_role', true) = 'B2B_HR'
        AND org_tenant_id = current_setting('app.current_tenant_id', true))
    OR app_can_access_wallet(wallet_id)
)
WITH CHECK (
    current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
    OR app_can_access_wallet(wallet_id)
);

CREATE POLICY rls_settlement_ledger_access ON settlement_ledger
USING (
    current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
    OR (current_setting('app.current_role', true) = 'PARTNER_ADMIN'
        AND partner_tenant_id = current_setting('app.current_tenant_id', true))
    OR (current_setting('app.current_role', true) = 'ESCORT'
        AND escort_user_id = current_setting('app.current_user_id', true))
    OR (current_setting('app.current_role', true) = 'PRIMARY_OWNER'
        AND app_can_access_work_order(work_order_id))
)
WITH CHECK (
    current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
    OR app_can_access_work_order(work_order_id)
);

CREATE POLICY rls_overseas_leads_access ON overseas_leads
USING (
    current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
    OR (current_setting('app.current_role', true) = 'OVERSEAS_ADVISOR'
        AND advisor_id = current_setting('app.current_user_id', true))
)
WITH CHECK (
    current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
    OR (current_setting('app.current_role', true) = 'OVERSEAS_ADVISOR'
        AND advisor_id = current_setting('app.current_user_id', true))
);

CREATE POLICY rls_audit_logs_insert ON audit_logs
FOR INSERT
WITH CHECK (TRUE);

CREATE POLICY rls_audit_logs_select ON audit_logs
FOR SELECT
USING (
    current_setting('app.current_role', true) IN ('HQ_ADMIN', 'SYSTEM')
    OR tenant_id = current_setting('app.current_tenant_id', true)
);

-- 17. 最小权限授予 escort_runtime（audit_logs 严禁 UPDATE / DELETE）
GRANT USAGE ON SCHEMA public TO escort_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    tenants, users, hospitals, patient_pii, patient_phi,
    service_cases, work_orders, sop_checkins, consultation_notes,
    followup_tasks, b2h_residency_projects, public_welfare_events,
    entitlement_wallets, entitlement_redemptions, settlement_ledger, overseas_leads
TO escort_runtime;
GRANT SELECT, INSERT ON audit_logs TO escort_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO escort_runtime;
GRANT EXECUTE ON FUNCTION
    get_latest_audit_hash(),
    verify_audit_chain_pg(),
    app_can_access_case(VARCHAR),
    app_can_access_work_order(VARCHAR),
    app_can_access_patient(VARCHAR),
    app_can_access_wallet(VARCHAR)
TO escort_runtime;
