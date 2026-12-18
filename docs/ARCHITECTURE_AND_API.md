# 陪诊服务平台架构设计、安全规范与 REST API 手册

## 1. 核心领域模型与状态机

### 1.1 “不断档”双责任人模型
- **`ServiceCase`（全病程服务个案）**：由下单人（`orderer_user_id`）为就诊人（`patient_id`）发起，创建时永久绑定唯一主责健康管家（`primary_owner_id`）。无论患者后续是否跨院、跨城市复诊或转诊，主责权与诊后随访任务（`followup_tasks`）均归属 `primary_owner_id`。
- **`WorkOrder`（属地执行工单）**：归属 `ServiceCase` 下的一条或多条单次就医执行记录。发生跨城转诊时，总部或主责管家向目标城市合伙人（`executor_tenant_id`）派发子工单并指定属地持证陪诊师（`local_executor_id`）。

### 1.2 工单履约与 SOP 节点状态机
`PENDING_DISPATCH` →（LMS 持证校验通过 + 激活 ABAC + 生成虚拟中间号，禁止对已结案工单重复派发）→ `IN_PROGRESS` →（LBS 500 米电子围栏严格状态转移：`ARRIVED` → `REGISTERED` → `WAITING` → `IN_CONSULT` → [`EXAM` →] `COMPLETED`，禁止重复、跳步与逆序）→（校验已抵达打卡后结案，立即回收 ABAC + 清空虚拟号 + 写入 T+3 清分账本）→ `COMPLETED`。

## 2. 安全与合规红线实现

| 安全机制 | 实现位置 | 校验规则 |
| --- | --- | --- |
| **PII/PHI 分表 + AES-256-GCM** | `app/core/security.py`、`database/001_postgres_rls_schema.sql` | 姓名/手机/身份证入 `patient_pii`，过敏史/病史入 `patient_phi`，均采用 AES-256-GCM 独立加密。 |
| **多租户硬隔离 + PG RLS** | `app/core/security.py`、`app/core/database.py`、`backend/alembic/` | 仅采信 HS256 JWT 中的 `tenant_id`/`role`；PostgreSQL 16 下使用 `escort_runtime`（`NOBYPASSRLS`）+ 14 张核心表 `FORCE ROW LEVEL SECURITY` 事务上下文注入。 |
| **LMS 持证门禁** | `app/modules/workorders_sop/router.py` | 未持证陪诊师（`lms_certified = False`）或非 `PENDING_DISPATCH` 工单派单直接拦截。 |
| **动态 ABAC 防飞单** | `GET /api/workorders/{id}/patient-brief`、`GET /api/cases/{id}` | `ESCORT` 仅可在 `status IN ('ACCEPTED','IN_PROGRESS')` 且 `phi_access_active = True` 时访问脱敏病史与虚拟号；`/api/cases/{id}` 物理禁止 `ESCORT` 访问以防绕过。 |
| **患者与院方最小权限** | `GET /api/workorders`、`GET /api/b2b/b2h/projects`、`GET /api/dashboard/overview` | `PATIENT` 仅见本人下单工单；`HOSPITAL_ADMIN` 仅管理本院驻点与公益活动；`PARTNER_ADMIN` 看板仅聚合本租户数据。 |
| **时效性与最小化围观** | `GET /api/cases/watch/{watch_token}` | `watch_token_expires_at` 过期返回 `410`；脱敏视图不暴露临床主诉明文。 |
| **B端零病历物理阻断** | `app/modules/triage_cases/router.py`、`app/modules/b2h_b2b/router.py` | `B2B_HR` 角色访问 `/api/cases` 与 `/api/workorders` 均返回 `403`，仅可访问 `/api/b2b/org-report` 聚合指标。 |
| **跨境医疗数据授权与 AI 鉴权** | `app/modules/crossborder_ai/router.py` | `consent_signed = False` 时返回 `403`；AI 语音与 OCR 提取接口强制角色鉴权。 |
| **ISO9001 不可篡改审计链** | `app/core/audit.py` + 数据库触发器 | 并发串行化计算前序 `entry_hash` + SHA-256，数据库层物理拦截 `UPDATE`/`DELETE`。 |

## 3. 核心 REST API 清单

- **认证与基础目录**：`POST /api/auth/login`、`GET /api/auth/me`、`GET /api/auth/demo-accounts`、`GET /api/auth/hospitals`
- **精准分诊与个案**：`POST /api/cases/triage`、`POST /api/cases`、`GET /api/cases`、`GET /api/cases/{case_id}`、`GET /api/cases/watch/{watch_token}`
- **工单 SOP 与质控**：`GET /api/workorders`、`POST /api/workorders/{id}/dispatch`、`GET /api/workorders/{id}/patient-brief`、`POST /api/workorders/{id}/checkins`、`POST /api/workorders/{id}/consultation-notes`、`POST /api/workorders/{id}/close`、`GET /api/workorders/audit-logs`
- **B2H 与 B2B 门户**：`GET /api/b2b/b2h/projects`、`POST /api/b2b/b2h/projects/{id}/advance`、`POST /api/b2b/b2h/welfare-events`、`GET /api/b2b/wallets`、`GET /api/b2b/org-report`
- **合伙人与跨城清分**：`POST /api/partners/referrals`、`GET /api/partners/escorts`、`POST /api/partners/escorts/{id}/certify`、`GET /api/partners/settlements`
- **跨境与 AI 提效**：`GET /api/crossborder/i18n/{locale}`、`GET/POST /api/crossborder/leads`、`POST /api/crossborder/leads/{id}/sign-consent`、`POST /api/crossborder/leads/{id}/convert`、`POST /api/crossborder/ai/voice-summary`、`POST /api/crossborder/ai/ocr-report`
- **总部总控**：`GET /api/dashboard/overview`、`GET /health`
