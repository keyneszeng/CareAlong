# CareAlong · 陪诊服务平台 · 全栈自主研发系统（Medical Escort Platform）

面向**专业陪诊、专病全程管理、院内驻点（B2H）、机构健康权益（B2B）、城市合伙人联营与国际跨境医疗**全业务体系的全栈自主研发单体模块化平台代码库。

## 核心工程特性

- **“不断档”双责任人引擎**：`ServiceCase` 永久绑定唯一主责健康管家（`primary_owner_id`）；跨城转诊仅派发属地执行工单（`WorkOrder`），主责权与诊后周期随访始终不转移。
- **PII / PHI 物理分表 + AES-256-GCM 加密**：患者身份信息（`patient_pii`）与健康档案（`patient_phi`）物理分表分离存储，敏感字段采用随机 96-bit Nonce 的 AES-256-GCM 加密。
- **多租户硬隔离（Deny-by-Default + PostgreSQL 16 FORCE RLS）**：服务端强制从已验证 HS256 JWT 中提取 `tenant_id` 与 `role`（忽略前端传参），通过 SQLAlchemy 2.0 事务级 `set_config('app.current_*', ..., true)` 驱动 PostgreSQL 16 `escort_runtime` 非超级用户连接下的 14 张核心表 `FORCE ROW LEVEL SECURITY`，并由 Alembic（`backend/alembic/`）统一管理双库迁移。
- **动态 ABAC 权限回收与防飞单**：仅 LMS 持证陪诊师可接单；履约窗口内下发 `95013-XXXX-XXXX` 隐私虚拟中间号与脱敏病史；工单结案瞬间自动回收查看权并清空虚拟号。
- **ISO9001 防作弊留痕与不可篡改审计链**：院内打卡执行 Haversine 500 米电子围栏与 SOP 节点顺序校验；所有状态变更写入 SHA-256 哈希链审计表（数据库触发器物理禁止 `UPDATE`/`DELETE`）。
- **B端零病历合规与跨境授权门禁**：企业/险企门户仅返回汇总核销与 SLA 指标（调取个案直接 403 拦截）；海外 SCRM 线索必须先签署电子《跨境医疗数据授权书》方可转入国内主库。
- **T+3 锁定期三方清分账本**：工单结案自动生成总部 / 城市合伙人 / 陪诊师三方分润比例台账，锁定 T+3 日后释放结算。

## 目录结构

```text
medical-escort-platform/
├── README.md
├── docker-compose.yml                  # PostgreSQL 16 + Redis 7 + 平台服务一键编排
├── .env.example                        # 环境变量配置模板
├── database/
│   ├── 000_init_runtime_role.sql       # PostgreSQL 16 最小权限运行时角色 escort_runtime (NOBYPASSRLS)
│   └── 001_postgres_rls_schema.sql     # 生产级 PostgreSQL 16 DDL + FORCE RLS + 不可篡改审计触发器
├── backend/
│   ├── Dockerfile
│   ├── alembic.ini                     # Alembic 双数据库迁移配置
│   ├── alembic/                        # 迁移脚本（同步维护 SQLite 与 PostgreSQL 16 RLS Schema）
│   ├── requirements.txt
│   ├── app/
│   │   ├── bootstrap.py                # 生产环境安全基线校验 + Alembic 自动迁移 + Uvicorn 启动入口
│   │   ├── main.py                     # FastAPI 主入口、租户/全局 KPI 看板、CORS 白名单、静态前端挂载
│   │   ├── core/                       # config / models / database(双库+RLS注入) / security / audit(并发安全哈希链)
│   │   └── modules/
│   │       ├── auth/                   # 鉴权、RBAC 身份与三甲医院目录
│   │       ├── triage_cases/           # 精准分诊、家庭代下单、双责任人个案、时效/脱敏家属围观
│   │       ├── workorders_sop/         # LMS 派单、LBS 电子围栏打卡、严格 SOP 状态机、动态 ABAC 与自动随访
│   │       ├── b2h_b2b/                # B2H 四步入驻、院方租户隔离公益台账、统一权益钱包、零病历 B2B 门户
│   │       ├── partner_settlement/     # 跨城转诊、合伙人 LMS 认证、多租户隔离 T+3 清分
│   │       └── crossborder_ai/         # 海外 SCRM 分区、跨境授权门禁、多语种 i18n、鉴权 AI 语音/OCR
│   └── tests/
│       ├── test_platform_e2e.py        # 端到端自动化集成测试套件
│       ├── test_security_regressions.py # RBAC/ABAC、状态机与并发审计链安全回归测试
│       └── test_migrations_and_rls.py  # Alembic 升降级与 PostgreSQL RLS 策略覆盖测试
├── frontend/
│   ├── index.html                      # 六大终端统一交互工作台（含关怀大字版适老化切换）
│   └── app.js
└── docs/
    └── ARCHITECTURE_AND_API.md         # 领域模型、安全策略与完整 REST API 手册
```

## 快速启动（本地开发与演示）

### 1. 启动后端与六大终端前端工作台

```bash
cd backend
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

启动后访问：
- **六大终端交互工作台**：`http://localhost:8000/`
- **Swagger / OpenAPI 交互文档**：`http://localhost:8000/docs`
- **健康检查**：`http://localhost:8000/health`

### 2. 运行全链路自动化集成测试

```bash
cd backend
python3 -m unittest discover -s tests -p "test_*.py" -v
```

### 3. 生产容器化部署

```bash
cp .env.example .env
# 请在 .env 中替换强随机 JWT_SECRET、AES_MASTER_KEY_B64 与 POSTGRES_PASSWORD
docker compose up -d --build
```

## 内置六大终端演示账号（统一密码：`Demo@2026`）

| 终端角色 | 用户名 | 所属租户 | 说明 |
| --- | --- | --- | --- |
| 用户端（家庭代下单） | `patient_family` | 北京自营医疗服务中心 | 支持精准分诊、代父母下单与家属围观 |
| 用户端（险企高客） | `patient_vip` | 鼎盛人寿高端健康权益部 | 绑定 VIP 权益卡自动核销 |
| 陪诊师执业端 | `escort_bj` | 北京自营医疗服务中心 | 已通过 LMS 持证，支持 LBS 打卡与动态 ABAC |
| B端机构门户 | `b2b_ins` | 鼎盛人寿高端健康权益部 | 仅可查看零病历汇总报表 |
| 三甲院方门户 | `hosp_pumch` | 北京协和医院驻点合作部 | 查看院内四步入驻与公益义诊台账 |
| 城市合伙人端 | `partner_hz` | 杭州城市合伙人中心 | 管理本地陪诊师 LMS 资质与 T+3 分润台账 |
| 海外获客 SCRM | `overseas_adv` | 平台总部总控中心 | 管理海外线索与电子跨境授权签署 |
| 总部总控中心 | `hq_admin` | 平台总部总控中心 | 全局 KPI、跨城转诊调度与 ISO9001 审计链校验 |
