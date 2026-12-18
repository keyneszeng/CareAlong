"""Security, RBAC/ABAC, SOP state-machine, and concurrency regression tests."""
import base64
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from fastapi.testclient import TestClient

from app.core.audit import record_audit_event, verify_audit_chain
from app.core.config import Settings, settings
from app.core.database import dispose_engine, get_conn, init_db, set_database_path
from app.core.security import hash_password
from app.main import app


class TestSecurityAndStateMachineRegressions(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "test_sec.db")
        set_database_path(self.db_path)
        init_db(seed=True)
        self.client = TestClient(app)

    def tearDown(self):
        dispose_engine()
        self.tmp_dir.cleanup()

    def _login(self, username: str) -> dict:
        resp = self.client.post("/api/auth/login", json={"username": username, "password": "Demo@2026"})
        self.assertEqual(resp.status_code, 200, resp.text)
        return {"Authorization": f"Bearer {resp.json()['access_token']}"}

    def test_01_escort_cannot_bypass_abac_via_cases_endpoints(self):
        escort_headers = self._login("escort_bj")
        r_list = self.client.get("/api/cases", headers=escort_headers)
        self.assertEqual(r_list.status_code, 403)

        # Even while wo_001 is IN_PROGRESS, ESCORT must never get full PII/PHI via /api/cases/{id}
        r_detail = self.client.get("/api/cases/case_001", headers=escort_headers)
        self.assertEqual(r_detail.status_code, 403)

        # After closing wo_001, both /patient-brief and /api/cases/{id} remain 403
        r_close = self.client.post(
            "/api/workorders/wo_001/close",
            headers=escort_headers,
            json={"wait_minutes": 15, "service_units": 1.0},
        )
        self.assertEqual(r_close.status_code, 200, r_close.text)
        self.assertEqual(self.client.get("/api/cases/case_001", headers=escort_headers).status_code, 403)
        self.assertEqual(self.client.get("/api/workorders/wo_001/patient-brief", headers=escort_headers).status_code, 403)

        # Closed escort work order list redacts virtual_phone
        r_wo_list = self.client.get("/api/workorders", headers=escort_headers)
        self.assertEqual(r_wo_list.status_code, 200)
        wo_map = {item["id"]: item for item in r_wo_list.json()["items"]}
        self.assertIsNone(wo_map["wo_001"]["virtual_phone"])

    def test_02_patient_cannot_see_other_patient_workorders_in_same_tenant(self):
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
        with get_conn(system=True) as conn:
            conn.execute(
                """
                INSERT INTO users (id, tenant_id, username, password_hash, display_name, role, user_persona, city, lms_certified, created_at)
                VALUES (:id, :tid, :uname, :pwd, :dname, 'PATIENT', 'PERSONAL', '北京', :cert, :now)
                """,
                {
                    "id": "u_patient_2",
                    "tid": "t_bj",
                    "uname": "patient_bj_2",
                    "pwd": hash_password("Demo@2026"),
                    "dname": "李女士（同租户第二患者）",
                    "cert": False,
                    "now": now,
                },
            )

        p2_headers = self._login("patient_bj_2")
        # patient_bj_2 has not placed any orders yet -> must NOT see patient_family's wo_001 in t_bj
        wo_p2 = self.client.get("/api/workorders", headers=p2_headers)
        self.assertEqual(wo_p2.status_code, 200)
        self.assertEqual(len(wo_p2.json()["items"]), 0)

        # Create a case as patient_bj_2
        c2 = self.client.post(
            "/api/cases",
            headers=p2_headers,
            json={
                "patient_name": "李父",
                "patient_phone": "13700001111",
                "patient_id_card": "110101195101011111",
                "hospital_id": "h_pumch",
                "department": "内分泌科",
                "scheduled_at": "2026-12-26T09:00:00+08:00",
            },
        )
        self.assertEqual(c2.status_code, 201, c2.text)
        wo2_id = c2.json()["work_order_id"]

        # patient_bj_2 sees ONLY wo2_id; patient_family sees ONLY wo_001
        p2_items = [x["id"] for x in self.client.get("/api/workorders", headers=p2_headers).json()["items"]]
        self.assertEqual(p2_items, [wo2_id])

        p1_headers = self._login("patient_family")
        p1_items = [x["id"] for x in self.client.get("/api/workorders", headers=p1_headers).json()["items"]]
        self.assertEqual(p1_items, ["wo_001"])

    def test_03_partner_dashboard_overview_is_tenant_scoped(self):
        hz_headers = self._login("partner_hz")
        hq_headers = self._login("hq_admin")

        hq_ov = self.client.get("/api/dashboard/overview", headers=hq_headers).json()
        hz_ov = self.client.get("/api/dashboard/overview", headers=hz_headers).json()

        self.assertEqual(hq_ov["scope"], "GLOBAL")
        self.assertGreaterEqual(hq_ov["overseas_leads"], 1)
        self.assertGreaterEqual(hq_ov["total_cases"], 1)

        self.assertEqual(hz_ov["scope"], "TENANT")
        self.assertEqual(hz_ov["tenant_id"], "t_partner_hz")
        self.assertEqual(hz_ov["overseas_leads"], 0)
        self.assertEqual(hz_ov["total_cases"], 0)
        self.assertEqual(hz_ov["total_work_orders"], 0)

    def test_04_case_creation_role_guard_and_expired_wallet_rejection(self):
        for role_user in ("b2b_ins", "escort_bj"):
            headers = self._login(role_user)
            r = self.client.post(
                "/api/cases",
                headers=headers,
                json={
                    "patient_name": "测试人",
                    "patient_phone": "13800001111",
                    "patient_id_card": "110101196001011111",
                    "hospital_id": "h_pumch",
                    "department": "心内科",
                    "scheduled_at": "2026-12-26T09:00:00+08:00",
                },
            )
            self.assertEqual(r.status_code, 403, f"{role_user} should be blocked from creating cases")

        # Insert an expired entitlement wallet for patient_family
        past_date = (datetime.now(timezone.utc) - timedelta(days=5)).date().isoformat()
        with get_conn(system=True) as conn:
            conn.execute(
                """
                INSERT INTO entitlement_wallets (id, org_tenant_id, user_id, program_name, program_type, total_quota, used_quota, expires_at)
                VALUES ('wal_expired', 't_bj', 'u_patient_1', '已过期会员卡', 'SPECIALTY_VIP', 5, 0, :exp)
                """,
                {"exp": past_date},
            )

        p1_headers = self._login("patient_family")
        r_exp = self.client.post(
            "/api/cases",
            headers=p1_headers,
            json={
                "patient_name": "张建国",
                "patient_phone": "13811223344",
                "patient_id_card": "110101195508121234",
                "hospital_id": "h_pumch",
                "department": "心内科",
                "scheduled_at": "2026-12-26T09:00:00+08:00",
                "entitlement_wallet_id": "wal_expired",
            },
        )
        self.assertEqual(r_exp.status_code, 409)
        self.assertIn("过期", r_exp.json()["detail"])

    def test_05_sop_state_machine_and_dispatch_lifecycle(self):
        p1_headers = self._login("patient_family")
        created = self.client.post(
            "/api/cases",
            headers=p1_headers,
            json={
                "patient_name": "测试患者",
                "patient_phone": "13811112222",
                "patient_id_card": "110101195801011234",
                "hospital_id": "h_pumch",
                "department": "心内科",
                "scheduled_at": "2026-12-26T09:00:00+08:00",
            },
        )
        self.assertEqual(created.status_code, 201)
        wo_id = created.json()["work_order_id"]

        owner_headers = self._login("owner_bj")
        escort_headers = self._login("escort_bj")

        # Cannot check in while PENDING_DISPATCH
        r_pending_chk = self.client.post(
            f"/api/workorders/{wo_id}/checkins",
            headers=owner_headers,
            json={"node_code": "ARRIVED", "latitude": 39.9125, "longitude": 116.4167},
        )
        self.assertEqual(r_pending_chk.status_code, 409)

        # Dispatch to certified escort
        r_disp = self.client.post(
            f"/api/workorders/{wo_id}/dispatch",
            headers=owner_headers,
            json={"escort_user_id": "u_escort_bj"},
        )
        self.assertEqual(r_disp.status_code, 200)

        # Cross-tenant PRIMARY_OWNER (if one existed in another tenant) or PARTNER_ADMIN cannot checkin another tenant's wo
        with get_conn(system=True) as conn:
            conn.execute(
                """
                INSERT INTO users (id, tenant_id, username, password_hash, display_name, role, user_persona, city, lms_certified, created_at)
                VALUES ('u_owner_hz', 't_partner_hz', 'owner_hz', :pwd, '杭州管家', 'PRIMARY_OWNER', 'PERSONAL', '杭州', :cert, :now)
                """,
                {"pwd": hash_password("Demo@2026"), "cert": True, "now": datetime.now(timezone.utc).isoformat()},
            )
        hz_owner_headers = self._login("owner_hz")
        r_cross_chk = self.client.post(
            f"/api/workorders/{wo_id}/checkins",
            headers=hz_owner_headers,
            json={"node_code": "ARRIVED", "latitude": 39.9125, "longitude": 116.4167},
        )
        self.assertEqual(r_cross_chk.status_code, 403)

        # Cannot close before ARRIVED checkin
        r_early_close = self.client.post(
            f"/api/workorders/{wo_id}/close",
            headers=escort_headers,
            json={"wait_minutes": 18, "service_units": 1.0},
        )
        self.assertEqual(r_early_close.status_code, 409)

        # Valid ARRIVED checkin
        self.assertEqual(
            self.client.post(
                f"/api/workorders/{wo_id}/checkins",
                headers=escort_headers,
                json={"node_code": "ARRIVED", "latitude": 39.9125, "longitude": 116.4167},
            ).status_code,
            200,
        )
        # Duplicate ARRIVED blocked (409)
        self.assertEqual(
            self.client.post(
                f"/api/workorders/{wo_id}/checkins",
                headers=escort_headers,
                json={"node_code": "ARRIVED", "latitude": 39.9125, "longitude": 116.4167},
            ).status_code,
            409,
        )
        # Skipping from ARRIVED -> COMPLETED blocked (400)
        self.assertEqual(
            self.client.post(
                f"/api/workorders/{wo_id}/checkins",
                headers=escort_headers,
                json={"node_code": "COMPLETED", "latitude": 39.9125, "longitude": 116.4167},
            ).status_code,
            400,
        )
        # Valid chronological sequence skipping optional EXAM: REGISTERED -> WAITING -> IN_CONSULT -> COMPLETED
        for node in ("REGISTERED", "WAITING", "IN_CONSULT", "COMPLETED"):
            res = self.client.post(
                f"/api/workorders/{wo_id}/checkins",
                headers=escort_headers,
                json={"node_code": node, "latitude": 39.9125, "longitude": 116.4167},
            )
            self.assertEqual(res.status_code, 200, f"Failed on {node}: {res.text}")

        # Close succeeds
        self.assertEqual(
            self.client.post(
                f"/api/workorders/{wo_id}/close",
                headers=escort_headers,
                json={"wait_minutes": 16, "service_units": 1.0},
            ).status_code,
            200,
        )

        # Re-dispatching a COMPLETED work order must be blocked (409)
        r_redisp = self.client.post(
            f"/api/workorders/{wo_id}/dispatch",
            headers=owner_headers,
            json={"escort_user_id": "u_escort_bj"},
        )
        self.assertEqual(r_redisp.status_code, 409)

    def test_06_b2h_tenant_isolation_and_stage_regression_guard(self):
        # Insert another hospital welfare event under t_sh
        with get_conn(system=True) as conn:
            conn.execute(
                """
                INSERT INTO public_welfare_events (id, hospital_id, tenant_id, event_type, title, event_date, participants, leads_converted)
                VALUES ('evt_sh_1', 'h_zhongshan', 't_sh', 'FREE_CLINIC', '上海中山医院义诊', '2026-12-15', 100, 12)
                """
            )

        hosp_headers = self._login("hosp_pumch")
        projs = self.client.get("/api/b2b/b2h/projects", headers=hosp_headers)
        self.assertEqual(projs.status_code, 200)
        event_ids = [e["id"] for e in projs.json()["welfare_events"]]
        self.assertIn("evt_001", event_ids)
        self.assertNotIn("evt_sh_1", event_ids)

        # hosp_pumch cannot create welfare event for h_zhongshan
        r_forbid = self.client.post(
            "/api/b2b/b2h/welfare-events",
            headers=hosp_headers,
            json={
                "hospital_id": "h_zhongshan",
                "event_type": "FREE_CLINIC",
                "title": "越权登记测试",
                "event_date": "2026-12-20",
            },
        )
        self.assertEqual(r_forbid.status_code, 403)

        # Stage regression OPERATING -> ASSESSMENT blocked (400)
        r_regress = self.client.post(
            "/api/b2b/b2h/projects/b2h_001/advance",
            headers=hosp_headers,
            json={"next_stage": "ASSESSMENT", "monthly_cases": 100},
        )
        self.assertEqual(r_regress.status_code, 400)

    def test_07_crossborder_ai_auth_and_city_routing(self):
        # Unauthenticated -> 401
        self.assertEqual(
            self.client.post("/api/crossborder/ai/voice-summary", json={"transcript": "每日口服一次，14天后复查"}).status_code,
            401,
        )
        self.assertEqual(
            self.client.post("/api/crossborder/ai/ocr-report", json={"raw_report_text": "空腹血糖 7.1 mmol/L"}).status_code,
            401,
        )
        # PATIENT role -> 403
        p1_headers = self._login("patient_family")
        self.assertEqual(
            self.client.post(
                "/api/crossborder/ai/voice-summary",
                headers=p1_headers,
                json={"transcript": "每日口服一次，14天后复查"},
            ).status_code,
            403,
        )

        # Lead converted to Shanghai h_zhongshan routes executor_tenant_id to t_sh
        adv_headers = self._login("overseas_adv")
        self.client.post(
            "/api/crossborder/leads/lead_intl_001/sign-consent",
            headers=adv_headers,
            json={"signer_name": "Mr. David Tan"},
        )
        conv = self.client.post(
            "/api/crossborder/leads/lead_intl_001/convert",
            headers=adv_headers,
            json={"hospital_id": "h_zhongshan"},
        )
        self.assertEqual(conv.status_code, 200, conv.text)
        self.assertEqual(conv.json()["executor_tenant_id"], "t_sh")

    def test_08_family_watch_phi_minimization_and_expiration(self):
        escort_headers = self._login("escort_bj")
        self.client.post(
            "/api/workorders/wo_001/consultation-notes",
            headers=escort_headers,
            json={
                "chief_complaint": "敏感临床主诉：高度隐私症状",
                "doctor_advice": "遵医嘱",
                "medication_plan": "阿司匹林",
                "next_visit_days": 14,
            },
        )
        watch = self.client.get("/api/cases/watch/watch_demo_2026_001")
        self.assertEqual(watch.status_code, 200)
        self.assertNotIn("敏感临床主诉", watch.text)
        self.assertTrue(watch.json()["consultation_summaries"][0]["recorded"])

        # Force-expire token
        past_ts = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")
        with get_conn(system=True) as conn:
            conn.execute(
                "UPDATE service_cases SET watch_token_expires_at = :exp WHERE id = 'case_001'",
                {"exp": past_ts},
            )
        expired_watch = self.client.get("/api/cases/watch/watch_demo_2026_001")
        self.assertEqual(expired_watch.status_code, 410)

    def test_09_jwt_alg_none_production_guard_and_demo_toggle(self):
        # Forged alg=none JWT must fail with 401
        h = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
        p = base64.urlsafe_b64encode(json.dumps({"sub": "u_hq", "exp": int(time.time()) + 3600}).encode()).rstrip(b"=").decode()
        forged = f"{h}.{p}."
        r_forged = self.client.get("/api/auth/me", headers={"Authorization": f"Bearer {forged}"})
        self.assertEqual(r_forged.status_code, 401)

        # Production settings guard rejects default dev secrets
        prod_bad = Settings(app_env="production")
        with self.assertRaises(RuntimeError):
            prod_bad.validate_production_security()

        # Demo accounts endpoint returns 404 when enable_demo_endpoints is False
        orig_flag = settings.enable_demo_endpoints
        try:
            settings.enable_demo_endpoints = False
            r_demo = self.client.get("/api/auth/demo-accounts")
            self.assertEqual(r_demo.status_code, 404)
        finally:
            settings.enable_demo_endpoints = orig_flag

    def test_10_concurrent_audit_chain_integrity(self):
        errors = []

        def _worker(idx: int):
            try:
                with get_conn(system=True) as conn:
                    record_audit_event(
                        conn,
                        tenant_id="t_hq",
                        actor_user_id="u_hq",
                        actor_role="HQ_ADMIN",
                        action=f"CONCURRENT_TEST_{idx}",
                        resource_type="TEST",
                        resource_id=f"res_{idx}",
                        payload={"worker": idx, "ok": True},
                    )
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        with get_conn(system=True) as conn:
            chain = verify_audit_chain(conn)
            self.assertTrue(chain["valid"], chain)
            self.assertGreaterEqual(chain["total_entries"], 11)


if __name__ == "__main__":
    unittest.main(verbosity=2)
