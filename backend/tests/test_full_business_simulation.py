"""Comprehensive Full-Flow, All-Role, All-Module Realistic Business Simulation Suite.

Exercises all 6 end-to-end business scenarios, all 8 RBAC roles, all 12 seeded demo accounts,
and verifies 100% route coverage across all 35 registered FastAPI endpoints on an Alembic-migrated DB.
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from alembic import command
from alembic.config import Config
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from sqlalchemy.exc import DatabaseError
from starlette.routing import Match

from app.core.database import dispose_engine, get_conn, init_db, set_database_url
from app.main import app

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

ALL_DEMO_ACCOUNTS = [
    ("hq_admin", "HQ_ADMIN"),
    ("owner_bj", "PRIMARY_OWNER"),
    ("escort_bj", "ESCORT"),
    ("escort_hz", "ESCORT"),
    ("escort_uncert", "ESCORT"),
    ("partner_hz", "PARTNER_ADMIN"),
    ("partner_nj", "PARTNER_ADMIN"),
    ("b2b_ins", "B2B_HR"),
    ("hosp_pumch", "HOSPITAL_ADMIN"),
    ("overseas_adv", "OVERSEAS_ADVISOR"),
    ("patient_family", "PATIENT"),
    ("patient_vip", "PATIENT"),
]


class TestFullBusinessSimulation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp_dir = tempfile.TemporaryDirectory()
        cls.db_file = os.path.join(cls.tmp_dir.name, "full_sim.db").replace(os.sep, "/")
        cls.db_url = f"sqlite:///{cls.db_file}"

        cfg = Config(os.path.join(BACKEND_DIR, "alembic.ini"))
        cfg.set_main_option("script_location", os.path.join(BACKEND_DIR, "alembic"))
        cfg.set_main_option("sqlalchemy.url", cls.db_url)
        command.upgrade(cfg, "head")

        set_database_url(cls.db_url)
        init_db(seed=True)
        cls.client = TestClient(app)

        cls.hit_routes = set()
        cls.tested_accounts = set()
        cls.tested_roles = set()
        cls.state = {}

    @classmethod
    def tearDownClass(cls):
        dispose_engine()
        cls.tmp_dir.cleanup()

    def _call(self, method: str, path: str, **kwargs):
        resp = self.client.request(method.upper(), path, **kwargs)
        path_only = path.split("?", 1)[0]
        scope = {"type": "http", "method": method.upper(), "path": path_only}
        for route in app.routes:
            if isinstance(route, APIRoute):
                match, _ = route.matches(scope)
                if match == Match.FULL:
                    for m in route.methods:
                        if m == method.upper():
                            self.hit_routes.add((m, route.path))
                    break
        return resp

    def _login(self, username: str, password: str = "Demo@2026") -> dict:
        resp = self._call("POST", "/api/auth/login", json={"username": username, "password": password})
        self.assertEqual(resp.status_code, 200, resp.text)
        user_info = resp.json()["user"]
        self.tested_accounts.add(user_info["username"])
        self.tested_roles.add(user_info["role"])
        return {"Authorization": f"Bearer {resp.json()['access_token']}"}

    def test_01_b2c_family_proxy_full_lifecycle(self):
        # 1. Verify SPA, static JS, health, demo directory & hospital catalog
        r_spa = self._call("GET", "/")
        self.assertEqual(r_spa.status_code, 200)
        self.assertIn("CareAlong", r_spa.text)

        r_js = self.client.get("/static/app.js")
        self.assertEqual(r_js.status_code, 200)
        self.assertIn("quickLogin", r_js.text)

        r_health = self._call("GET", "/health")
        self.assertEqual(r_health.status_code, 200)
        self.assertEqual(r_health.json()["status"], "ok")

        r_demo = self._call("GET", "/api/auth/demo-accounts")
        self.assertEqual(r_demo.status_code, 200)
        self.assertEqual(len(r_demo.json()["accounts"]), 12)

        r_hosp = self._call("GET", "/api/auth/hospitals")
        self.assertEqual(r_hosp.status_code, 200)
        self.assertGreaterEqual(len(r_hosp.json()["items"]), 4)

        # 2. Authenticate all 12 demo accounts & verify /api/auth/me + wrong-password 401
        bad_login = self._call("POST", "/api/auth/login", json={"username": "hq_admin", "password": "WrongPassword!"})
        self.assertEqual(bad_login.status_code, 401)

        tokens = {}
        for uname, expected_role in ALL_DEMO_ACCOUNTS:
            hdrs = self._login(uname)
            me = self._call("GET", "/api/auth/me", headers=hdrs)
            self.assertEqual(me.status_code, 200)
            self.assertEqual(me.json()["role"], expected_role)
            tokens[uname] = hdrs

        # 3. Precision triage across 4 cities with mandatory disclaimer
        for city, symptom, expected_dept in [
            ("北京", "父亲近期偶发胸闷心悸，有高血压史", "心内科"),
            ("上海", "肺结节术后复查及肿瘤多学科评估", "肿瘤内科 / 多学科会诊(MDT)"),
            ("杭州", "膝关节疼痛行走困难", "骨科 / 运动医学科"),
            ("成都", "血糖波动明显需要内分泌调药", "内分泌科"),
        ]:
            tr = self._call("POST", "/api/cases/triage", json={"symptoms": symptom, "city": city})
            self.assertEqual(tr.status_code, 200)
            body = tr.json()
            self.assertEqual(body["recommended_department"], expected_dept)
            self.assertEqual(body["recommended_hospital"]["city"], city)
            self.assertIn("免责声明", body["compliance_disclaimer"])

        # 4. Family proxy ordering with atomic entitlement redemption
        p_hdrs = tokens["patient_family"]
        wallets = self._call("GET", "/api/b2b/wallets", headers=p_hdrs).json()["items"]
        self.assertEqual(wallets[0]["id"], "wal_spec_001")
        self.assertEqual(wallets[0]["used_quota"], 2)

        created = self._call(
            "POST",
            "/api/cases",
            headers=p_hdrs,
            json={
                "patient_name": "张母周阿姨",
                "patient_phone": "13866668888",
                "patient_id_card": "110101195605051234",
                "specialty_tag": "心内科专病管理",
                "allergy_info": "磺胺类药物过敏",
                "medical_history": "高血压5年，近期头晕胸闷",
                "hospital_id": "h_pumch",
                "department": "心内科",
                "service_type": "SPECIALTY_FULL",
                "scheduled_at": "2026-12-23T09:00:00+08:00",
                "entitlement_wallet_id": "wal_spec_001",
            },
        )
        self.assertEqual(created.status_code, 201, created.text)
        cdata = created.json()
        self.assertTrue(cdata["entitlement_redeemed"])
        self.assertEqual(cdata["primary_owner_id"], "u_owner_bj")
        self.assertEqual(cdata["executor_tenant_id"], "t_bj")
        self.state["b2c_case_id"] = cdata["case_id"]
        self.state["b2c_wo_id"] = cdata["work_order_id"]
        self.state["b2c_watch_token"] = cdata["family_watch_token"]

        # Verify wallet quota atomically incremented to 3
        wallets_after = self._call("GET", "/api/b2b/wallets", headers=p_hdrs).json()["items"]
        self.assertEqual(wallets_after[0]["used_quota"], 3)

        # Verify PII/PHI stored encrypted in separated tables
        with get_conn(system=True) as conn:
            sc_row = conn.execute("SELECT patient_id FROM service_cases WHERE id = :cid", {"cid": cdata["case_id"]}).fetchone()
            pii_row = conn.execute("SELECT * FROM patient_pii WHERE patient_id = :pid", {"pid": sc_row["patient_id"]}).fetchone()
            phi_row = conn.execute("SELECT * FROM patient_phi WHERE patient_id = :pid", {"pid": sc_row["patient_id"]}).fetchone()
            self.assertNotIn("张母周阿姨", pii_row["full_name_enc"])
            self.assertNotIn("13866668888", pii_row["phone_enc"])
            self.assertNotIn("磺胺类", phi_row["allergy_enc"])

        # 5. Patient views own case & decrypted details + own workorders
        my_cases = self._call("GET", "/api/cases", headers=p_hdrs)
        self.assertEqual(my_cases.status_code, 200)
        self.assertTrue(any(c["id"] == cdata["case_id"] for c in my_cases.json()["items"]))

        detail = self._call("GET", f"/api/cases/{cdata['case_id']}", headers=p_hdrs)
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json()["patient_pii"]["full_name"], "张母周阿姨")
        self.assertEqual(detail.json()["patient_phi"]["allergy"], "磺胺类药物过敏")

        my_wos = self._call("GET", "/api/workorders", headers=p_hdrs)
        self.assertEqual(my_wos.status_code, 200)
        self.assertTrue(any(w["id"] == cdata["work_order_id"] for w in my_wos.json()["items"]))

        # 6. Primary_Owner views case & dispatches work order to certified escort
        owner_hdrs = tokens["owner_bj"]
        self.assertEqual(self._call("GET", f"/api/cases/{cdata['case_id']}", headers=owner_hdrs).status_code, 200)
        disp = self._call(
            "POST",
            f"/api/workorders/{cdata['work_order_id']}/dispatch",
            headers=owner_hdrs,
            json={"escort_user_id": "u_escort_bj"},
        )
        self.assertEqual(disp.status_code, 200, disp.text)
        self.assertTrue(disp.json()["virtual_phone"].startswith("95013-"))
        self.assertTrue(disp.json()["phi_access_active"])

        # 7. Escort checks ABAC brief (allowed) & /api/cases (403 blocked)
        escort_hdrs = tokens["escort_bj"]
        self.assertEqual(self._call("GET", "/api/cases", headers=escort_hdrs).status_code, 403)
        self.assertEqual(self._call("GET", f"/api/cases/{cdata['case_id']}", headers=escort_hdrs).status_code, 403)

        brief = self._call("GET", f"/api/workorders/{cdata['work_order_id']}/patient-brief", headers=escort_hdrs)
        self.assertEqual(brief.status_code, 200)
        self.assertEqual(brief.json()["patient_name_masked"], "张**")
        self.assertTrue(brief.json()["abac_window_active"])

        # 8. LBS Geofence anti-cheat + SOP state machine + Full 6-node checkins
        far_chk = self._call(
            "POST",
            f"/api/workorders/{cdata['work_order_id']}/checkins",
            headers=escort_hdrs,
            json={"node_code": "ARRIVED", "latitude": 39.98, "longitude": 116.4167, "note": "院外测试"},
        )
        self.assertEqual(far_chk.status_code, 400)

        for node in ("ARRIVED", "REGISTERED", "WAITING", "IN_CONSULT", "EXAM", "COMPLETED"):
            ok_chk = self._call(
                "POST",
                f"/api/workorders/{cdata['work_order_id']}/checkins",
                headers=escort_hdrs,
                json={"node_code": node, "latitude": 39.9125, "longitude": 116.4167, "note": f"完成节点 {node}"},
            )
            self.assertEqual(ok_chk.status_code, 200, f"Checkin {node} failed: {ok_chk.text}")

        # Duplicate & out-of-order checkins blocked
        dup_chk = self._call(
            "POST",
            f"/api/workorders/{cdata['work_order_id']}/checkins",
            headers=escort_hdrs,
            json={"node_code": "ARRIVED", "latitude": 39.9125, "longitude": 116.4167},
        )
        self.assertEqual(dup_chk.status_code, 409)

        # 9. AI voice summary + OCR report + structured consultation note (auto-followup -> u_owner_bj)
        vs = self._call(
            "POST",
            "/api/crossborder/ai/voice-summary",
            headers=escort_hdrs,
            json={"transcript": "心内科主任建议每日口服氨氯地平5mg，低盐饮食，21天后复查动态心电图。"},
        )
        self.assertEqual(vs.status_code, 200)
        self.assertEqual(vs.json()["suggested_next_visit_days"], 21)

        ocr = self._call(
            "POST",
            "/api/crossborder/ai/ocr-report",
            headers=escort_hdrs,
            json={"raw_report_text": "空腹血糖 6.8 mmol/L，LDL-C 3.9 mmol/L，收缩压 148 mmHg，HbA1c 6.7%"},
        )
        self.assertEqual(ocr.status_code, 200)
        self.assertEqual(len(ocr.json()["extracted_indicators"]), 4)

        note = self._call(
            "POST",
            f"/api/workorders/{cdata['work_order_id']}/consultation-notes",
            headers=escort_hdrs,
            json={
                "chief_complaint": "敏感主诉：偶发夜间阵发性胸闷",
                "doctor_advice": vs.json()["doctor_advice"],
                "medication_plan": vs.json()["medication_plan"],
                "next_visit_days": vs.json()["suggested_next_visit_days"],
            },
        )
        self.assertEqual(note.status_code, 200)
        self.assertEqual(note.json()["followup_primary_owner_id"], "u_owner_bj")

        # 10. Public remote family watch: all 6 nodes visible, zero PII/chief_complaint leak
        watch = self._call("GET", f"/api/cases/watch/{cdata['family_watch_token']}")
        self.assertEqual(watch.status_code, 200)
        wbody = watch.json()
        self.assertEqual(len(wbody["work_orders"][0]["checkins"]), 6)
        self.assertTrue(wbody["consultation_summaries"][0]["recorded"])
        self.assertNotIn("敏感主诉", watch.text)
        self.assertNotIn("110101195605051234", watch.text)

        # 11. Close work order -> immediate ABAC revocation + virtual phone redaction + re-dispatch 409
        closed = self._call(
            "POST",
            f"/api/workorders/{cdata['work_order_id']}/close",
            headers=escort_hdrs,
            json={"wait_minutes": 17, "service_units": 1.0},
        )
        self.assertEqual(closed.status_code, 200)
        self.assertFalse(closed.json()["phi_access_active"])
        self.assertEqual(closed.json()["settlement_status"], "LOCKED_T_PLUS_3")

        self.assertEqual(
            self._call("GET", f"/api/workorders/{cdata['work_order_id']}/patient-brief", headers=escort_hdrs).status_code,
            403,
        )
        escort_wo_list = self._call("GET", "/api/workorders", headers=escort_hdrs).json()["items"]
        closed_wo = next(w for w in escort_wo_list if w["id"] == cdata["work_order_id"])
        self.assertIsNone(closed_wo["virtual_phone"])

        redisp = self._call(
            "POST",
            f"/api/workorders/{cdata['work_order_id']}/dispatch",
            headers=owner_hdrs,
            json={"escort_user_id": "u_escort_bj"},
        )
        self.assertEqual(redisp.status_code, 409)

    def test_02_cross_city_referral_partner_lms_and_settlement(self):
        owner_hdrs = self._login("owner_bj")
        hz_hdrs = self._login("partner_hz")
        nj_hdrs = self._login("partner_nj")

        # 1. Dual-owner cross-city referral (Beijing -> Hangzhou Partner)
        ref = self._call(
            "POST",
            "/api/partners/referrals",
            headers=owner_hdrs,
            json={
                "case_id": self.state["b2c_case_id"],
                "target_hospital_id": "h_zju1",
                "target_partner_tenant_id": "t_partner_hz",
                "scheduled_at": "2026-12-27T08:30:00+08:00",
            },
        )
        self.assertEqual(ref.status_code, 201, ref.text)
        self.assertEqual(ref.json()["permanent_primary_owner_id"], "u_owner_bj")
        child_wo = ref.json()["child_work_order_id"]
        self.state["hz_child_wo_id"] = child_wo

        # 2. Hangzhou Partner lists escorts & hits LMS gate for uncertified escort
        escorts = self._call("GET", "/api/partners/escorts", headers=hz_hdrs)
        self.assertEqual(escorts.status_code, 200)
        self.assertTrue(all(e["tenant_id"] == "t_partner_hz" for e in escorts.json()["items"]))

        lms_block = self._call(
            "POST",
            f"/api/workorders/{child_wo}/dispatch",
            headers=hz_hdrs,
            json={"escort_user_id": "u_escort_uncert"},
        )
        self.assertEqual(lms_block.status_code, 403)
        self.assertIn("LMS", lms_block.json()["detail"])

        # 3. Cross-tenant isolation: Nanjing partner cannot certify, dispatch, view brief, or see HZ settlements
        self.assertEqual(
            self._call(
                "POST",
                "/api/partners/escorts/u_escort_uncert/certify",
                headers=nj_hdrs,
                json={"lms_cert_no": "NJ-ILLEGAL"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self._call(
                "POST",
                f"/api/workorders/{child_wo}/dispatch",
                headers=nj_hdrs,
                json={"escort_user_id": "u_escort_hz"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self._call("GET", f"/api/workorders/{child_wo}/patient-brief", headers=nj_hdrs).status_code,
            403,
        )
        nj_settle = self._call("GET", "/api/partners/settlements", headers=nj_hdrs)
        self.assertEqual(nj_settle.status_code, 200)
        self.assertEqual(len(nj_settle.json()["items"]), 0)

        # 4. Hangzhou partner certifies u_escort_uncert & dispatches child work order
        cert = self._call(
            "POST",
            "/api/partners/escorts/u_escort_uncert/certify",
            headers=hz_hdrs,
            json={"lms_cert_no": "LMS-HZ-2026-99"},
        )
        self.assertEqual(cert.status_code, 200)
        self.assertTrue(cert.json()["lms_certified"])

        disp = self._call(
            "POST",
            f"/api/workorders/{child_wo}/dispatch",
            headers=hz_hdrs,
            json={"escort_user_id": "u_escort_uncert"},
        )
        self.assertEqual(disp.status_code, 200)

        # 5. Certified Hangzhou escort executes 5-node SOP (skipping optional EXAM) at h_zju1
        hz_escort_hdrs = self._login("escort_uncert")
        brief = self._call("GET", f"/api/workorders/{child_wo}/patient-brief", headers=hz_escort_hdrs)
        self.assertEqual(brief.status_code, 200)

        for node in ("ARRIVED", "REGISTERED", "WAITING", "IN_CONSULT", "COMPLETED"):
            r_chk = self._call(
                "POST",
                f"/api/workorders/{child_wo}/checkins",
                headers=hz_escort_hdrs,
                json={"node_code": node, "latitude": 30.2591, "longitude": 120.1751, "note": f"杭州 {node}"},
            )
            self.assertEqual(r_chk.status_code, 200, f"HZ checkin {node} failed: {r_chk.text}")

        # Follow-up from Hangzhou consultation note STILL belongs permanently to Beijing's u_owner_bj!
        hz_note = self._call(
            "POST",
            f"/api/workorders/{child_wo}/consultation-notes",
            headers=hz_escort_hdrs,
            json={
                "chief_complaint": "杭州跨城心内科会诊复查",
                "doctor_advice": "保持现行方案，30天后回北京主责管家复随",
                "medication_plan": "氨氯地平5mg每日一次",
                "next_visit_days": 30,
            },
        )
        self.assertEqual(hz_note.status_code, 200)
        self.assertEqual(hz_note.json()["followup_primary_owner_id"], "u_owner_bj")

        hz_close = self._call(
            "POST",
            f"/api/workorders/{child_wo}/close",
            headers=hz_escort_hdrs,
            json={"wait_minutes": 21, "service_units": 1.5},
        )
        self.assertEqual(hz_close.status_code, 200)

        # 6. Hangzhou Partner sees its T+3 settlement & tenant-scoped overview
        hz_settle = self._call("GET", "/api/partners/settlements", headers=hz_hdrs)
        self.assertEqual(hz_settle.status_code, 200)
        items = hz_settle.json()["items"]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["work_order_id"], child_wo)
        self.assertEqual(items[0]["status"], "LOCKED_T_PLUS_3")

        hz_ov = self._call("GET", "/api/dashboard/overview", headers=hz_hdrs).json()
        self.assertEqual(hz_ov["scope"], "TENANT")
        self.assertEqual(hz_ov["overseas_leads"], 0)
        self.assertEqual(hz_ov["total_work_orders"], 1)

    def test_03_b2b_vip_green_channel_and_zero_phi_portal(self):
        vip_hdrs = self._login("patient_vip")
        p1_hdrs = self._login("patient_family")
        b2b_hdrs = self._login("b2b_ins")

        vip_wallets = self._call("GET", "/api/b2b/wallets", headers=vip_hdrs).json()["items"]
        self.assertEqual(vip_wallets[0]["id"], "wal_vip_001")
        self.assertEqual(vip_wallets[0]["used_quota"], 1)

        vip_case = self._call(
            "POST",
            "/api/cases",
            headers=vip_hdrs,
            json={
                "patient_name": "王先生高客",
                "patient_phone": "13912345678",
                "patient_id_card": "310101196501019999",
                "specialty_tag": "肿瘤专病VIP",
                "allergy_info": "青霉素严重过敏",
                "medical_history": "肺结节随访",
                "hospital_id": "h_zhongshan",
                "department": "肿瘤内科",
                "service_type": "B2B_GREEN",
                "scheduled_at": "2026-12-28T10:00:00+08:00",
                "entitlement_wallet_id": "wal_vip_001",
            },
        )
        self.assertEqual(vip_case.status_code, 201, vip_case.text)
        vip_case_id = vip_case.json()["case_id"]
        vip_wo_id = vip_case.json()["work_order_id"]
        self.state["vip_case_id"] = vip_case_id
        self.state["vip_wo_id"] = vip_wo_id

        # Cross-patient isolation
        self.assertEqual(self._call("GET", f"/api/cases/{vip_case_id}", headers=p1_hdrs).status_code, 403)
        p1_wos = [w["id"] for w in self._call("GET", "/api/workorders", headers=p1_hdrs).json()["items"]]
        self.assertNotIn(vip_wo_id, p1_wos)

        # B2B_HR zero-PHI hard blocks
        self.assertEqual(self._call("GET", "/api/cases", headers=b2b_hdrs).status_code, 403)
        self.assertEqual(self._call("GET", f"/api/cases/{vip_case_id}", headers=b2b_hdrs).status_code, 403)
        self.assertEqual(self._call("GET", "/api/workorders", headers=b2b_hdrs).status_code, 403)
        self.assertEqual(
            self._call(
                "POST",
                "/api/cases",
                headers=b2b_hdrs,
                json={
                    "patient_name": "非法",
                    "patient_phone": "13800001111",
                    "patient_id_card": "310101197001011111",
                    "hospital_id": "h_zhongshan",
                    "department": "肿瘤内科",
                    "scheduled_at": "2026-12-28T10:00:00+08:00",
                },
            ).status_code,
            403,
        )

        # B2B portal wallets & org-report
        b2b_wallets = self._call("GET", "/api/b2b/wallets", headers=b2b_hdrs)
        self.assertEqual(b2b_wallets.status_code, 200)
        self.assertEqual(b2b_wallets.json()["items"][0]["used_quota"], 2)

        report = self._call("GET", "/api/b2b/org-report", headers=b2b_hdrs)
        self.assertEqual(report.status_code, 200)
        rbody = report.json()
        self.assertTrue(rbody["zero_phi_compliance"])
        self.assertEqual(rbody["summary"]["total_redeemed_quota"], 2)
        self.assertNotIn("青霉素", report.text)
        self.assertNotIn("肺结节", report.text)
        self.assertNotIn("王先生", report.text)

    def test_04_b2h_residency_and_welfare_isolation(self):
        hosp_hdrs = self._login("hosp_pumch")
        hq_hdrs = self._login("hq_admin")

        projs = self._call("GET", "/api/b2b/b2h/projects", headers=hosp_hdrs)
        self.assertEqual(projs.status_code, 200)
        self.assertEqual(len(projs.json()["residency_projects"]), 1)

        # Stage regression blocked
        self.assertEqual(
            self._call(
                "POST",
                "/api/b2b/b2h/projects/b2h_001/advance",
                headers=hosp_hdrs,
                json={"next_stage": "DESIGN", "monthly_cases": 150},
            ).status_code,
            400,
        )

        # Advance/update monthly report succeeds
        adv = self._call(
            "POST",
            "/api/b2b/b2h/projects/b2h_001/advance",
            headers=hosp_hdrs,
            json={"next_stage": "OPERATING", "monthly_cases": 238, "satisfaction": 99.6},
        )
        self.assertEqual(adv.status_code, 200)
        self.assertEqual(adv.json()["monthly_cases"], 238)

        # Create Beijing welfare event succeeds; Shanghai hospital blocked 403
        evt_bj = self._call(
            "POST",
            "/api/b2b/b2h/welfare-events",
            headers=hosp_hdrs,
            json={
                "hospital_id": "h_pumch",
                "event_type": "FREE_CLINIC",
                "title": "北京协和冬季心内科联合义诊",
                "event_date": "2026-12-20",
                "participants": 310,
                "leads_converted": 29,
            },
        )
        self.assertEqual(evt_bj.status_code, 200)

        self.assertEqual(
            self._call(
                "POST",
                "/api/b2b/b2h/welfare-events",
                headers=hosp_hdrs,
                json={
                    "hospital_id": "h_zhongshan",
                    "event_type": "FREE_CLINIC",
                    "title": "越权登记测试",
                    "event_date": "2026-12-20",
                },
            ).status_code,
            403,
        )

        # HQ creates Shanghai welfare event; hosp_pumch must not see it
        evt_sh = self._call(
            "POST",
            "/api/b2b/b2h/welfare-events",
            headers=hq_hdrs,
            json={
                "hospital_id": "h_zhongshan",
                "event_type": "SCHOOL_LECTURE",
                "title": "上海健康科普进高校",
                "event_date": "2026-12-21",
                "participants": 200,
                "leads_converted": 15,
            },
        )
        self.assertEqual(evt_sh.status_code, 200)

        hosp_events = self._call("GET", "/api/b2b/b2h/projects", headers=hosp_hdrs).json()["welfare_events"]
        self.assertFalse(any(e["id"] == evt_sh.json()["event_id"] for e in hosp_events))
        self.assertEqual(self._call("GET", "/api/cases", headers=hosp_hdrs).status_code, 403)
        self.assertEqual(self._call("GET", "/api/workorders", headers=hosp_hdrs).status_code, 403)

    def test_05_overseas_scrm_consent_gate_and_conversion(self):
        adv_hdrs = self._login("overseas_adv")

        # i18n bundles + fallback
        for loc, expected_loc in [("zh-CN", "zh-CN"), ("zh-TW", "zh-TW"), ("en", "en"), ("fr", "zh-CN")]:
            r_i18n = self._call("GET", f"/api/crossborder/i18n/{loc}")
            self.assertEqual(r_i18n.status_code, 200)
            self.assertEqual(r_i18n.json()["locale"], expected_loc)

        # Create lead -> list -> blocked convert -> sign consent -> convert -> duplicate 409
        new_lead = self._call(
            "POST",
            "/api/crossborder/leads",
            headers=adv_hdrs,
            json={
                "source_channel": "INSTAGRAM",
                "locale": "en",
                "timezone": "America/Los_Angeles",
                "client_alias": "Ms. Emily Wong",
                "intent_summary": "Breast oncology MDT & bilingual escort in Shanghai",
            },
        )
        self.assertEqual(new_lead.status_code, 201)
        lead_id = new_lead.json()["lead_id"]

        leads_list = self._call("GET", "/api/crossborder/leads", headers=adv_hdrs)
        self.assertEqual(leads_list.status_code, 200)
        self.assertTrue(any(l["id"] == lead_id for l in leads_list.json()["items"]))

        self.assertEqual(
            self._call("POST", f"/api/crossborder/leads/{lead_id}/convert", headers=adv_hdrs, json={}).status_code,
            403,
        )

        signed = self._call(
            "POST",
            f"/api/crossborder/leads/{lead_id}/sign-consent",
            headers=adv_hdrs,
            json={"signer_name": "Ms. Emily Wong"},
        )
        self.assertEqual(signed.status_code, 200)
        self.assertTrue(signed.json()["consent_signed"])

        converted = self._call(
            "POST",
            f"/api/crossborder/leads/{lead_id}/convert",
            headers=adv_hdrs,
            json={"hospital_id": "h_zhongshan"},
        )
        self.assertEqual(converted.status_code, 200, converted.text)
        self.assertEqual(converted.json()["executor_tenant_id"], "t_sh")

        # Duplicate conversion blocked
        self.assertEqual(
            self._call("POST", f"/api/crossborder/leads/{lead_id}/convert", headers=adv_hdrs, json={}).status_code,
            409,
        )

        # Overseas advisor can see their own converted case & workorder
        adv_cases = [c["id"] for c in self._call("GET", "/api/cases", headers=adv_hdrs).json()["items"]]
        self.assertIn(converted.json()["domestic_case_id"], adv_cases)
        adv_wos = [w["id"] for w in self._call("GET", "/api/workorders", headers=adv_hdrs).json()["items"]]
        self.assertIn(converted.json()["work_order_id"], adv_wos)

    def test_06_hq_control_audit_chain_and_100pct_coverage(self):
        hq_hdrs = self._login("hq_admin")
        hz_hdrs = self._login("partner_hz")
        owner_hdrs = self._login("owner_bj")

        # 1. Global HQ dashboard overview matches accumulated state
        ov = self._call("GET", "/api/dashboard/overview", headers=hq_hdrs)
        self.assertEqual(ov.status_code, 200)
        obody = ov.json()
        self.assertEqual(obody["scope"], "GLOBAL")
        self.assertTrue(obody["audit_chain_valid"])
        self.assertGreaterEqual(obody["total_cases"], 4)
        self.assertGreaterEqual(obody["total_work_orders"], 5)
        self.assertGreaterEqual(obody["active_followups"], 2)
        self.assertGreaterEqual(obody["overseas_leads"], 2)
        self.assertGreaterEqual(obody["audit_entries"], 25)

        # 2. ISO9001 audit log export & tenant filtering
        hq_audit = self._call("GET", "/api/workorders/audit-logs?limit=200", headers=hq_hdrs)
        self.assertEqual(hq_audit.status_code, 200)
        self.assertTrue(hq_audit.json()["chain_integrity"]["valid"])

        hz_audit = self._call("GET", "/api/workorders/audit-logs?limit=50", headers=hz_hdrs)
        self.assertEqual(hz_audit.status_code, 200)
        self.assertTrue(hz_audit.json()["chain_integrity"]["valid"])
        self.assertTrue(all(item["tenant_id"] == "t_partner_hz" for item in hz_audit.json()["items"]))

        bj_audit = self._call("GET", "/api/workorders/audit-logs?limit=50", headers=owner_hdrs)
        self.assertEqual(bj_audit.status_code, 200)
        self.assertTrue(all(item["tenant_id"] == "t_bj" for item in bj_audit.json()["items"]))

        # 3. Database immutability trigger verification
        with get_conn(system=True) as conn:
            with self.assertRaises(DatabaseError):
                conn.execute("UPDATE audit_logs SET action = 'FORGED' WHERE seq_id = 1")
            with self.assertRaises(DatabaseError):
                conn.execute("DELETE FROM audit_logs WHERE seq_id = 1")

        # 4. Assert 100% coverage of all 35 FastAPI routes, all 8 RBAC roles, and all 12 accounts
        expected_routes = {
            (m, r.path)
            for r in app.routes
            if isinstance(r, APIRoute)
            for m in r.methods
        }
        missing_routes = expected_routes - self.hit_routes
        self.assertEqual(missing_routes, set(), f"Uncovered routes: {missing_routes}")
        self.assertEqual(len(self.tested_accounts), 12)
        self.assertEqual(
            self.tested_roles,
            {
                "HQ_ADMIN",
                "PRIMARY_OWNER",
                "ESCORT",
                "PARTNER_ADMIN",
                "B2B_HR",
                "HOSPITAL_ADMIN",
                "OVERSEAS_ADVISOR",
                "PATIENT",
            },
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
