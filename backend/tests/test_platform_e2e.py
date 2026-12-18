"""Comprehensive End-to-End Automated Test Suite for the Medical Escort Platform.
Covers all 5 delivery phases and critical security/compliance invariants:
- Precision triage disclaimer & PII/PHI AES-256-GCM encryption separation
- Family proxy ordering, atomic entitlement redemption & remote family watch
- LMS certification dispatch gate
- LBS Haversine geofence anti-cheat & SOP chronological sequence
- Dynamic ABAC PHI/virtual-phone auto-revocation upon work order close
- Dual-Owner cross-city referral (Primary_Owner never transferred)
- Multi-tenant hard isolation (Partner A cannot access Partner B)
- Zero-PHI B2B Portal enforcement
- Cross-border data consent gate
- ISO9001 append-only hash-chained audit log immutability
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from fastapi.testclient import TestClient
from sqlalchemy.exc import DatabaseError

from app.core.database import dispose_engine, get_conn, init_db, set_database_path
from app.main import app


class TestMedicalEscortPlatformE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp_dir = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmp_dir.name, "test_escort.db")
        set_database_path(cls.db_path)
        init_db(seed=True)
        cls.client = TestClient(app)

    @classmethod
    def tearDownClass(cls):
        dispose_engine()
        cls.tmp_dir.cleanup()

    def _login(self, username: str) -> dict:
        resp = self.client.post("/api/auth/login", json={"username": username, "password": "Demo@2026"})
        self.assertEqual(resp.status_code, 200, resp.text)
        token = resp.json()["access_token"]
        return {"Authorization": f"Bearer {token}"}

    def test_01_precision_triage_with_disclaimer(self):
        resp = self.client.post("/api/cases/triage", json={"symptoms": "高血压伴偶发胸闷心悸", "city": "北京"})
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["recommended_department"], "心内科")
        self.assertIn("免责声明", body["compliance_disclaimer"])

    def test_02_pii_phi_aes256_encryption_and_table_separation(self):
        headers = self._login("patient_vip")
        resp = self.client.post(
            "/api/cases",
            headers=headers,
            json={
                "patient_name": "王老先生",
                "patient_phone": "13900009999",
                "patient_id_card": "310101195001018888",
                "specialty_tag": "肿瘤专病",
                "allergy_info": "头孢过敏",
                "medical_history": "肺结节术后复查",
                "hospital_id": "h_zhongshan",
                "department": "肿瘤内科",
                "service_type": "B2B_GREEN",
                "scheduled_at": "2026-12-25T09:30:00+08:00",
                "entitlement_wallet_id": "wal_vip_001",
            },
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        data = resp.json()
        self.assertTrue(data["entitlement_redeemed"])

        # Verify raw DB stores ciphertext (not plaintext) in separated PII/PHI tables
        with get_conn(system=True) as conn:
            case = conn.execute("SELECT patient_id FROM service_cases WHERE id = :cid", {"cid": data["case_id"]}).fetchone()
            pii = conn.execute("SELECT * FROM patient_pii WHERE patient_id = :pid", {"pid": case["patient_id"]}).fetchone()
            phi = conn.execute("SELECT * FROM patient_phi WHERE patient_id = :pid", {"pid": case["patient_id"]}).fetchone()
            self.assertNotIn("王老先生", pii["full_name_enc"])
            self.assertNotIn("13900009999", pii["phone_enc"])
            self.assertNotIn("头孢过敏", phi["allergy_enc"])

        # Verify remote family watch link works without leaking raw ID card
        watch = self.client.get(f"/api/cases/watch/{data['family_watch_token']}")
        self.assertEqual(watch.status_code, 200)
        self.assertNotIn("310101195001018888", watch.text)

    def test_03_lms_certification_gate_and_dual_owner_referral(self):
        hq_headers = self._login("hq_admin")
        # Dispatch cross-city referral from Beijing case_001 to Hangzhou Partner
        ref = self.client.post(
            "/api/partners/referrals",
            headers=hq_headers,
            json={
                "case_id": "case_001",
                "target_hospital_id": "h_zju1",
                "target_partner_tenant_id": "t_partner_hz",
                "scheduled_at": "2026-12-27T08:30:00+08:00",
            },
        )
        self.assertEqual(ref.status_code, 201, ref.text)
        ref_data = ref.json()
        self.assertEqual(ref_data["permanent_primary_owner_id"], "u_owner_bj")
        child_wo = ref_data["child_work_order_id"]

        # Uncertified escort must be blocked by LMS gate
        hz_headers = self._login("partner_hz")
        blocked = self.client.post(
            f"/api/workorders/{child_wo}/dispatch",
            headers=hz_headers,
            json={"escort_user_id": "u_escort_uncert"},
        )
        self.assertEqual(blocked.status_code, 403)
        self.assertIn("LMS", blocked.json()["detail"])

        # Certified Hangzhou escort succeeds
        ok = self.client.post(
            f"/api/workorders/{child_wo}/dispatch",
            headers=hz_headers,
            json={"escort_user_id": "u_escort_hz"},
        )
        self.assertEqual(ok.status_code, 200, ok.text)
        self.assertTrue(ok.json()["phi_access_active"])
        self.assertTrue(ok.json()["virtual_phone"].startswith("95013-"))

        # Multi-tenant isolation: Nanjing partner CANNOT dispatch or access Hangzhou's work order
        nj_headers = self._login("partner_nj")
        cross_tenant = self.client.get(f"/api/workorders/{child_wo}/patient-brief", headers=nj_headers)
        self.assertEqual(cross_tenant.status_code, 403)

    def test_04_lbs_geofence_anti_cheat_abac_revocation_and_t3_settlement(self):
        escort_headers = self._login("escort_bj")

        # 1. Outside 500m geofence must be blocked
        far_checkin = self.client.post(
            "/api/workorders/wo_001/checkins",
            headers=escort_headers,
            json={"node_code": "REGISTERED", "latitude": 39.9800, "longitude": 116.4168, "note": "异地测试"},
        )
        self.assertEqual(far_checkin.status_code, 400)
        self.assertIn("LBS", far_checkin.json()["detail"])

        # 2. Inside 500m geofence succeeds
        near_checkin = self.client.post(
            "/api/workorders/wo_001/checkins",
            headers=escort_headers,
            json={"node_code": "REGISTERED", "latitude": 39.9126, "longitude": 116.4168, "note": "完成取号"},
        )
        self.assertEqual(near_checkin.status_code, 200, near_checkin.text)
        self.assertTrue(near_checkin.json()["verified"])

        # 3. Dynamic ABAC allows PHI brief while IN_PROGRESS
        brief_ok = self.client.get("/api/workorders/wo_001/patient-brief", headers=escort_headers)
        self.assertEqual(brief_ok.status_code, 200)
        self.assertTrue(brief_ok.json()["abac_window_active"])

        # 4. Submit structured consultation note -> auto-generates Primary_Owner follow-up
        note = self.client.post(
            "/api/workorders/wo_001/consultation-notes",
            headers=escort_headers,
            json={
                "chief_complaint": "高血压复查",
                "doctor_advice": "继续规律服药，14天后复查心电图",
                "medication_plan": "阿托伐他汀20mg每日一次",
                "next_visit_days": 14,
            },
        )
        self.assertEqual(note.status_code, 200, note.text)
        self.assertEqual(note.json()["followup_primary_owner_id"], "u_owner_bj")

        # 5. Close work order -> immediately revokes ABAC PHI access & creates T+3 ledger
        closed = self.client.post(
            "/api/workorders/wo_001/close",
            headers=escort_headers,
            json={"wait_minutes": 18, "service_units": 1.0},
        )
        self.assertEqual(closed.status_code, 200, closed.text)
        self.assertFalse(closed.json()["phi_access_active"])
        self.assertEqual(closed.json()["settlement_status"], "LOCKED_T_PLUS_3")

        # 6. Post-close PHI access MUST be blocked (403)
        brief_revoked = self.client.get("/api/workorders/wo_001/patient-brief", headers=escort_headers)
        self.assertEqual(brief_revoked.status_code, 403)
        self.assertIn("ABAC", brief_revoked.json()["detail"])

    def test_05_b2b_zero_phi_compliance_and_b2h_residency(self):
        b2b_headers = self._login("b2b_ins")
        # B2B HR must be blocked from individual cases
        blocked_cases = self.client.get("/api/cases", headers=b2b_headers)
        self.assertEqual(blocked_cases.status_code, 403)

        # B2B HR can access Zero-PHI org report
        report = self.client.get("/api/b2b/org-report", headers=b2b_headers)
        self.assertEqual(report.status_code, 200, report.text)
        body = report.json()
        self.assertTrue(body["zero_phi_compliance"])
        self.assertNotIn("history", str(body))
        self.assertNotIn("allergy", str(body))

        # Hospital admin can view B2H residency projects
        hosp_headers = self._login("hosp_pumch")
        b2h = self.client.get("/api/b2b/b2h/projects", headers=hosp_headers)
        self.assertEqual(b2h.status_code, 200)
        self.assertGreaterEqual(len(b2h.json()["residency_projects"]), 1)

    def test_06_cross_border_consent_gate_and_ai_helpers(self):
        adv_headers = self._login("overseas_adv")
        # Unsigned lead MUST be blocked from domestic conversion
        blocked = self.client.post("/api/crossborder/leads/lead_intl_001/convert", headers=adv_headers, json={})
        self.assertEqual(blocked.status_code, 403)
        self.assertIn("跨境医疗数据授权书", blocked.json()["detail"])

        # Sign consent -> then convert succeeds
        signed = self.client.post(
            "/api/crossborder/leads/lead_intl_001/sign-consent",
            headers=adv_headers,
            json={"signer_name": "Mr. David Tan"},
        )
        self.assertEqual(signed.status_code, 200)
        converted = self.client.post("/api/crossborder/leads/lead_intl_001/convert", headers=adv_headers, json={})
        self.assertEqual(converted.status_code, 200, converted.text)
        self.assertTrue(converted.json()["domestic_case_id"].startswith("case_cb_"))

        # AI voice summary & OCR (authenticated)
        vs = self.client.post(
            "/api/crossborder/ai/voice-summary",
            headers=adv_headers,
            json={"transcript": "医生要求每日口服二甲双胍500mg，30天后复查糖化血红蛋白。"},
        )
        self.assertEqual(vs.status_code, 200)
        self.assertEqual(vs.json()["suggested_next_visit_days"], 30)

        ocr = self.client.post(
            "/api/crossborder/ai/ocr-report",
            headers=adv_headers,
            json={"raw_report_text": "检验结果：空腹血糖 7.2 mmol/L，LDL-C 3.8 mmol/L，收缩压 132 mmHg"},
        )
        self.assertEqual(ocr.status_code, 200)
        self.assertGreaterEqual(len(ocr.json()["extracted_indicators"]), 2)

    def test_07_iso9001_audit_immutability_and_hash_chain_integrity(self):
        hq_headers = self._login("hq_admin")
        audit_resp = self.client.get("/api/workorders/audit-logs", headers=hq_headers)
        self.assertEqual(audit_resp.status_code, 200)
        self.assertTrue(audit_resp.json()["chain_integrity"]["valid"])
        self.assertGreaterEqual(audit_resp.json()["chain_integrity"]["total_entries"], 5)

        # Direct DB attempt to UPDATE or DELETE audit_logs MUST fail via trigger
        with get_conn(system=True) as conn:
            with self.assertRaises(DatabaseError):
                conn.execute("UPDATE audit_logs SET action = 'TAMPERED' WHERE seq_id = 1")
            with self.assertRaises(DatabaseError):
                conn.execute("DELETE FROM audit_logs WHERE seq_id = 1")


if __name__ == "__main__":
    unittest.main(verbosity=2)
