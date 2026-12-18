let authToken = null;
let currentUser = null;
let lastVoiceStructured = null;

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (authToken) headers["Authorization"] = `Bearer ${authToken}`;
  const res = await fetch(path, { ...options, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw { status: res.status, data };
  }
  return data;
}

function showJson(elId, obj) {
  const el = document.getElementById(elId);
  if (el) el.textContent = JSON.stringify(obj, null, 2);
}

function toggleElderMode() {
  document.body.classList.toggle("elder-mode");
}

function switchTab(tabKey, btn) {
  document.querySelectorAll(".tab-panel").forEach((el) => el.classList.add("hidden"));
  document.querySelectorAll("nav.tabs button").forEach((b) => b.classList.remove("active"));
  document.getElementById(`tab-${tabKey}`).classList.remove("hidden");
  btn.classList.add("active");
}

async function initBootstrap() {
  try {
    const h = await api("/health");
    const badge = document.getElementById("healthBadge");
    badge.textContent = `服务正常 v${h.version}`;
    badge.classList.add("badge-ok");
  } catch (_) {
    document.getElementById("healthBadge").textContent = "服务异常";
  }

  try {
    const acc = await api("/api/auth/demo-accounts");
    const sel = document.getElementById("quickAccountSelect");
    sel.innerHTML = "";
    (acc.accounts || []).forEach((a) => {
      const opt = document.createElement("option");
      opt.value = a.username;
      opt.textContent = `[${a.role}] ${a.display_name} (${a.city})`;
      sel.appendChild(opt);
    });
    sel.value = "patient_family";
  } catch (_) {}

  try {
    const hosps = await api("/api/auth/hospitals");
    const hsel = document.getElementById("caseHospitalId");
    hsel.innerHTML = "";
    (hosps.items || []).forEach((h) => {
      const opt = document.createElement("option");
      opt.value = h.id;
      opt.textContent = `${h.name}（${h.city} · 约${h.avg_wait_min}分）`;
      hsel.appendChild(opt);
    });
  } catch (_) {}
}

async function quickLogin() {
  const username = document.getElementById("quickAccountSelect").value;
  try {
    const res = await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password: "Demo@2026" }),
    });
    authToken = res.access_token;
    currentUser = res.user;
    document.getElementById("currentUserBadge").textContent =
      `${currentUser.display_name} ｜ ${currentUser.role} ｜ ${currentUser.tenant_name}`;
    await loadMyWallets();
  } catch (err) {
    alert("登录失败: " + JSON.stringify(err));
  }
}

async function verifyMe() {
  try {
    const me = await api("/api/auth/me");
    alert(`JWT 身份验证有效：\n用户：${me.display_name}\n角色：${me.role}\n租户：${me.tenant_id} (${me.tenant_type})`);
  } catch (e) {
    alert("JWT 校验失败: " + JSON.stringify(e));
  }
}

async function loadI18n() {
  const locale = document.getElementById("i18nLocale").value;
  const res = await api(`/api/crossborder/i18n/${locale}`);
  document.getElementById("i18nBanner").textContent = `${res.strings.brand} — ${res.strings.hero_title}`;
}

async function runTriage() {
  try {
    const symptoms = document.getElementById("triageSymptoms").value;
    const res = await api("/api/cases/triage", { method: "POST", body: JSON.stringify({ symptoms }) });
    showJson("triageOut", res);
  } catch (e) { showJson("triageOut", e); }
}

async function loadMyWallets() {
  try {
    const res = await api("/api/b2b/wallets");
    const sel = document.getElementById("caseWalletId");
    sel.innerHTML = '<option value="">不使用权益卡（常规订单）</option>';
    (res.items || []).forEach((w) => {
      const opt = document.createElement("option");
      opt.value = w.id;
      opt.textContent = `${w.program_name}（剩余 ${w.total_quota - w.used_quota}/${w.total_quota}）`;
      sel.appendChild(opt);
    });
    showJson("caseCreateOut", { wallets: res.items });
  } catch (e) { showJson("caseCreateOut", e); }
}

async function createCase() {
  try {
    const walletId = document.getElementById("caseWalletId").value || null;
    const payload = {
      patient_name: document.getElementById("casePatientName").value,
      patient_phone: document.getElementById("casePatientPhone").value,
      patient_id_card: "110101195508121234",
      hospital_id: document.getElementById("caseHospitalId").value,
      department: document.getElementById("caseDept").value,
      scheduled_at: "2026-12-22T09:00:00+08:00",
      entitlement_wallet_id: walletId,
    };
    const res = await api("/api/cases", { method: "POST", body: JSON.stringify(payload) });
    showJson("caseCreateOut", res);
    if (res.case_id) document.getElementById("caseDetailId").value = res.case_id;
    if (res.family_watch_token) {
      document.getElementById("watchTokenInput").value = res.family_watch_token;
      loadFamilyWatch();
    }
  } catch (e) { showJson("caseCreateOut", e); }
}

async function loadMyCases() {
  try { showJson("myCasesOut", await api("/api/cases")); }
  catch (e) { showJson("myCasesOut", e); }
}

async function loadCaseDetail() {
  const caseId = document.getElementById("caseDetailId").value.trim();
  try { showJson("myCasesOut", await api(`/api/cases/${caseId}`)); }
  catch (e) { showJson("myCasesOut", e); }
}

async function loadFamilyWatch() {
  const token = document.getElementById("watchTokenInput").value.trim();
  try { showJson("watchOut", await api(`/api/cases/watch/${token}`)); }
  catch (e) { showJson("watchOut", e); }
}

async function loadWorkOrders() {
  try { showJson("checkinOut", await api("/api/workorders")); }
  catch (e) { showJson("checkinOut", e); }
}

async function submitCheckin(lat, lng) {
  const woId = document.getElementById("escortWoId").value.trim();
  const node_code = document.getElementById("escortNodeCode").value;
  try {
    const res = await api(`/api/workorders/${woId}/checkins`, {
      method: "POST",
      body: JSON.stringify({ node_code, latitude: lat, longitude: lng, note: "前端演示LBS打卡" }),
    });
    showJson("checkinOut", res);
  } catch (e) { showJson("checkinOut", e); }
}

async function loadPatientBrief() {
  const woId = document.getElementById("escortWoId").value.trim();
  try { showJson("escortOut", await api(`/api/workorders/${woId}/patient-brief`)); }
  catch (e) { showJson("escortOut", e); }
}

async function runVoiceSummary() {
  const transcript = document.getElementById("voiceTranscript").value;
  try {
    const res = await api("/api/crossborder/ai/voice-summary", {
      method: "POST",
      body: JSON.stringify({ transcript }),
    });
    lastVoiceStructured = res;
    showJson("escortOut", res);
  } catch (e) { showJson("escortOut", e); }
}

async function submitConsultationNote() {
  const woId = document.getElementById("escortWoId").value.trim();
  const notePayload = lastVoiceStructured
    ? {
        chief_complaint: lastVoiceStructured.chief_complaint,
        doctor_advice: lastVoiceStructured.doctor_advice,
        medication_plan: lastVoiceStructured.medication_plan,
        next_visit_days: lastVoiceStructured.suggested_next_visit_days,
      }
    : {
        chief_complaint: "高血压复诊",
        doctor_advice: document.getElementById("voiceTranscript").value,
        medication_plan: "遵医嘱规律用药",
        next_visit_days: 14,
      };
  try {
    const res = await api(`/api/workorders/${woId}/consultation-notes`, {
      method: "POST",
      body: JSON.stringify(notePayload),
    });
    showJson("escortOut", res);
  } catch (e) { showJson("escortOut", e); }
}

async function closeWorkOrder() {
  const woId = document.getElementById("escortWoId").value.trim();
  try {
    const res = await api(`/api/workorders/${woId}/close`, {
      method: "POST",
      body: JSON.stringify({ wait_minutes: 18, service_units: 1.0 }),
    });
    showJson("escortOut", res);
  } catch (e) { showJson("escortOut", e); }
}

async function runOcrReport() {
  const raw_report_text = document.getElementById("ocrInputText").value;
  try {
    const res = await api("/api/crossborder/ai/ocr-report", {
      method: "POST",
      body: JSON.stringify({ raw_report_text }),
    });
    showJson("ocrOut", res);
  } catch (e) { showJson("ocrOut", e); }
}

async function loadB2BReport() {
  try { showJson("b2bOut", await api("/api/b2b/org-report")); }
  catch (e) { showJson("b2bOut", e); }
}

async function loadB2BWallets() {
  try { showJson("b2bOut", await api("/api/b2b/wallets")); }
  catch (e) { showJson("b2bOut", e); }
}

async function testB2BPhiBlock() {
  try { showJson("b2bOut", await api("/api/cases")); }
  catch (e) { showJson("b2bOut", { expected_zero_phi_block: true, ...e }); }
}

async function loadB2HProjects() {
  try { showJson("b2hOut", await api("/api/b2b/b2h/projects")); }
  catch (e) { showJson("b2hOut", e); }
}

async function advanceB2HStage() {
  const next_stage = document.getElementById("b2hStage").value;
  const monthly_cases = parseInt(document.getElementById("b2hCases").value || "200", 10);
  try {
    const projectId = document.getElementById("b2hProjectId").value.trim();
    const res = await api(`/api/b2b/b2h/projects/${projectId}/advance`, {
      method: "POST",
      body: JSON.stringify({ next_stage, monthly_cases, satisfaction: 99.6 }),
    });
    showJson("b2hOut", res);
  } catch (e) { showJson("b2hOut", e); }
}

async function createWelfareEvent() {
  try {
    const res = await api("/api/b2b/b2h/welfare-events", {
      method: "POST",
      body: JSON.stringify({
        hospital_id: "h_pumch",
        event_type: document.getElementById("welfareType").value,
        title: document.getElementById("welfareTitle").value,
        event_date: "2026-12-22",
        participants: 220,
        leads_converted: 19,
      }),
    });
    showJson("b2hOut", res);
  } catch (e) { showJson("b2hOut", e); }
}

async function loadPartnerEscorts() {
  try { showJson("partnerEscortsOut", await api("/api/partners/escorts")); }
  catch (e) { showJson("partnerEscortsOut", e); }
}

async function certifyEscort() {
  const escortId = document.getElementById("certEscortId").value.trim();
  try {
    const res = await api(`/api/partners/escorts/${escortId}/certify`, {
      method: "POST",
      body: JSON.stringify({ lms_cert_no: `LMS-CERT-${Date.now().toString().slice(-4)}` }),
    });
    showJson("partnerEscortsOut", res);
  } catch (e) { showJson("partnerEscortsOut", e); }
}

async function dispatchWorkOrder() {
  const woId = document.getElementById("dispatchWoId").value.trim();
  const escort_user_id = document.getElementById("dispatchEscortId").value.trim();
  try {
    const res = await api(`/api/workorders/${woId}/dispatch`, {
      method: "POST",
      body: JSON.stringify({ escort_user_id }),
    });
    showJson("partnerEscortsOut", res);
  } catch (e) { showJson("partnerEscortsOut", e); }
}

async function loadSettlements() {
  try { showJson("settlementOut", await api("/api/partners/settlements")); }
  catch (e) { showJson("settlementOut", e); }
}

async function loadOverseasLeads() {
  try { showJson("overseasOut", await api("/api/crossborder/leads")); }
  catch (e) { showJson("overseasOut", e); }
}

async function createOverseasLead() {
  try {
    const res = await api("/api/crossborder/leads", {
      method: "POST",
      body: JSON.stringify({
        source_channel: document.getElementById("ovChannel").value,
        locale: "en",
        timezone: "Asia/Singapore",
        client_alias: document.getElementById("ovAlias").value,
        intent_summary: document.getElementById("ovIntent").value,
      }),
    });
    if (res.lead_id) document.getElementById("ovLeadId").value = res.lead_id;
    showJson("overseasOut", res);
  } catch (e) { showJson("overseasOut", e); }
}

async function convertOverseasLead() {
  const leadId = document.getElementById("ovLeadId").value.trim();
  try {
    showJson("overseasOut", await api(`/api/crossborder/leads/${leadId}/convert`, { method: "POST", body: JSON.stringify({}) }));
  } catch (e) { showJson("overseasOut", e); }
}

async function signAndConvertLead() {
  const leadId = document.getElementById("ovLeadId").value.trim();
  try {
    const signed = await api(`/api/crossborder/leads/${leadId}/sign-consent`, {
      method: "POST",
      body: JSON.stringify({ signer_name: "International Client" }),
    });
    const converted = await api(`/api/crossborder/leads/${leadId}/convert`, {
      method: "POST",
      body: JSON.stringify({}),
    });
    showJson("overseasOut", { signed, converted });
  } catch (e) { showJson("overseasOut", e); }
}

async function loadHqOverview() {
  try {
    const res = await api("/api/dashboard/overview");
    document.getElementById("kpiCases").textContent = res.total_cases;
    document.getElementById("kpiOrders").textContent = res.total_work_orders;
    document.getElementById("kpiWait").textContent = res.avg_wait_minutes;
    document.getElementById("kpiAudit").textContent = res.audit_chain_valid ? `PASS (${res.audit_entries})` : "BROKEN";
    showJson("hqOut", res);
  } catch (e) { showJson("hqOut", e); }
}

async function dispatchCrossCity() {
  try {
    const res = await api("/api/partners/referrals", {
      method: "POST",
      body: JSON.stringify({
        case_id: "case_001",
        target_hospital_id: "h_zju1",
        target_partner_tenant_id: "t_partner_hz",
        scheduled_at: "2026-12-26T10:00:00+08:00",
      }),
    });
    if (res.child_work_order_id) document.getElementById("dispatchWoId").value = res.child_work_order_id;
    showJson("hqOut", res);
  } catch (e) { showJson("hqOut", e); }
}

async function loadAuditLogs() {
  try { showJson("hqOut", await api("/api/workorders/audit-logs?limit=20")); }
  catch (e) { showJson("hqOut", e); }
}

window.addEventListener("DOMContentLoaded", async () => {
  await initBootstrap();
  await quickLogin();
  await loadI18n();
  await loadFamilyWatch();
});
