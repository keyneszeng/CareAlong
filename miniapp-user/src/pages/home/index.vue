<template>
  <view class="page" :class="{ 'elder-mode': elderMode }">
    <!-- 顶部渐变玻璃感头图 -->
    <view class="hero">
      <view class="hero-top">
        <view>
          <text class="hero-eyebrow">CareAlong · 公立三甲专业陪诊</text>
          <text class="hero-title">{{ i18n.hero_title }}</text>
        </view>
        <view class="elder-btn" @click="onToggleElder">
          {{ elderMode ? '标准版' : '关怀大字版' }}
        </view>
      </view>

      <!-- 身份快速体验切换（个人家庭 / 险企高客VIP） -->
      <view class="persona-row">
        <view
          class="persona-pill"
          :class="{ active: currentUser?.username === 'patient_family' }"
          @click="switchPersona('patient_family')"
        >
          个人家庭 / 专病会员
        </view>
        <view
          class="persona-pill"
          :class="{ active: currentUser?.username === 'patient_vip' }"
          @click="switchPersona('patient_vip')"
        >
          险企高客 VIP 绿通
        </view>
      </view>
    </view>

    <view class="body">
      <!-- 显著前置合规免责声明 -->
      <view class="disclaimer">
        【就医指引免责声明】本精准分诊仅提供三甲科室匹配与就医流程指引，不构成临床医疗诊断；急危重症请立即拨打 120 或前往急诊科。
      </view>

      <!-- 精准分诊卡片 -->
      <view class="card">
        <view class="card-title">智能精准分诊</view>
        <textarea
          v-model="symptoms"
          class="textarea"
          placeholder="请输入症状或复诊诉求，例如：父亲高血压偶发胸闷想预约三甲心内科"
        />
        <button class="btn-primary" @click="runTriage">匹配三甲科室与候诊标杆</button>

        <view v-if="triageResult" class="triage-res">
          <view class="triage-dept">推荐科室：{{ triageResult.recommended_department }}</view>
          <view class="triage-hosp" v-if="triageResult.recommended_hospital">
            推荐三甲：{{ triageResult.recommended_hospital.name }}（平均候诊约 {{ triageResult.estimated_wait_minutes }} 分钟）
          </view>
          <view class="triage-tip">{{ triageResult.guidance }}</view>
          <button class="btn-outline" style="margin-top: 18rpx;" @click="goOrderWithTriage">
            按此分诊结果立即代下单
          </button>
        </view>
      </view>

      <!-- 合作公立三甲医院目录 -->
      <view class="card">
        <view class="card-title">合作公立三甲驻点医院</view>
        <view v-for="h in hospitals" :key="h.id" class="hosp-item" @click="goOrderHospital(h)">
          <view class="hosp-main">
            <text class="hosp-name">{{ h.name }}</text>
            <text class="hosp-tag">{{ h.city }} · {{ h.tier }}</text>
          </view>
          <view class="hosp-meta">平均看诊等待约 {{ h.avg_wait_min }} 分钟 · 院内驻点 {{ h.residency_step }}</view>
        </view>
      </view>
    </view>
  </view>
</template>

<script setup>
import { onMounted, ref } from 'vue';
import { currentUser, elderMode, loginAccount, toggleElderMode } from '../../utils/auth';
import { request } from '../../utils/request';

const symptoms = ref('父亲高血压伴偶发胸闷心悸，希望预约三甲心内科复查');
const triageResult = ref(null);
const hospitals = ref([]);
const i18n = ref({
  hero_title: '找对医生 · 看上病 · 有人陪 · 管到底',
});

function onToggleElder() {
  toggleElderMode();
}

async function switchPersona(username) {
  await loginAccount(username);
  uni.showToast({ title: username === 'patient_vip' ? '已切换险企VIP视图' : '已切换个人家庭视图', icon: 'none' });
}

async function runTriage() {
  if (!symptoms.value || symptoms.value.trim().length < 2) {
    uni.showToast({ title: '请输入至少2个字的症状描述', icon: 'none' });
    return;
  }
  triageResult.value = await request({
    url: '/api/cases/triage',
    method: 'POST',
    data: { symptoms: symptoms.value.trim(), city: '北京' },
  });
}

function goOrderWithTriage() {
  if (triageResult.value?.recommended_hospital) {
    uni.setStorageSync('prefill_order', {
      hospital_id: triageResult.value.recommended_hospital.id,
      department: triageResult.value.recommended_department,
    });
  }
  uni.switchTab({ url: '/pages/order/create' });
}

function goOrderHospital(h) {
  uni.setStorageSync('prefill_order', { hospital_id: h.id, department: '综合内科' });
  uni.switchTab({ url: '/pages/order/create' });
}

onMounted(async () => {
  try {
    const [hRes, iRes] = await Promise.all([
      request({ url: '/api/auth/hospitals', cacheKey: 'hospitals' }),
      request({ url: '/api/crossborder/i18n/zh-CN', cacheKey: 'i18n_zh' }),
    ]);
    hospitals.value = hRes.items || [];
    if (iRes.strings) i18n.value = iRes.strings;
  } catch (_) {}
});
</script>

<style scoped>
.hero {
  background: linear-gradient(135deg, #082d42 0%, #0b4f6c 60%, #0ea5a4 100%);
  padding: 96rpx 32rpx 42rpx;
  color: #ffffff;
  border-bottom-left-radius: 36rpx;
  border-bottom-right-radius: 36rpx;
}
.hero-top {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 16rpx;
}
.hero-eyebrow {
  display: block;
  font-size: 24rpx;
  color: #99f6e4;
  margin-bottom: 8rpx;
}
.hero-title {
  display: block;
  font-size: 38rpx;
  font-weight: 800;
  line-height: 1.3;
}
.elder-btn {
  background: rgba(255, 255, 255, 0.18);
  border: 1rpx solid rgba(255, 255, 255, 0.35);
  padding: 10rpx 20rpx;
  border-radius: 999rpx;
  font-size: 24rpx;
  white-space: nowrap;
}
.persona-row {
  display: flex;
  gap: 16rpx;
  margin-top: 28rpx;
}
.persona-pill {
  flex: 1;
  text-align: center;
  padding: 14rpx 12rpx;
  border-radius: 16rpx;
  font-size: 25rpx;
  background: rgba(255, 255, 255, 0.12);
  color: #e2e8f0;
}
.persona-pill.active {
  background: #ffffff;
  color: #0b4f6c;
  font-weight: 700;
}
.body {
  padding: 24rpx;
}
.disclaimer {
  background: #fffbeb;
  border: 1rpx solid #fde68a;
  border-left: 8rpx solid #f59e0b;
  color: #92400e;
  border-radius: 16rpx;
  padding: 18rpx 20rpx;
  font-size: 24rpx;
  margin-bottom: 24rpx;
}
.card-title {
  font-size: 32rpx;
  font-weight: 700;
  color: #0b4f6c;
  margin-bottom: 18rpx;
}
.textarea {
  width: 100%;
  min-height: 140rpx;
  background: #f8fafc;
  border: 1rpx solid #cbd5e1;
  border-radius: 16rpx;
  padding: 20rpx;
  box-sizing: border-box;
  margin-bottom: 20rpx;
}
.triage-res {
  margin-top: 22rpx;
  padding: 22rpx;
  border-radius: 18rpx;
  background: #f0fdfa;
  border: 1rpx solid #99f6e4;
}
.triage-dept { font-weight: 700; color: #0b4f6c; font-size: 30rpx; }
.triage-hosp { color: #0f766e; margin-top: 8rpx; font-size: 26rpx; }
.triage-tip { color: #334155; margin-top: 8rpx; font-size: 25rpx; }
.hosp-item {
  padding: 20rpx 0;
  border-bottom: 1rpx solid #f1f5f9;
}
.hosp-item:last-child { border-bottom: none; }
.hosp-main {
  display: flex;
  justify-content: space-between;
  align-items: center;
}
.hosp-name { font-weight: 700; color: #0f172a; font-size: 29rpx; }
.hosp-tag {
  font-size: 22rpx;
  color: #0b4f6c;
  background: #e0f2fe;
  padding: 4rpx 14rpx;
  border-radius: 999rpx;
}
.hosp-meta { color: #64748b; font-size: 24rpx; margin-top: 6rpx; }
</style>
