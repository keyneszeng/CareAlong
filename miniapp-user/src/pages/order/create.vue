<template>
  <view class="page" :class="{ 'elder-mode': elderMode }">
    <view class="card">
      <view class="section-title">就诊人信息（支持子女远程代父母下单）</view>
      <view class="field">
        <text class="lbl">就诊人姓名</text>
        <input v-model="form.patient_name" class="ipt" placeholder="请输入就诊人真实姓名" />
      </view>
      <view class="field">
        <text class="lbl">就诊人手机号（PII AES-256 加密存储）</text>
        <input v-model="form.patient_phone" class="ipt" type="number" placeholder="138XXXXXXXX" />
      </view>
      <view class="field">
        <text class="lbl">就诊人身份证号（独立分表加密）</text>
        <input v-model="form.patient_id_card" class="ipt" placeholder="18位身份证号" />
      </view>
      <view class="field">
        <text class="lbl">既往史 / 过敏史简述（PHI 独立加密）</text>
        <input v-model="form.medical_history" class="ipt" placeholder="如：高血压3年，青霉素过敏" />
      </view>
    </view>

    <view class="card">
      <view class="section-title">就医医院与权益卡抵扣</view>
      <view class="field">
        <text class="lbl">目标公立三甲医院</text>
        <picker :range="hospitalNames" :value="hospitalIndex" @change="onHospitalChange">
          <view class="picker">{{ hospitalNames[hospitalIndex] || '请选择合作医院' }}</view>
        </picker>
      </view>
      <view class="field">
        <text class="lbl">预约科室</text>
        <input v-model="form.department" class="ipt" placeholder="如：心内科" />
      </view>
      <view class="field">
        <text class="lbl">统一权益钱包（专病会籍 / 险企VIP 自动核销）</text>
        <picker :range="walletLabels" :value="walletIndex" @change="onWalletChange">
          <view class="picker">{{ walletLabels[walletIndex] }}</view>
        </picker>
      </view>

      <button class="btn-primary" style="margin-top: 24rpx;" @click="submitOrder">
        提交个案并绑定主责健康管家
      </button>
    </view>

    <view v-if="createdResult" class="card success-card">
      <view class="section-title" style="color: #065f46;">下单成功 · 已绑定唯一主责健康管家</view>
      <view class="meta">个案编号：{{ createdResult.case_id }}</view>
      <view class="meta">主责管家：{{ createdResult.primary_owner_id }}（全病程不断档）</view>
      <view class="meta">家属围观令牌：{{ createdResult.family_watch_token }}</view>
      <button class="btn-outline" style="margin-top: 20rpx;" @click="openWatch">
        立即查看透明履约看板并转发家人
      </button>
    </view>
  </view>
</template>

<script setup>
import { computed, reactive, ref } from 'vue';
import { onShow } from '@dcloudio/uni-app';
import { elderMode } from '../../utils/auth';
import { request } from '../../utils/request';

const hospitals = ref([]);
const hospitalIndex = ref(0);
const wallets = ref([]);
const walletIndex = ref(0);
const createdResult = ref(null);

const form = reactive({
  patient_name: '张建国',
  patient_phone: '13811223344',
  patient_id_card: '110101195508121234',
  medical_history: '高血压3年，规律服药',
  department: '心内科',
  scheduled_at: '2026-12-22T09:00:00+08:00',
});

const hospitalNames = computed(() => hospitals.value.map((h) => `${h.name}（${h.city}）`));
const walletLabels = computed(() => [
  '不使用权益卡（常规服务单）',
  ...wallets.value.map((w) => `${w.program_name}（剩余 ${w.total_quota - w.used_quota}/${w.total_quota}）`),
]);

function onHospitalChange(e) {
  hospitalIndex.value = Number(e.detail.value);
}

function onWalletChange(e) {
  walletIndex.value = Number(e.detail.value);
}

async function loadOptions() {
  try {
    const [hRes, wRes] = await Promise.all([
      request({ url: '/api/auth/hospitals', cacheKey: 'hospitals' }),
      request({ url: '/api/b2b/wallets' }),
    ]);
    hospitals.value = hRes.items || [];
    wallets.value = wRes.items || [];

    const prefill = uni.getStorageSync('prefill_order');
    if (prefill) {
      const idx = hospitals.value.findIndex((h) => h.id === prefill.hospital_id);
      if (idx >= 0) hospitalIndex.value = idx;
      if (prefill.department) form.department = prefill.department;
      uni.removeStorageSync('prefill_order');
    }
  } catch (_) {}
}

async function submitOrder() {
  const hosp = hospitals.value[hospitalIndex.value];
  if (!hosp) {
    uni.showToast({ title: '请先选择目标三甲医院', icon: 'none' });
    return;
  }
  const selectedWallet = walletIndex.value > 0 ? wallets.value[walletIndex.value - 1] : null;
  const res = await request({
    url: '/api/cases',
    method: 'POST',
    data: {
      patient_name: form.patient_name,
      patient_phone: form.patient_phone,
      patient_id_card: form.patient_id_card,
      medical_history: form.medical_history,
      hospital_id: hosp.id,
      department: form.department,
      service_type: selectedWallet ? 'SPECIALTY_FULL' : 'B2C_PRECISION',
      scheduled_at: form.scheduled_at,
      entitlement_wallet_id: selectedWallet ? selectedWallet.id : null,
    },
  });
  createdResult.value = res;
  uni.setStorageSync('active_watch_token', res.family_watch_token);
  uni.showToast({ title: '已建档并绑定主责管家', icon: 'success' });
}

function openWatch() {
  uni.switchTab({ url: '/pages/watch/index' });
}

onShow(() => {
  loadOptions();
});
</script>

<style scoped>
.page { padding: 24rpx; }
.section-title { font-size: 30rpx; font-weight: 700; color: #0b4f6c; margin-bottom: 18rpx; }
.field { margin-bottom: 20rpx; }
.lbl { display: block; font-size: 24rpx; color: #475569; margin-bottom: 8rpx; font-weight: 600; }
.ipt, .picker {
  background: #f8fafc;
  border: 1rpx solid #cbd5e1;
  border-radius: 14rpx;
  padding: 18rpx 20rpx;
  font-size: 28rpx;
}
.success-card { background: #ecfdf5; border-color: #a7f3d0; }
.meta { font-size: 25rpx; color: #065f46; margin-top: 8rpx; }
</style>
