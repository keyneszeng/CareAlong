<template>
  <view class="page" :class="{ 'elder-mode': elderMode }">
    <view class="card profile-banner">
      <view class="user-name">{{ currentUser?.display_name || '未登录用户' }}</view>
      <view class="user-meta">所属组织：{{ currentUser?.tenant_name || '-' }} ｜ 城市：{{ currentUser?.city || '-' }}</view>
    </view>

    <!-- 统一权益钱包 -->
    <view class="card">
      <view class="section-title">我的统一权益钱包</view>
      <view v-if="!wallets.length" class="empty">暂无绑定权益卡</view>
      <view v-for="w in wallets" :key="w.id" class="wallet-card">
        <view class="wallet-name">{{ w.program_name }}</view>
        <view class="wallet-meta">
          剩余 {{ w.total_quota - w.used_quota }} 次 / 共 {{ w.total_quota }} 次 ｜ 有效期至 {{ w.expires_at }}
        </view>
        <view class="bar-bg">
          <view class="bar-fill" :style="{ width: Math.round((w.used_quota / w.total_quota) * 100) + '%' }"></view>
        </view>
      </view>
    </view>

    <!-- 我的全病程个案 -->
    <view class="card">
      <view class="section-title">我的就医服务个案</view>
      <view v-if="!cases.length" class="empty">暂无历史就医个案</view>
      <view v-for="c in cases" :key="c.id" class="case-row" @click="inspectCase(c.id)">
        <view class="case-top">
          <text class="case-hosp">{{ c.hospital_name }} · {{ c.department }}</text>
          <text class="case-st">{{ c.status }}</text>
        </view>
        <view class="case-sub">主责管家：{{ c.primary_owner_name }} ｜ 手机：{{ c.phone_masked }}</view>
      </view>
    </view>

    <!-- 解密后的个人病历档案摘要 -->
    <view v-if="detail" class="card detail-card">
      <view class="section-title">个案加密档案（仅本人可见）</view>
      <view class="meta">就诊人：{{ detail.patient_pii.full_name }}（{{ detail.patient_pii.phone_masked }}）</view>
      <view class="meta">专病标签：{{ detail.patient_phi.specialty_tag }}</view>
      <view class="meta">过敏史：{{ detail.patient_phi.allergy }}</view>
      <view class="meta">病史摘要：{{ detail.patient_phi.history }}</view>
    </view>
  </view>
</template>

<script setup>
import { ref } from 'vue';
import { onShow } from '@dcloudio/uni-app';
import { currentUser, elderMode } from '../../utils/auth';
import { request } from '../../utils/request';

const wallets = ref([]);
const cases = ref([]);
const detail = ref(null);

async function loadData() {
  try {
    const [wRes, cRes] = await Promise.all([
      request({ url: '/api/b2b/wallets' }),
      request({ url: '/api/cases' }),
    ]);
    wallets.value = wRes.items || [];
    cases.value = cRes.items || [];
  } catch (_) {}
}

async function inspectCase(caseId) {
  detail.value = await request({ url: `/api/cases/${caseId}` });
}

onShow(() => {
  loadData();
});
</script>

<style scoped>
.page { padding: 24rpx; }
.profile-banner { background: linear-gradient(135deg, #0b4f6c 0%, #0ea5a4 100%); color: #ffffff; }
.user-name { font-size: 34rpx; font-weight: 800; }
.user-meta { font-size: 24rpx; opacity: 0.9; margin-top: 8rpx; }
.section-title { font-size: 30rpx; font-weight: 700; color: #0b4f6c; margin-bottom: 16rpx; }
.wallet-card {
  background: #f8fafc;
  border: 1rpx solid #cbd5e1;
  border-radius: 16rpx;
  padding: 20rpx;
  margin-bottom: 16rpx;
}
.wallet-name { font-weight: 700; color: #0f172a; font-size: 28rpx; }
.wallet-meta { font-size: 23rpx; color: #475569; margin: 8rpx 0 12rpx; }
.bar-bg { height: 12rpx; background: #e2e8f0; border-radius: 999rpx; overflow: hidden; }
.bar-fill { height: 100%; background: linear-gradient(90deg, #0b4f6c, #0ea5a4); }
.case-row { padding: 18rpx 0; border-bottom: 1rpx solid #f1f5f9; }
.case-row:last-child { border-bottom: none; }
.case-top { display: flex; justify-content: space-between; align-items: center; }
.case-hosp { font-weight: 700; color: #0f172a; }
.case-st { font-size: 22rpx; color: #0b4f6c; background: #e0f2fe; padding: 4rpx 14rpx; border-radius: 999rpx; }
.case-sub { font-size: 24rpx; color: #64748b; margin-top: 6rpx; }
.detail-card { background: #f0fdfa; border-color: #99f6e4; }
.meta { font-size: 25rpx; color: #1e293b; margin-top: 8rpx; }
.empty { color: #94a3b8; font-size: 26rpx; padding: 12rpx 0; }
</style>
