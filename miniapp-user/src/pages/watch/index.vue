<template>
  <view class="page" :class="{ 'elder-mode': elderMode }">
    <view class="card">
      <view class="row-bar">
        <input v-model="watchToken" class="token-ipt" placeholder="输入家属围观令牌" />
        <button class="refresh-btn" @click="loadWatch">刷新进度</button>
      </view>
      <view v-if="offlineTip" class="offline-tag">{{ offlineTip }}</view>
    </view>

    <view v-if="watchData" class="card">
      <view class="case-head">
        <text class="hosp">{{ watchData.case.hospital_name }}</text>
        <text class="status-pill">{{ watchData.case.status }}</text>
      </view>
      <view class="sub-info">
        科室：{{ watchData.case.department }} ｜ 主责健康管家：{{ watchData.case.primary_owner_name }}
      </view>
      <view class="sla-banner">
        对标个人精准就医标杆：预计看诊等待约 {{ watchData.case.avg_wait_min }} 分钟
      </view>

      <!-- 实时 SOP 打卡时间轴 -->
      <view class="timeline" v-for="wo in watchData.work_orders" :key="wo.id">
        <view class="wo-title">
          执行陪诊师：{{ wo.escort_name || '待指派' }}（状态：{{ wo.status }}）
        </view>
        <view v-for="c in wo.checkins" :key="c.checked_at" class="node-row">
          <view class="dot"></view>
          <view class="node-body">
            <text class="node-code">{{ nodeLabel(c.node_code) }}</text>
            <text class="node-note">{{ c.note || 'LBS 院内电子围栏核验通过' }}（距医院 {{ c.distance_m }}m）</text>
          </view>
        </view>
      </view>

      <!-- 微信原生态一键分享异地家人 -->
      <button class="btn-primary" open-type="share" style="margin-top: 24rpx;">
        转发给异地子女 / 家属实时围观
      </button>
    </view>

    <view v-if="watchData?.followups?.length" class="card">
      <view class="wo-title">诊后专病随访计划</view>
      <view v-for="f in watchData.followups" :key="f.due_date" class="fu-item">
        <text class="fu-date">{{ f.due_date }}（{{ f.status }}）</text>
        <text class="fu-note">{{ f.reminder_note }}</text>
      </view>
    </view>
  </view>
</template>

<script setup>
import { ref } from 'vue';
import { onLoad, onShareAppMessage, onShow } from '@dcloudio/uni-app';
import { elderMode } from '../../utils/auth';
import { request } from '../../utils/request';

const watchToken = ref('watch_demo_2026_001');
const watchData = ref(null);
const offlineTip = ref('');

const NODE_MAP = {
  ARRIVED: '已抵达医院会合',
  REGISTERED: '已完成取号/报到',
  WAITING: '候诊中（关注20分钟标杆）',
  IN_CONSULT: '已陪同进入诊室',
  EXAM: '辅助检查/取药陪同',
  COMPLETED: '本次陪诊服务完成',
};

function nodeLabel(code) {
  return NODE_MAP[code] || code;
}

async function loadWatch() {
  const tok = watchToken.value.trim();
  if (!tok) return;
  const res = await request({
    url: `/api/cases/watch/${tok}`,
    cacheKey: `watch_${tok}`,
  });
  watchData.value = res;
  offlineTip.value = res._offline_cached_at ? `当前为离线缓存凭证（缓存于 ${res._offline_cached_at}）` : '';
}

onLoad((query) => {
  if (query && query.token) {
    watchToken.value = query.token;
  }
});

onShow(() => {
  const saved = uni.getStorageSync('active_watch_token');
  if (saved) watchToken.value = saved;
  loadWatch();
});

onShareAppMessage(() => ({
  title: '家人三甲医院陪诊实时进度看板（零敏感信息脱敏视图）',
  path: `/pages/watch/index?token=${watchToken.value}`,
}));
</script>

<style scoped>
.page { padding: 24rpx; }
.row-bar { display: flex; gap: 14rpx; align-items: center; }
.token-ipt {
  flex: 1;
  background: #f8fafc;
  border: 1rpx solid #cbd5e1;
  border-radius: 14rpx;
  padding: 14rpx 18rpx;
}
.refresh-btn {
  background: #0b4f6c;
  color: #fff;
  border-radius: 14rpx;
  font-size: 26rpx;
  padding: 0 24rpx;
  height: 74rpx;
  line-height: 74rpx;
}
.offline-tag { margin-top: 12rpx; font-size: 22rpx; color: #b45309; }
.case-head { display: flex; justify-content: space-between; align-items: center; }
.hosp { font-size: 32rpx; font-weight: 700; color: #0b4f6c; }
.status-pill { background: #e0f2fe; color: #0369a1; padding: 6rpx 16rpx; border-radius: 999rpx; font-size: 23rpx; font-weight: 600; }
.sub-info { font-size: 25rpx; color: #475569; margin-top: 10rpx; }
.sla-banner {
  margin: 18rpx 0;
  padding: 14rpx 18rpx;
  border-radius: 14rpx;
  background: #f0fdfa;
  color: #0f766e;
  font-size: 25rpx;
  font-weight: 600;
}
.wo-title { font-weight: 700; color: #0f172a; margin: 14rpx 0 12rpx; }
.node-row { display: flex; gap: 16rpx; padding: 12rpx 0; border-left: 3rpx solid #99f6e4; margin-left: 10rpx; padding-left: 22rpx; position: relative; }
.dot { width: 18rpx; height: 18rpx; border-radius: 50%; background: #0ea5a4; position: absolute; left: -11rpx; top: 18rpx; }
.node-code { display: block; font-weight: 700; color: #0b4f6c; font-size: 27rpx; }
.node-note { display: block; color: #475569; font-size: 24rpx; margin-top: 4rpx; }
.fu-item { padding: 12rpx 0; border-bottom: 1rpx solid #f1f5f9; }
.fu-date { display: block; font-weight: 700; color: #0b4f6c; font-size: 26rpx; }
.fu-note { display: block; color: #475569; font-size: 24rpx; margin-top: 4rpx; }
</style>
