<script setup>
import { onLaunch } from '@dcloudio/uni-app';
import { ensureDemoLogin } from './utils/auth';

onLaunch(async () => {
  await ensureDemoLogin('patient_family');
});
</script>

<style>
page {
  background-color: #f3f6f9;
  color: #0f172a;
  font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Helvetica Neue", sans-serif;
  font-size: 28rpx;
  line-height: 1.55;
}

.elder-mode {
  font-size: 35rpx !important;
}

.card {
  background: #ffffff;
  border-radius: 24rpx;
  padding: 28rpx;
  margin-bottom: 24rpx;
  box-shadow: 0 8rpx 28rpx rgba(11, 79, 108, 0.06);
  border: 1rpx solid #e2e8f0;
}

.btn-primary {
  background: linear-gradient(135deg, #0b4f6c 0%, #0ea5a4 100%);
  color: #ffffff;
  border-radius: 999rpx;
  font-weight: 600;
  font-size: 30rpx;
  height: 86rpx;
  line-height: 86rpx;
  text-align: center;
  border: none;
}

.btn-outline {
  background: #ffffff;
  color: #0b4f6c;
  border: 2rpx solid #0b4f6c;
  border-radius: 999rpx;
  font-weight: 600;
  font-size: 28rpx;
  height: 76rpx;
  line-height: 72rpx;
  text-align: center;
}
</style>
