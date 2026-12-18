/**
 * 微信小程序 / UniApp 统一网络请求封装
 * 特性：自动注入 Bearer JWT、医院地下室弱网离线凭证缓存兜底
 */
export const API_BASE_URL = 'http://127.0.0.1:8000';

export function request({ url, method = 'GET', data = undefined, cacheKey = '' }) {
  const token = uni.getStorageSync('escort_jwt') || '';
  const header = { 'Content-Type': 'application/json' };
  if (token) {
    header.Authorization = `Bearer ${token}`;
  }

  return new Promise((resolve, reject) => {
    uni.request({
      url: `${API_BASE_URL}${url}`,
      method,
      data,
      header,
      timeout: 12000,
      success: (res) => {
        if (res.statusCode >= 200 && res.statusCode < 300) {
          if (cacheKey) {
            uni.setStorageSync(`offline_${cacheKey}`, {
              cachedAt: new Date().toISOString(),
              payload: res.data,
            });
          }
          resolve(res.data);
        } else {
          const msg = (res.data && res.data.detail) || `请求失败 (${res.statusCode})`;
          uni.showToast({ title: String(msg).slice(0, 26), icon: 'none' });
          reject({ statusCode: res.statusCode, data: res.data });
        }
      },
      fail: (err) => {
        // 医院地下室弱网离线缓存兜底
        if (cacheKey) {
          const cached = uni.getStorageSync(`offline_${cacheKey}`);
          if (cached && cached.payload) {
            uni.showToast({ title: '弱网环境：已展示离线缓存凭证', icon: 'none' });
            resolve({ ...cached.payload, _offline_cached_at: cached.cachedAt });
            return;
          }
        }
        uni.showToast({ title: '网络连接异常，请稍后重试', icon: 'none' });
        reject(err);
      },
    });
  });
}
