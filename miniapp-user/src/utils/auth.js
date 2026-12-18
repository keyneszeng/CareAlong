import { ref } from 'vue';
import { request } from './request';

export const currentUser = ref(uni.getStorageSync('escort_user') || null);
export const elderMode = ref(Boolean(uni.getStorageSync('escort_elder_mode')));

export function toggleElderMode() {
  elderMode.value = !elderMode.value;
  uni.setStorageSync('escort_elder_mode', elderMode.value);
}

export async function loginAccount(username, password = 'Demo@2026') {
  const res = await request({
    url: '/api/auth/login',
    method: 'POST',
    data: { username, password },
  });
  uni.setStorageSync('escort_jwt', res.access_token);
  uni.setStorageSync('escort_user', res.user);
  currentUser.value = res.user;
  return res.user;
}

export async function ensureDemoLogin(defaultUser = 'patient_family') {
  const token = uni.getStorageSync('escort_jwt');
  if (!token) {
    try {
      await loginAccount(defaultUser);
    } catch (_) {}
  }
}
