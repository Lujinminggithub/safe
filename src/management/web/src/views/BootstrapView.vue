<script setup lang="ts">
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import { LockKeyhole, ShieldCheck } from '@lucide/vue'
import { ApiError } from '@/api/client'
import { useSessionStore } from '@/stores/session'

const session = useSessionStore()
const router = useRouter()
const currentPassword = ref('')
const newPassword = ref('')
const confirmPassword = ref('')
const busy = ref(false)
const error = ref('')

function messageFor(cause: unknown): string {
  if (!(cause instanceof ApiError)) return '暂时无法完成设置，请稍后重试。'
  if (cause.code === 'AUTH_CURRENT_PASSWORD_INVALID') return '当前密码不正确。'
  if (cause.code === 'PASSWORD_LENGTH_INVALID') return '新密码至少需要 14 个字符。'
  if (cause.code === 'AUTH_BOOTSTRAP_PASSWORD_REUSE_INVALID') return '新密码不能继续使用初始密码 admin123。'
  if (cause.code.includes('PASSWORD')) return '无法设置新密码，请检查输入后重试。'
  if (cause.status === 401) return '登录状态已失效，请重新登录。'
  return '暂时无法完成设置，请稍后重试。'
}

async function submitPassword() {
  error.value = ''
  if (newPassword.value !== confirmPassword.value) {
    error.value = '两次输入的新密码不一致。'
    return
  }
  busy.value = true
  try {
    const bootstrap = await session.changeBootstrapPassword(currentPassword.value, newPassword.value)
    currentPassword.value = ''
    newPassword.value = ''
    confirmPassword.value = ''
    if (!bootstrap.mustChangePassword) {
      await router.replace({ name: 'login', query: { setup: 'complete' } })
    }
  } catch (cause: unknown) {
    error.value = messageFor(cause)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="setup-page">
    <section class="setup-panel" aria-labelledby="setup-title" :aria-busy="busy">
      <header class="setup-head">
        <span class="brand-mark"><ShieldCheck :size="21" /></span>
        <div><h1 id="setup-title">完成管理员设置</h1><p>修改初始密码后，请使用新密码重新登录。</p></div>
      </header>
      <form @submit.prevent="submitPassword">
        <div class="step-title"><LockKeyhole :size="19" /><h2>修改初始密码</h2></div>
        <label>当前密码<input v-model="currentPassword" name="currentPassword" type="password" autocomplete="current-password" required maxlength="1024" /></label>
        <label>新密码<input v-model="newPassword" name="newPassword" type="password" autocomplete="new-password" required minlength="14" maxlength="1024" /></label>
        <p class="password-rule">至少 14 个字符，且不能与初始密码 admin123 相同。</p>
        <label>确认新密码<input v-model="confirmPassword" name="confirmPassword" type="password" autocomplete="new-password" required maxlength="1024" /></label>
        <div v-if="error" class="form-error" role="alert">{{ error }}</div>
        <button class="primary-button wide" type="submit" :disabled="busy">{{ busy ? '正在保存...' : '保存并完成' }}</button>
      </form>
    </section>
  </div>
</template>

<style scoped>
.setup-page { min-height: calc(100vh - 122px); display: grid; place-items: center; padding: 28px; }
.setup-panel { width: min(520px, 100%); padding: 30px; background: #fff; border: 1px solid var(--border); border-radius: 8px; box-shadow: 0 16px 44px rgba(35, 64, 76, .1); }
.setup-head { display: flex; align-items: flex-start; gap: 12px; margin-bottom: 25px; }
.setup-head h1 { margin: 1px 0 5px; font-size: 22px; }
.setup-head p { margin: 0; color: var(--muted); font-size: 13px; }
.step-title { display: flex; align-items: center; gap: 8px; margin-bottom: 16px; color: #29434e; }
.step-title h2 { margin: 0; font-size: 16px; }
form > label { display: grid; gap: 7px; margin: 14px 0; color: #3a4d57; font-size: 13px; }
form > label input { width: 100%; height: 38px; padding: 0 10px; border: 1px solid #c8d4d9; border-radius: 5px; }
.password-rule { margin: -6px 0 10px; color: var(--muted); font-size: 12px; }
</style>
