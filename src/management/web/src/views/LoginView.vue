<script setup lang="ts">
import { ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { KeyRound, ShieldCheck } from '@lucide/vue'
import { ApiError } from '@/api/client'
import { useSessionStore } from '@/stores/session'

const username = ref('')
const password = ref('')
const totp = ref('')
const error = ref('')
const session = useSessionStore()
const route = useRoute()
const router = useRouter()

async function submit() {
  error.value = ''
  try {
    await session.login({ username: username.value, password: password.value, totp: totp.value })
    const redirect = typeof route.query.redirect === 'string' && route.query.redirect.startsWith('/')
      ? route.query.redirect : '/'
    await router.replace(redirect)
  } catch (cause: unknown) {
    const locked = cause instanceof ApiError ? cause.status === 423 : false
    error.value = locked ? '账户暂时锁定，请稍后重试。' : '用户名、密码或动态验证码不正确。'
  }
}
</script>

<template>
  <main class="login-page">
    <section class="login-panel" aria-labelledby="login-title">
      <div class="login-brand"><span class="brand-mark"><ShieldCheck :size="22" /></span>PersonalSafer</div>
      <h1 id="login-title">登录管理平台</h1>
      <p>使用管理员账户和动态验证码继续。</p>
      <div v-if="session.restoreError" class="form-error" role="status">管理服务暂时不可用，请检查服务后重试。</div>
      <form @submit.prevent="submit">
        <label>用户名<input v-model.trim="username" autocomplete="username" required maxlength="128" /></label>
        <label>密码<input v-model="password" type="password" autocomplete="current-password" required maxlength="1024" /></label>
        <label>动态验证码
          <div class="input-icon"><KeyRound :size="17" /><input v-model.trim="totp" inputmode="numeric" autocomplete="one-time-code" required pattern="[0-9]{6,8}" /></div>
        </label>
        <div v-if="error" class="form-error" role="alert">{{ error }}</div>
        <button class="primary-button wide" type="submit" :disabled="session.busy">{{ session.busy ? '正在验证…' : '安全登录' }}</button>
      </form>
    </section>
  </main>
</template>
