<script setup lang="ts">
import { ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ShieldCheck } from '@lucide/vue'
import { useSessionStore } from '@/stores/session'
import { resolvePostLoginRedirect } from '@/router'

const username = ref('')
const password = ref('')
const error = ref('')
const session = useSessionStore()
const route = useRoute()
const router = useRouter()

async function submit() {
  error.value = ''
  try {
    await session.login({ username: username.value, password: password.value })
    if (session.bootstrapPending) {
      await router.replace({ name: 'setup' })
      return
    }
    await router.replace(resolvePostLoginRedirect(route.query.redirect))
  } catch (cause: unknown) {
    error.value = '用户名或密码不正确。'
  }
}
</script>

<template>
  <main class="login-page">
    <section class="login-panel" aria-labelledby="login-title">
      <div class="login-brand"><span class="brand-mark"><ShieldCheck :size="22" /></span>PersonalSafer</div>
      <h1 id="login-title">登录管理平台</h1>
      <p>使用管理员账户继续。</p>
      <div v-if="route.query.setup === 'complete'" class="login-success" role="status">设置已完成，请使用新密码重新登录。</div>
      <div v-if="session.restoreError" class="form-error" role="status">管理服务暂时不可用，请稍后重试。</div>
      <form @submit.prevent="submit">
        <label>用户名<input v-model.trim="username" name="username" autocomplete="username" required maxlength="128" /></label>
        <label>密码<input v-model="password" name="password" type="password" autocomplete="current-password" required maxlength="1024" /></label>
        <div v-if="error" class="form-error" role="alert">{{ error }}</div>
        <button class="primary-button wide" type="submit" :disabled="session.busy">{{ session.busy ? '正在验证…' : '安全登录' }}</button>
      </form>
    </section>
  </main>
</template>

<style scoped>
.login-success { margin: 10px 0; padding: 9px 10px; color: var(--good); background: #edf8f3; border-left: 3px solid var(--good); font-size: 12px; }
</style>
