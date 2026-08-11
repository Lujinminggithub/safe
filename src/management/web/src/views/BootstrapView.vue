<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { KeyRound, LockKeyhole, ShieldCheck } from '@lucide/vue'
import { ApiError } from '@/api/client'
import { useSessionStore } from '@/stores/session'

const session = useSessionStore()
const router = useRouter()
const currentPassword = ref('')
const newPassword = ref('')
const confirmPassword = ref('')
const token = ref('')
const enrollment = ref<{ secret: string; otpauthUri: string } | null>(null)
const busy = ref(false)
const error = ref('')
const passwordStep = computed(() => session.bootstrap?.mustChangePassword === true)

function messageFor(cause: unknown): string {
  if (!(cause instanceof ApiError)) return '暂时无法完成设置，请稍后重试。'
  if (cause.code === 'AUTH_CURRENT_PASSWORD_INVALID') return '当前密码不正确。'
  if (cause.code === 'AUTH_TOTP_INVALID') return '动态验证码不正确，请重新输入。'
  if (cause.code.includes('PASSWORD')) return '新密码不符合要求，请更换后重试。'
  if (cause.status === 401) return '登录状态已失效，请重新登录。'
  return '暂时无法完成设置，请稍后重试。'
}

async function startEnrollment() {
  busy.value = true
  error.value = ''
  try {
    enrollment.value = await session.startBootstrapTotp()
  } catch (cause: unknown) {
    error.value = messageFor(cause)
  } finally {
    busy.value = false
  }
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
    if (!bootstrap.mustChangePassword && !bootstrap.mustEnrollTotp) {
      await router.replace({ name: 'login', query: { setup: 'complete' } })
      return
    }
    if (bootstrap.mustEnrollTotp) enrollment.value = await session.startBootstrapTotp()
  } catch (cause: unknown) {
    error.value = messageFor(cause)
  } finally {
    busy.value = false
  }
}

async function submitTotp() {
  busy.value = true
  error.value = ''
  try {
    await session.confirmBootstrapTotp(token.value)
    await router.replace({ name: 'login', query: { setup: 'complete' } })
  } catch (cause: unknown) {
    error.value = messageFor(cause)
  } finally {
    busy.value = false
  }
}

onMounted(() => {
  if (!passwordStep.value && session.bootstrap?.mustEnrollTotp) void startEnrollment()
})

</script>

<template>
  <div class="setup-page">
    <section class="setup-panel" aria-labelledby="setup-title" :aria-busy="busy">
      <header class="setup-head">
        <span class="brand-mark"><ShieldCheck :size="21" /></span>
        <div><h1 id="setup-title">完成管理员设置</h1><p>完成以下设置后，请使用新凭据重新登录。</p></div>
      </header>
      <ol class="setup-steps" aria-label="设置进度">
        <li :class="{ active: passwordStep }"><span>1</span>修改密码</li>
        <li :class="{ active: !passwordStep }"><span>2</span>绑定动态验证</li>
      </ol>

      <form v-if="passwordStep" @submit.prevent="submitPassword">
        <div class="step-title"><LockKeyhole :size="19" /><h2>修改初始密码</h2></div>
        <label>当前密码<input v-model="currentPassword" name="currentPassword" type="password" autocomplete="current-password" required maxlength="1024" /></label>
        <label>新密码<input v-model="newPassword" name="newPassword" type="password" autocomplete="new-password" required maxlength="1024" /></label>
        <label>确认新密码<input v-model="confirmPassword" name="confirmPassword" type="password" autocomplete="new-password" required maxlength="1024" /></label>
        <div v-if="error" class="form-error" role="alert">{{ error }}</div>
        <button class="primary-button wide" type="submit" :disabled="busy">{{ busy ? '正在保存…' : '保存并继续' }}</button>
      </form>

      <form v-else @submit.prevent="submitTotp">
        <div class="step-title"><KeyRound :size="19" /><h2>绑定动态验证</h2></div>
        <div v-if="enrollment" class="enrollment-details">
          <p>在验证器中添加以下密钥，然后输入生成的六位验证码。</p>
          <label>密钥<code>{{ enrollment.secret }}</code></label>
          <label>配置地址<code class="uri">{{ enrollment.otpauthUri }}</code></label>
        </div>
        <div v-else class="enrollment-loading" role="status">{{ busy ? '正在生成验证密钥…' : '验证密钥尚未生成。' }}</div>
        <label>动态验证码<input v-model.trim="token" name="token" inputmode="numeric" autocomplete="one-time-code" required pattern="[0-9]{6}" maxlength="6" /></label>
        <div v-if="error" class="form-error" role="alert">{{ error }}</div>
        <button class="primary-button wide" type="submit" :disabled="busy || !enrollment || !/^\d{6}$/.test(token)">{{ busy ? '正在确认…' : '确认并完成设置' }}</button>
        <button v-if="!enrollment && !busy" class="secondary-button wide retry-button" type="button" @click="startEnrollment">重新生成</button>
      </form>
    </section>
  </div>
</template>

<style scoped>
.setup-page { min-height: calc(100vh - 122px); display: grid; place-items: center; padding: 28px; }
.setup-panel { width: min(520px, 100%); padding: 30px; background: #fff; border: 1px solid var(--border); border-radius: 8px; box-shadow: 0 16px 44px rgba(35, 64, 76, .1); }
.setup-head { display: flex; align-items: flex-start; gap: 12px; }
.setup-head h1 { margin: 1px 0 5px; font-size: 22px; }.setup-head p { margin: 0; color: var(--muted); font-size: 13px; }
.setup-steps { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin: 25px 0; padding: 0; list-style: none; }
.setup-steps li { display: flex; align-items: center; gap: 8px; color: var(--muted); font-size: 13px; }
.setup-steps span { width: 24px; height: 24px; display: grid; place-items: center; border: 1px solid #bdcbd1; border-radius: 50%; font-size: 12px; }
.setup-steps .active { color: var(--primary); font-weight: 650; }.setup-steps .active span { color: #fff; background: var(--primary); border-color: var(--primary); }
.step-title { display: flex; align-items: center; gap: 8px; margin-bottom: 16px; color: #29434e; }.step-title h2 { margin: 0; font-size: 16px; }
form > label, .enrollment-details label { display: grid; gap: 7px; margin: 14px 0; color: #3a4d57; font-size: 13px; }
form > label input { width: 100%; height: 38px; padding: 0 10px; border: 1px solid #c8d4d9; border-radius: 5px; }
.enrollment-details { padding: 13px 14px; background: #f4f8f8; border: 1px solid #d8e4e5; border-radius: 6px; }
.enrollment-details p, .enrollment-loading { margin: 0; color: var(--muted); font-size: 13px; }
.enrollment-details code { display: block; padding: 9px 10px; overflow-wrap: anywhere; color: #203943; background: #fff; border: 1px solid #d4dfe2; border-radius: 4px; user-select: all; }
.enrollment-details .uri { max-height: 76px; overflow: auto; }.retry-button { margin-top: 9px; }
</style>
