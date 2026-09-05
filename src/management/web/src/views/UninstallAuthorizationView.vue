<script setup lang="ts">
import { computed, onBeforeUnmount, ref } from 'vue'
import { useRoute } from 'vue-router'
import { Clock3, KeyRound, Terminal } from '@lucide/vue'
import { api, ApiError } from '@/api/client'

interface IssuedAuthorization { authorizationId: string; code: string; expiresAt: string }
const route = useRoute()
const deviceId = computed(() => String(route.params.deviceId ?? ''))
const installationId = computed(() => typeof route.query.installationId === 'string' ? route.query.installationId : '')
const mode = ref<'online' | 'offline'>('online')
const reason = ref('')
const busy = ref(false)
const error = ref('')
const code = ref('')
const expiresAt = ref(0)
const remainingSeconds = ref(0)
const expired = ref(false)
let timer: ReturnType<typeof setInterval> | undefined

const remaining = computed(() => `${String(Math.floor(remainingSeconds.value / 60)).padStart(2, '0')}:${String(remainingSeconds.value % 60).padStart(2, '0')}`)
function clearCode(markExpired = false): void {
  code.value = ''; expiresAt.value = 0; remainingSeconds.value = 0; expired.value = markExpired
  if (timer) clearInterval(timer)
  timer = undefined
}
function tick(): void {
  remainingSeconds.value = Math.max(0, Math.ceil((expiresAt.value - Date.now()) / 1000))
  if (remainingSeconds.value === 0) clearCode(true)
}
function errorMessage(value: unknown): string {
  if (!(value instanceof ApiError)) return '无法生成卸载授权'
  if (value.code === 'UNINSTALL_INSTALLATION_MISMATCH') return '安装实例已变更'
  if (value.status === 403) return '仅系统管理员可执行此操作'
  return '无法生成卸载授权'
}
async function issue(): Promise<void> {
  error.value = ''; clearCode()
  const normalizedReason = reason.value.trim()
  if (!normalizedReason) { error.value = '请输入卸载原因'; return }
  if (normalizedReason.length > 512) { error.value = '卸载原因不能超过 512 个字符'; return }
  if (!installationId.value) { error.value = '无法获取安装实例标识'; return }
  busy.value = true
  try {
    const issued = await api<IssuedAuthorization>(`/api/v1/devices/${encodeURIComponent(deviceId.value)}/uninstall-authorizations`, {
      method: 'POST', body: JSON.stringify({ installationId: installationId.value, reason: normalizedReason }),
    })
    const expiry = Date.parse(issued.expiresAt)
    if (!/^\d{8}$/u.test(issued.code) || !Number.isFinite(expiry) || expiry <= Date.now()) throw new Error('UNINSTALL_RESPONSE_INVALID')
    code.value = issued.code; expiresAt.value = expiry; expired.value = false; tick()
    timer = setInterval(tick, 1000)
  } catch (value) {
    clearCode(); error.value = errorMessage(value)
  } finally { busy.value = false }
}
onBeforeUnmount(() => clearCode())
</script>

<template>
  <div class="page-title"><div><h1>卸载授权</h1><p>设备 {{ deviceId }}</p></div><RouterLink :to="{ name: 'device-detail', params: { deviceId } }" class="secondary-button">返回终端</RouterLink></div>
  <div class="mode-switch" aria-label="授权方式">
    <button type="button" :class="{ active: mode === 'online' }" data-mode="online" @click="mode = 'online'"><KeyRound :size="16" />在线验证码</button>
    <button type="button" :class="{ active: mode === 'offline' }" data-mode="offline" @click="mode = 'offline'"><Terminal :size="16" />离线恢复</button>
  </div>
  <section v-if="mode === 'online'" class="panel authorization-panel">
    <div class="section-head"><div><h2>生成一次性验证码</h2><p>安装实例 {{ installationId || '不可用' }}</p></div></div>
    <form @submit.prevent="issue"><label for="uninstall-reason">卸载原因</label><textarea id="uninstall-reason" v-model="reason" name="reason" required maxlength="512" rows="4" /><div class="form-footer"><span>{{ reason.length }}/512</span><button class="primary-button" :disabled="busy || !installationId">{{ busy ? '正在生成...' : '生成验证码' }}</button></div></form>
    <p v-if="error" role="alert" class="inline-error">{{ error }}</p>
    <div v-if="code" class="issued-code" aria-live="polite"><div><span>一次性卸载验证码</span><strong>{{ code }}</strong></div><div class="code-state"><Clock3 :size="16" /><span>{{ remaining }}</span><span>授权在有效期内</span></div><p>验证码仅在当前页面会话中显示一次；离开或刷新页面后将立即清除。</p></div>
    <p v-else-if="expired" class="inline-warning">授权已过期</p>
  </section>
  <section v-else class="panel offline-panel"><div class="offline-icon"><Terminal :size="22" /></div><div><h2>离线恢复授权包</h2><p>仅在隔离的管理员工作站运行 <code>pnpm create-offline-uninstall-token</code> 生成签名令牌。</p><p>将生成的 <code>.psua</code> 文件传输到目标终端，再从本机卸载授权界面导入。管理平台不会接收离线私钥或私钥口令。</p></div></section>
</template>

<style scoped>
.mode-switch{display:inline-flex;margin-bottom:16px;border:1px solid var(--border);border-radius:7px;background:#fff;padding:3px}.mode-switch button{display:flex;align-items:center;gap:7px;border:0;background:transparent;padding:8px 12px;color:var(--muted);cursor:pointer}.mode-switch button.active{background:#edf2f7;color:var(--ink)}.authorization-panel{max-width:720px;padding:20px}.section-head p{margin:4px 0 0;color:var(--muted);font-size:12px}form{display:grid;gap:8px;margin-top:18px}label{font-size:12px;font-weight:600}textarea{resize:vertical;min-height:96px;border:1px solid var(--border);border-radius:6px;padding:10px;font:inherit}.form-footer{display:flex;justify-content:space-between;align-items:center}.form-footer span{font-size:11px;color:var(--muted)}.inline-error{color:#a61b1b}.inline-warning{color:#8a5a00}.issued-code{display:grid;gap:12px;margin-top:20px;padding-top:20px;border-top:1px solid var(--border)}.issued-code>div:first-child{display:grid;gap:6px}.issued-code span{font-size:12px;color:var(--muted)}.issued-code strong{font-size:30px;letter-spacing:0;font-variant-numeric:tabular-nums}.issued-code p{margin:0;color:var(--muted);font-size:12px}.code-state{display:flex;align-items:center;gap:8px}.code-state span:first-of-type{font-size:14px;color:var(--ink);font-variant-numeric:tabular-nums}.offline-panel{display:flex;gap:14px;max-width:720px;padding:20px}.offline-icon{display:grid;place-items:center;width:40px;height:40px;flex:0 0 40px;background:#edf2f7;border-radius:6px}.offline-panel h2{margin:0 0 8px}.offline-panel p{margin:6px 0;color:var(--muted);line-height:1.55}.offline-panel code{color:var(--ink)}
</style>
