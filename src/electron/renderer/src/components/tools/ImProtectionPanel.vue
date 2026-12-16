<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
type Status = Awaited<ReturnType<Window['saferAPI']['dlp']['getImTextStatus']>>
const status = ref<Status | null>(null)
const failed = ref(false)
let timer: ReturnType<typeof setInterval> | undefined
let pending = false
let stopped = false
const adapters = computed(() => status.value?.sessions.flatMap(session => session.adapters) || [])
const labels: Record<string, string> = { active: '运行中', audit_only: '仅审计', unsupported: '不支持', degraded: '需要处理', disabled: '未启用', maintenance: '维护中' }
async function refresh() {
  if (pending) return
  pending = true
  try { const next = await window.saferAPI.dlp.getImTextStatus(); if (!stopped) { status.value = next; failed.value = false } }
  catch { if (!stopped) failed.value = true }
  finally { pending = false }
}
onMounted(() => { void refresh(); timer = setInterval(() => void refresh(), 5000) })
onUnmounted(() => { stopped = true; if (timer) clearInterval(timer) })
</script>
<template>
  <section class="im-protection" aria-label="即时通讯文字保护状态">
    <h3>即时通讯文字保护</h3>
    <p v-if="failed" role="status">暂时无法读取保护状态，请稍后重试。</p>
    <p v-else-if="!status" role="status">正在读取保护状态…</p>
    <template v-else>
      <p>会话服务：{{ labels[status.supervisor.state] || '状态未知' }}</p>
      <p v-if="!adapters.length">尚无已启用的应用保护记录，请检查管理策略与应用支持情况。</p>
      <ul v-else><li v-for="(adapter, index) in adapters" :key="index">{{ adapter.adapterId }} · {{ labels[adapter.state] || '状态未知' }} · {{ adapter.architecture }} · 策略 {{ adapter.policyGeneration }}</li></ul>
    </template>
  </section>
</template>
<style scoped>
.im-protection{padding:20px;border:1px solid #283b4c;border-radius:8px;background:#101a27;color:#dce7ed}.im-protection h3{margin-top:0}.im-protection p,.im-protection li{color:#91a4b4;line-height:1.7}
</style>
