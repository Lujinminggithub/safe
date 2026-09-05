<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { AlertTriangle, CheckCircle2, Monitor, RefreshCw } from '@lucide/vue'
import { api } from '@/api/client'

interface Count { state?: string; severity?: string; status?: string; count: number }
interface Overview { devices: Count[]; events24h: Count[]; tasks: Count[] }
const data = ref<Overview>({ devices: [], events24h: [], tasks: [] })
const loading = ref(false)
const deviceCount = computed(() => data.value.devices.reduce((sum, item) => sum + Number(item.count), 0))
const healthyCount = computed(() => data.value.devices.find((item) => item.state === 'protected')?.count ?? 0)
const riskCount = computed(() => data.value.events24h.filter((item) => ['high', 'critical'].includes(item.severity ?? ''))
  .reduce((sum, item) => sum + Number(item.count), 0))
const pendingTasks = computed(() => data.value.tasks.filter((item) => ['pending', 'leased', 'running'].includes(item.status ?? ''))
  .reduce((sum, item) => sum + Number(item.count), 0))
async function load() { loading.value = true; try { data.value = await api('/api/v1/overview') } finally { loading.value = false } }
onMounted(load)
</script>

<template>
  <div class="page-title"><div><h1>安全总览</h1><p>终端保护、风险事件与任务执行状态。</p></div>
    <button class="secondary-button" :disabled="loading" @click="load"><RefreshCw :size="16" />刷新</button></div>
  <section class="metric-band">
    <div><Monitor :size="19" /><span>纳管终端<strong>{{ deviceCount }}</strong></span></div>
    <div><CheckCircle2 :size="19" /><span>保护正常<strong>{{ healthyCount }}</strong></span></div>
    <div><AlertTriangle :size="19" /><span>高风险事件<strong>{{ riskCount }}</strong></span></div>
    <div><RefreshCw :size="19" /><span>执行中任务<strong>{{ pendingTasks }}</strong></span></div>
  </section>
  <div class="dashboard-grid">
    <section class="panel"><div class="section-head"><h2>终端状态分布</h2></div>
      <div class="distribution"><div v-for="item in data.devices" :key="item.state"><span>{{ item.state }}</span><strong>{{ item.count }}</strong></div>
        <div v-if="!data.devices.length" class="empty">暂无终端数据</div></div></section>
    <section class="panel"><div class="section-head"><h2>最近 24 小时事件</h2></div>
      <div class="distribution"><div v-for="item in data.events24h" :key="item.severity"><span>{{ item.severity }}</span><strong>{{ item.count }}</strong></div>
        <div v-if="!data.events24h.length" class="empty">暂无风险事件</div></div></section>
  </div>
</template>

<style scoped>
.metric-band { display: grid; grid-template-columns: repeat(4, 1fr); margin-bottom: 16px; background: #fff; border: 1px solid var(--border); border-radius: 7px; }
.metric-band > div { min-height: 96px; display: flex; align-items: center; gap: 13px; padding: 18px; color: #52717a; border-right: 1px solid var(--border); }.metric-band > div:last-child{border-right:0}
.metric-band span { display: grid; gap: 5px; color: var(--muted); font-size: 12px; }.metric-band strong { color: #172b34; font-size: 25px; font-weight: 650; }
.dashboard-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }.distribution { padding: 8px 16px 14px; }.distribution > div:not(.empty) { display:flex; justify-content:space-between; padding:12px 0; border-bottom:1px solid #e8edef; font-size:13px; }
</style>
