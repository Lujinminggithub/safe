<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import { api } from '@/api/client'
import { useSessionStore } from '@/stores/session'
import { dateTime, stateLabel, statusClass } from '@/utils/format'
const route=useRoute(); const data=ref<any>(null)
const session=useSessionStore()
onMounted(async()=>{data.value=await api(`/api/v1/devices/${encodeURIComponent(String(route.params.deviceId))}`)})
</script>
<template><div class="page-title"><div><h1>{{ data?.device?.name ?? '终端详情' }}</h1><p>{{ data?.device?.id }}</p></div><RouterLink to="/devices" class="secondary-button">返回终端</RouterLink></div>
  <template v-if="data"><div v-if="session.user?.role === 'system_admin'" data-testid="uninstall-authorization-entry" style="display:flex;justify-content:flex-end;margin-bottom:12px"><RouterLink :to="{ name: 'uninstall-authorization', params: { deviceId: data.device.id }, query: { installationId: data.device.installation_id } }" class="primary-button">生成卸载授权</RouterLink></div><section class="detail-strip"><div><span>保护状态</span><strong :class="['status',statusClass(data.device.state)]">{{ stateLabel(data.device.state) }}</strong></div><div><span>Agent 版本</span><strong>{{ data.device.agent_version }}</strong></div><div><span>策略代次</span><strong>{{ data.device.policy_generation }}</strong></div><div><span>最后在线</span><strong>{{ dateTime(data.device.last_seen_at) }}</strong></div></section>
  <div class="detail-grid"><section class="panel"><div class="section-head"><h2>系统与保护信息</h2></div><dl><dt>操作系统</dt><dd>{{ data.device.operating_system ?? 'Windows' }}</dd><dt>证书序列号</dt><dd>{{ data.device.certificate_serial }}</dd><dt>最近健康采样</dt><dd>{{ dateTime(data.health?.observed_at) }}</dd></dl></section>
  <section class="panel"><div class="section-head"><h2>最近扫描</h2></div><table class="data-table"><tbody><tr v-for="scan in data.scans" :key="scan.id"><td>{{ scan.scan_type }}</td><td>{{ stateLabel(scan.state) }}</td><td>{{ scan.progress ?? '—' }}%</td><td>{{ scan.findings }} 项</td></tr></tbody></table><div v-if="!data.scans.length" class="empty">暂无扫描记录</div></section></div>
  <section class="panel recent"><div class="section-head"><h2>最近事件</h2></div><table class="data-table"><tbody><tr v-for="event in data.events" :key="event.sequence"><td style="width:18%">{{ dateTime(event.occurred_at) }}</td><td style="width:16%">{{ event.severity }}</td><td style="width:25%">{{ event.event_type }}</td><td>{{ JSON.stringify(event.summary) }}</td></tr></tbody></table><div v-if="!data.events.length" class="empty">暂无事件</div></section></template>
</template>
<style scoped>.detail-strip{display:grid;grid-template-columns:repeat(4,1fr);margin-bottom:16px;background:#fff;border:1px solid var(--border);border-radius:7px}.detail-strip>div{display:grid;gap:8px;padding:16px;border-right:1px solid var(--border)}.detail-strip>div:last-child{border:0}.detail-strip span{color:var(--muted);font-size:11px}.detail-strip strong{font-size:14px}.detail-grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}.recent{margin-top:16px}dl{display:grid;grid-template-columns:130px 1fr;margin:0;padding:16px;gap:12px;font-size:13px}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}</style>
