<script setup lang="ts">
import { onMounted, onUnmounted } from 'vue'
import { useComputerStore } from '@/stores/computer'

const store = useComputerStore()
let timer: ReturnType<typeof setInterval> | null = null
onMounted(() => { void store.refresh(); timer = setInterval(() => void store.refresh(), 3000) })
onUnmounted(() => { if (timer) clearInterval(timer) })

function bytes(value: number): string {
  if (!Number.isFinite(value) || value <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  const index = Math.min(units.length - 1, Math.floor(Math.log(value) / Math.log(1024)))
  return `${(value / (1024 ** index)).toFixed(index >= 3 ? 1 : 0)} ${units[index]}`
}
function duration(seconds: number): string {
  const days = Math.floor(seconds / 86400)
  const hours = Math.floor((seconds % 86400) / 3600)
  return `${days} 天 ${hours} 小时`
}
</script>

<template>
  <section class="computer-info">
    <header><div><span>本机状态</span><h2>计算机信息</h2></div><button type="button" :disabled="store.loading" @click="store.refresh">刷新</button></header>
    <p v-if="store.error" class="error" role="status">{{ store.error }}</p>
    <template v-if="store.info">
      <dl class="identity-grid">
        <div><dt>设备名称</dt><dd>{{ store.info.deviceName }}</dd></div>
        <div><dt>操作系统</dt><dd>{{ store.info.windowsVersion }}</dd></div>
        <div><dt>客户端版本</dt><dd>{{ store.info.agentVersion }}</dd></div>
        <div><dt>运行时间</dt><dd>{{ duration(store.info.uptimeSeconds) }}</dd></div>
      </dl>
      <div class="resource-grid">
        <section><span>CPU</span><strong>{{ store.info.cpuPercent }}%</strong><small>当前使用率</small></section>
        <section><span>内存</span><strong>{{ bytes(store.info.memory.usedBytes) }}</strong><small>共 {{ bytes(store.info.memory.totalBytes) }}</small></section>
        <section v-for="disk in store.info.disks" :key="disk.name"><span>磁盘 {{ disk.name }}</span><strong>{{ bytes(disk.totalBytes - disk.freeBytes) }}</strong><small>剩余 {{ bytes(disk.freeBytes) }}</small></section>
      </div>
      <section class="network-band">
        <h3>网络连接</h3>
        <div v-for="item in store.info.network" :key="item.name" class="network-row">
          <div><strong>{{ item.name }}</strong><small>{{ item.addresses.join(' · ') || '未分配地址' }}</small></div>
          <span>下载 {{ bytes(item.inBytesPerSec) }}/s</span><span>上传 {{ bytes(item.outBytesPerSec) }}/s</span>
        </div>
      </section>
    </template>
  </section>
</template>

<style scoped>
.computer-info { display: grid; gap: 16px; }
header { min-height: 78px; display: flex; align-items: center; justify-content: space-between; padding: 0 22px; border: 1px solid #283b4c; border-radius: 8px; background: #101a27; }
header span, dt, section > span { color: #7890a2; font-size: 12px; } h2 { margin: 5px 0 0; font-size: 20px; letter-spacing: 0; }
button { height: 34px; padding: 0 16px; border: 1px solid #355069; border-radius: 7px; background: #152538; color: #dce9f0; cursor: pointer; }
.identity-grid { margin: 0; display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); border: 1px solid #283b4c; border-radius: 8px; background: #101a27; overflow: hidden; }
.identity-grid div { min-height: 78px; display: grid; align-content: center; gap: 7px; padding: 12px 18px; border-left: 1px solid #233544; }.identity-grid div:first-child{border-left:0} dd{margin:0;color:#edf4f7;overflow-wrap:anywhere}
.resource-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }.resource-grid section{min-height:120px;display:grid;align-content:center;gap:7px;padding:18px;border:1px solid #283b4c;border-radius:8px;background:#101a27;transition:transform .2s ease,border-color .2s ease}.resource-grid section:hover{transform:translateY(-2px);border-color:#3d6076}.resource-grid strong{font-size:24px;color:#eef7f8}.resource-grid small{color:#8197a8}
.network-band{border:1px solid #283b4c;border-radius:8px;background:#101a27;overflow:hidden}.network-band h3{margin:0;padding:17px 20px;border-bottom:1px solid #233544;font-size:15px}.network-row{min-height:64px;display:grid;grid-template-columns:minmax(0,1fr) 150px 150px;align-items:center;gap:14px;padding:8px 20px;border-top:1px solid #1e2e3c}.network-row:first-of-type{border-top:0}.network-row div{display:grid;gap:5px}.network-row small{color:#7890a2;overflow-wrap:anywhere}.network-row>span{color:#b8c9d4}.error{margin:0;padding:14px 18px;border:1px solid #71434a;border-radius:8px;color:#ef9aa2;background:#20171d}
@media(max-width:760px){.identity-grid{grid-template-columns:repeat(2,1fr)}.network-row{grid-template-columns:1fr}.network-row>span{padding-left:0}}
</style>
