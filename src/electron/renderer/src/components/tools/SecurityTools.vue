<script setup lang="ts">
import { ref } from 'vue'
import { useScannerStore } from '@/stores/scanner'
import DiskCleanupPanel from './DiskCleanupPanel.vue'
import ImProtectionPanel from './ImProtectionPanel.vue'

const scanner = useScannerStore()
const cleanupVisible = ref(false)
</script>

<template>
  <section class="tools-view">
    <header><span>常用功能</span><h2>安全工具</h2></header>
    <div class="tool-grid">
      <button type="button" :disabled="scanner.actionPending" @click="scanner.startQuick"><i>✓</i><strong>快速扫描</strong><span>检查常见风险位置</span></button>
      <button type="button" :disabled="scanner.actionPending" @click="scanner.startFull"><i>◎</i><strong>全盘扫描</strong><span>检查本机全部固定磁盘</span></button>
      <button type="button" :class="{ active: cleanupVisible }" @click="cleanupVisible = !cleanupVisible"><i>◫</i><strong>磁盘清理</strong><span>释放系统盘安全缓存</span></button>
      <button type="button" disabled><i>+</i><strong>修复保护</strong><span>需要时由管理员发起</span></button>
    </div>
    <DiskCleanupPanel v-if="cleanupVisible" />
    <ImProtectionPanel />
  </section>
</template>

<style scoped>
.tools-view{display:grid;gap:16px}header{padding:20px 22px;border:1px solid #283b4c;border-radius:8px;background:#101a27}header span{color:#7890a2;font-size:12px}h2{margin:6px 0 0;font-size:20px;letter-spacing:0}.tool-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.tool-grid button{min-height:130px;display:grid;grid-template-columns:48px 1fr;grid-template-rows:auto auto;align-content:center;text-align:left;gap:5px 14px;padding:20px;border:1px solid #283b4c;border-radius:8px;background:#101a27;color:#eaf2f6;cursor:pointer;transition:transform .2s ease,border-color .2s ease,background .2s ease}.tool-grid button:hover:not(:disabled),.tool-grid button.active{transform:translateY(-2px);border-color:#3f7589;background:#132131}.tool-grid i{grid-row:1/3;width:44px;height:44px;display:grid;place-items:center;border-radius:50%;background:#16384a;color:#67d4d9;font-size:20px;font-style:normal}.tool-grid strong{font-size:15px}.tool-grid span{color:#7f94a5;font-size:12px}.tool-grid button:disabled{cursor:not-allowed;opacity:.65}@media(max-width:650px){.tool-grid{grid-template-columns:1fr}}
</style>
