<script setup lang="ts">
import { useCleanupStore, CLEANUP_OPTIONS } from '@/stores/cleanup'
import type { CleanupRuleId, CleanupRuleSummary } from '@/types/global'

const cleanup = useCleanupStore()

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let value = bytes / 1024
  let unit = units[0]
  for (let index = 1; index < units.length && value >= 1024; index += 1) {
    value /= 1024
    unit = units[index]
  }
  return `${value >= 10 ? value.toFixed(1) : value.toFixed(2)} ${unit}`
}

function ruleResult(id: CleanupRuleId): CleanupRuleSummary | undefined {
  return cleanup.plan?.rules.find((item) => item.id === id)
}
</script>

<template>
  <section class="cleanup-panel">
    <div class="panel-heading">
      <div><span>磁盘空间</span><h3>磁盘清理</h3><p>扫描常见安全缓存，不会清理个人文件和应用设置。</p></div>
      <div class="space-total"><small>可释放空间</small><strong>{{ formatBytes(cleanup.selectedBytes) }}</strong></div>
    </div>

    <div v-if="cleanup.error" class="inline-error" role="alert">{{ cleanup.error }}</div>

    <div class="rules" aria-label="清理项目">
      <label v-for="option in CLEANUP_OPTIONS" :key="option.id">
        <input v-model="cleanup.selected" type="checkbox" :value="option.id" :disabled="cleanup.scanning || cleanup.cleaning || !!cleanup.plan">
        <span><strong>{{ option.label }}</strong><small>{{ option.description }}</small></span>
        <b v-if="ruleResult(option.id)">{{ formatBytes(ruleResult(option.id)?.bytes || 0) }}</b>
      </label>
    </div>

    <div v-if="cleanup.result" class="completion" role="status">
      <strong>清理完成</strong>
      <span>已释放 {{ formatBytes(cleanup.result.releasedBytes) }}，清理 {{ cleanup.result.deletedFiles }} 个文件，跳过 {{ cleanup.result.skippedItems }} 项。</span>
    </div>

    <div class="actions">
      <button type="button" class="secondary" :disabled="cleanup.scanning || cleanup.cleaning || cleanup.selected.length === 0" @click="cleanup.scan">
        {{ cleanup.scanning ? '正在扫描…' : cleanup.plan ? '重新扫描' : '扫描垃圾' }}
      </button>
      <button v-if="cleanup.scanning" type="button" class="secondary" @click="cleanup.cancel">取消扫描</button>
      <button v-if="cleanup.cleaning" type="button" class="secondary" @click="cleanup.cancel">停止清理</button>
      <button type="button" class="primary" :disabled="!cleanup.plan || cleanup.cleaning || cleanup.selectedBytes === 0" @click="cleanup.requestCleanup">
        {{ cleanup.cleaning ? '正在清理…' : '立即清理' }}
      </button>
    </div>

    <div v-if="cleanup.confirmVisible" class="dialog-backdrop" @click.self="cleanup.closeConfirmation">
      <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="cleanup-confirm-title">
        <h4 id="cleanup-confirm-title">确认清理</h4>
        <p>将删除扫描到的安全缓存，预计释放 {{ formatBytes(cleanup.selectedBytes) }}。正在使用或发生变化的文件会自动跳过。</p>
        <div><button type="button" class="secondary" @click="cleanup.closeConfirmation">取消</button><button type="button" class="primary" @click="cleanup.execute">确认清理</button></div>
      </div>
    </div>
  </section>
</template>

<style scoped>
.cleanup-panel{display:grid;gap:14px;padding:20px 22px;border:1px solid #283b4c;border-radius:8px;background:#101a27}.panel-heading{display:flex;justify-content:space-between;gap:24px;align-items:flex-end}.panel-heading span,.panel-heading p{color:#7f94a5;font-size:12px}.panel-heading h3{margin:5px 0;font-size:19px;letter-spacing:0}.panel-heading p{margin:0}.space-total{text-align:right;display:grid;gap:3px}.space-total small{color:#7f94a5}.space-total strong{font-size:24px;color:#62d3cf}.rules{display:grid;border-top:1px solid #223545}.rules label{min-height:68px;display:grid;grid-template-columns:20px 1fr auto;gap:12px;align-items:center;border-bottom:1px solid #223545;cursor:pointer}.rules input{accent-color:#48bdc5}.rules span{display:grid;gap:4px}.rules strong{font-size:14px}.rules small{color:#7f94a5}.rules b{font-size:13px;color:#a8bac7}.actions{display:flex;justify-content:flex-end;gap:10px}.actions button,.dialog button{min-width:108px;height:38px;border:1px solid #355166;border-radius:4px;color:#eaf2f6;cursor:pointer}.primary{background:#135b70;border-color:#2b8398!important}.secondary{background:#152333}.actions button:disabled{opacity:.5;cursor:not-allowed}.inline-error,.completion{padding:11px 13px;border-left:3px solid #e55d6b;background:#231b25;color:#f2c8ce}.completion{display:grid;gap:3px;border-color:#42b995;background:#13251f;color:#d7f5eb}.completion span{font-size:12px}.dialog-backdrop{position:fixed;inset:0;display:grid;place-items:center;background:#030910b8;z-index:30}.dialog{width:min(430px,calc(100vw - 40px));padding:20px;border:1px solid #355166;border-top:3px solid #55c5cf;border-radius:6px;background:#131f2e;box-shadow:0 18px 48px #0009}.dialog h4{margin:0 0 10px;letter-spacing:0}.dialog p{color:#a9bac6;font-size:13px;line-height:1.7}.dialog>div{display:flex;justify-content:flex-end;gap:10px;margin-top:18px}@media(max-width:650px){.panel-heading{align-items:flex-start;flex-direction:column}.space-total{text-align:left}.rules label{grid-template-columns:20px 1fr}.rules b{grid-column:2}.actions{flex-direction:column}.actions button{width:100%}}
</style>
