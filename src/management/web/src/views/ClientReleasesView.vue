<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Check, Copy, Download, RefreshCw, RotateCcw, Upload, X } from '@lucide/vue'

import { LATEST_PACKAGE_URL, useClientReleasesStore } from '@/stores/client_releases'

const store = useClientReleasesStore()
const installer = ref<File | null>(null)
const installerInput = ref<HTMLInputElement | null>(null)
const localError = ref('')
const copied = ref(false)
const error = computed(() => localError.value || store.error)
const canUpload = computed(() => Boolean(installer.value) && !localError.value && !store.operationBusy)

function time(value: string) { return new Date(value).toLocaleString('zh-CN', { hour12: false }) }
function size(value: number) {
  if (value >= 1024 * 1024 * 1024) return `${(value / (1024 * 1024 * 1024)).toFixed(2)} GB`
  if (value >= 1024 * 1024) return `${(value / (1024 * 1024)).toFixed(1)} MB`
  return `${Math.max(1, Math.round(value / 1024))} KB`
}
function selectInstaller(event: Event) {
  const file = (event.target as HTMLInputElement).files?.[0] ?? null
  installer.value = file
  localError.value = file && !/^PersonalSafer Setup \d+\.\d+\.\d+(?:\.\d+)?\.exe$/u.test(file.name)
    ? '安装程序文件名必须为 PersonalSafer Setup <版本号>.exe。'
    : ''
}
function chooseInstaller() { installerInput.value?.click() }
async function upload() {
  if (!installer.value || localError.value) return
  await store.upload(installer.value)
  if (!store.error) installer.value = null
}
async function copyLink() {
  await navigator.clipboard.writeText(new URL(LATEST_PACKAGE_URL, window.location.origin).toString())
  copied.value = true
  window.setTimeout(() => { copied.value = false }, 1600)
}
function clearError() { localError.value = ''; store.clearError() }
onMounted(() => void store.load())
</script>

<template>
  <div class="page-title">
    <div><h1>客户端发布</h1><p>上传一个 EXE 后立即生成最新版 ZIP，固定公开链接始终下载当前版本。</p></div>
    <button class="secondary-button" title="刷新" :disabled="store.loading" @click="store.load"><RefreshCw :size="16" />刷新</button>
  </div>
  <section class="panel upload-panel">
    <div class="section-head"><h2>上传新版本</h2><span>仅 system_admin 可操作</span></div>
    <div class="upload-row">
      <div class="file-field"><span>安装程序 EXE</span>
        <input ref="installerInput" class="file-input" name="installer" type="file" accept=".exe" tabindex="-1"
          @change="selectInstaller" />
        <div class="file-picker"><button type="button" class="secondary-button" data-testid="select-installer"
          @click="chooseInstaller">选择文件</button>
          <small>{{ installer?.name || '尚未选择 PersonalSafer 安装程序' }}</small></div>
      </div>
      <button class="primary-button" data-testid="upload-release" :disabled="!canUpload" @click="upload">
        <Upload :size="16" />{{ store.uploading ? `正在上传 ${store.uploadProgress}%` : '上传并发布' }}</button>
    </div>
  </section>
  <section class="current-band">
    <div class="current-copy"><span class="eyebrow">固定下载链接</span><strong>{{ LATEST_PACKAGE_URL }}</strong>
      <span v-if="store.current">当前版本 {{ store.current.version }} · {{ size(store.current.zipSize) }}</span>
      <span v-else>尚未发布客户端安装包</span></div>
    <div class="link-actions">
      <button class="secondary-button" data-testid="copy-download-link" @click="copyLink">
        <Check v-if="copied" :size="16" /><Copy v-else :size="16" />{{ copied ? '已复制' : '复制链接' }}</button>
      <a class="primary-button" :class="{ disabled: !store.current }" :href="store.current ? LATEST_PACKAGE_URL : undefined"
        data-testid="download-latest"><Download :size="16" />下载最新版</a>
    </div>
  </section>
  <section class="panel history-panel">
    <div class="section-head"><h2>最近三个版本</h2><span>可将历史版本重新设为固定链接的当前版本</span></div>
    <table class="data-table"><thead><tr><th>版本</th><th>EXE SHA-256</th><th>ZIP SHA-256</th><th>发布时间</th><th>操作</th></tr></thead>
      <tbody><tr v-for="item in store.releases" :key="item.id"><td><strong>{{ item.version }}</strong><small>{{ item.executableName }}</small></td>
        <td class="hash" :title="item.executableSha256">{{ item.executableSha256.slice(0, 12) }}…</td>
        <td class="hash" :title="item.zipSha256">{{ item.zipSha256.slice(0, 12) }}…</td><td>{{ time(item.createdAt) }}</td><td>
          <span v-if="item.current" class="status good">当前版本</span>
          <button v-else class="secondary-button" data-testid="activate-release" :disabled="store.operationBusy" @click="store.activate(item)">
            <RotateCcw :size="15" />设为当前</button></td></tr></tbody></table>
    <div v-if="!store.loading && !store.releases.length" class="empty">尚未上传客户端版本</div>
  </section>
  <div v-if="error" class="dialog-backdrop"><section class="error-dialog" role="alert" aria-modal="true">
    <div class="dialog-head"><strong>操作未完成</strong><button class="icon-button" aria-label="关闭" @click="clearError"><X :size="17" /></button></div>
    <p>{{ error }}</p><div class="dialog-actions"><button class="primary-button" @click="clearError">确定</button></div></section></div>
</template>

<style scoped>
.upload-panel{margin-bottom:16px}.section-head span{color:var(--muted);font-size:11px}.upload-row{display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:end;gap:16px;padding:18px}.file-field{display:grid;gap:7px;color:#3a4d57;font-size:12px}.file-input{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);clip-path:inset(50%);white-space:nowrap}.file-picker{display:flex;align-items:center;gap:12px;min-height:38px}.file-picker small{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.upload-row small,.data-table small{display:block;margin-top:4px;color:#73838c;font-size:11px}.current-band{display:flex;align-items:center;justify-content:space-between;gap:20px;margin-bottom:16px;padding:16px 18px;border:1px solid var(--border);border-left:4px solid var(--good);background:#fff}.current-copy{display:grid;gap:4px;min-width:0}.current-copy strong{overflow-wrap:anywhere;color:#1e424c;font-family:Consolas,monospace;font-size:13px}.current-copy span{color:var(--muted);font-size:11px}.eyebrow{color:#327263!important;font-weight:700;text-transform:uppercase}.link-actions{display:flex;flex:0 0 auto;gap:8px}.link-actions a{text-decoration:none}.link-actions .disabled{pointer-events:none;opacity:.45}.history-panel{overflow:hidden}.hash{font-family:Consolas,monospace}.status.good{white-space:nowrap}.history-panel button{min-height:30px;padding:0 10px}.dialog-backdrop{position:fixed;inset:0;z-index:20;display:grid;place-items:center;background:rgba(18,35,44,.34)}.error-dialog{width:min(420px,calc(100vw - 40px));background:#fff;border:1px solid #d3dde1;border-top:3px solid var(--danger);border-radius:7px;box-shadow:0 20px 55px rgba(19,37,46,.2)}.dialog-head,.dialog-actions{display:flex;align-items:center;justify-content:space-between;padding:12px 16px;border-bottom:1px solid var(--border)}.error-dialog p{padding:5px 16px 12px;color:#465963;font-size:13px}.dialog-actions{justify-content:flex-end;border-top:1px solid var(--border);border-bottom:0}@media(max-width:900px){.upload-row{grid-template-columns:1fr}.current-band{align-items:flex-start;flex-direction:column}.link-actions{width:100%;flex-wrap:wrap}}
</style>
