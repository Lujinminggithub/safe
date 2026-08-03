<script setup lang="ts">
import { computed, onUnmounted, reactive, ref, watch } from 'vue'
import { useDlpStore, type DlpPolicy } from '@/stores/dlp'
import { useDlp } from '@/composables/useDlp'
import AppErrorDialog from '@/components/common/AppErrorDialog.vue'

type RuleKey =
  | 'fileExtensions'
  | 'processWhitelist'
  | 'blockedDomains'
  | 'blockedUrls'
  | 'blockedFtpCommands'
  | 'blockedFtpPaths'
  | 'blockedFtpContentPatterns'
  | 'blockedHttpHeaders'
  | 'blockedHttpTrailers'
  | 'blockedHttpBodyPatterns'
  | 'blockedJsonKeys'
  | 'blockedJsonPaths'
  | 'blockedJsonValues'

const store = useDlpStore()
const { init } = useDlp()
const saving = ref(false)
const saveMessage = ref('')
const errorDialog = reactive({ open: false, title: '', message: '' })
const portDraft = ref('')
const contentKeywordDraft = ref('')
const contentRegexDraft = ref('')
const dictionaryDraft = reactive({ name: '', terms: '', minMatches: 1 })
const edmDraft = reactive({ id: '', fields: '', minFieldMatches: 2 })
const idmHashDraft = ref('')
const labelDraft = reactive({ name: '', level: 1, patterns: '', minMatches: 1 })
const unifiedRuleDraft = reactive({
  name: '', priority: 100, action: 'block', channel: 'vmware', direction: 'outbound',
  processNames: '', userSids: '', userNames: '', groupSids: '', groupNames: '', sessionIds: '', publishers: '',
  processHashes: '', integrityLevels: '', signatureTrusted: 'any', classifications: '',
  minimumClassificationLevel: 0,
})
const quarantineEntries = ref<any[]>([])
const quarantineSearch = ref('')
const quarantineBusyId = ref<number | null>(null)
const policySourceStatus = ref<any>(null)
const policySourceRefreshing = ref(false)
const certificateStatus = ref<any>(null)
const certificateBusy = ref(false)
const endpointStatus = ref<any>(null)
const registryTargetDraft = reactive({ path: '', valueName: '', action: 'audit' as 'audit' | 'block' })
let quarantineTimer: ReturnType<typeof setInterval> | null = null
const drafts = reactive<Record<RuleKey, string>>({
  fileExtensions: '',
  processWhitelist: '',
  blockedDomains: '',
  blockedUrls: '',
  blockedFtpCommands: '',
  blockedFtpPaths: '',
  blockedFtpContentPatterns: '',
  blockedHttpHeaders: '',
  blockedHttpTrailers: '',
  blockedHttpBodyPatterns: '',
  blockedJsonKeys: '',
  blockedJsonPaths: '',
  blockedJsonValues: ''
})

const ruleGroups: ReadonlyArray<{ key: RuleKey; label: string; placeholder: string }> = [
  { key: 'processWhitelist', label: 'Process whitelist', placeholder: 'trusted.exe' },
  { key: 'fileExtensions', label: '受控文件扩展名', placeholder: '.docx' },
  { key: 'blockedDomains', label: '阻断域名', placeholder: 'example.com' },
  { key: 'blockedUrls', label: '阻断 URL', placeholder: '/private' },
  { key: 'blockedFtpCommands', label: '阻断 FTP 命令', placeholder: 'RETR' },
  { key: 'blockedFtpPaths', label: '阻断 FTP 路径', placeholder: '/confidential' },
  { key: 'blockedFtpContentPatterns', label: 'FTP 内容字符串', placeholder: 'secret' },
  { key: 'blockedHttpHeaders', label: '阻断 HTTP Header', placeholder: 'authorization' },
  { key: 'blockedHttpTrailers', label: '阻断 HTTP Trailer', placeholder: 'digest' },
  { key: 'blockedHttpBodyPatterns', label: 'HTTP Body 内容', placeholder: 'secret' },
  { key: 'blockedJsonKeys', label: 'JSON Key', placeholder: 'password' },
  { key: 'blockedJsonPaths', label: 'JSON Path', placeholder: 'users[*].password' },
  { key: 'blockedJsonValues', label: 'JSON Value', placeholder: 'secret' }
]

const fileActionOptions = [
  { value: 'none', label: 'Allow' },
  { value: 'log', label: 'Audit only' },
  { value: 'block', label: 'Block' },
  { value: 'quarantine', label: 'Quarantine' }
]
const networkActionOptions = [
  { value: 'none', label: 'Allow' },
  { value: 'log', label: 'Audit only' },
  { value: 'block', label: 'Block' }
]
const fileActionRows = [
  { key: 'create', label: 'Create' },
  { key: 'write', label: 'Write' },
  { key: 'read', label: 'Read' },
  { key: 'delete', label: 'Delete' },
  { key: 'rename', label: 'Rename' },
  { key: 'vmwareInbound', label: 'VMware inbound' }
]
const networkActionRows = [
  { key: 'http', label: 'HTTP' },
  { key: 'https', label: 'HTTPS' },
  { key: 'ftp', label: 'FTP' }
]
const contentFailureChannels = [
  { key: 'vmware', label: 'VMware outbound' },
  { key: 'networkShare', label: 'Network share' },
  { key: 'removable', label: 'Removable media' },
  { key: 'im', label: 'IM applications' },
  { key: 'cloudDrive', label: 'Cloud drive' },
] as const

const filteredQuarantineEntries = computed(() => {
  const search = quarantineSearch.value.trim().toLowerCase()
  if (!search) return quarantineEntries.value
  return quarantineEntries.value.filter((entry) =>
    String(entry.originalPath || '').toLowerCase().includes(search) ||
    String(entry.quarantinePath || '').toLowerCase().includes(search) ||
    String(entry.processName || '').toLowerCase().includes(search)
  )
})

function errorMessage(error: unknown, fallback: string): string {
  const message = typeof error === 'string'
    ? error
    : (error && typeof error === 'object' && 'message' in error ? String(error.message) : '')
  if (/object could not be cloned/i.test(message)) {
    return '策略数据无法传输，请重新打开当前页面后重试。'
  }
  return message || fallback
}

function showError(title: string, error: unknown, fallback: string) {
  errorDialog.title = title
  errorDialog.message = errorMessage(error, fallback)
  errorDialog.open = true
}

watch(
  () => store.status.lastError,
  (error) => {
    if (error) showError('驱动错误', error, '驱动操作失败')
  },
  { immediate: true }
)

async function loadQuarantineCatalog() {
  quarantineEntries.value = await window.saferAPI.dlp.getQuarantineCatalog({ limit: 500 })
}

async function runQuarantineAction(entry: any, action: 'restore' | 'purge') {
  const label = action === 'restore' ? '恢复到原始路径' : '永久删除隔离文件'
  if (!window.confirm(`${label}？\n${entry.originalPath}`)) return
  quarantineBusyId.value = entry.id
  saveMessage.value = ''
  try {
    const result = action === 'restore'
      ? await window.saferAPI.dlp.restoreQuarantineEntry(entry.id)
      : await window.saferAPI.dlp.purgeQuarantineEntry(entry.id)
    if (result?.success) {
      saveMessage.value = `${label}成功`
    } else {
      showError(`${label}失败`, result?.error, '未知错误')
    }
    await loadQuarantineCatalog()
  } catch (error) {
    showError(`${label}失败`, error, '未知错误')
  } finally {
    quarantineBusyId.value = null
  }
}

async function initializeView() {
  await init()
  await Promise.all([loadPolicySourceStatus(), loadCertificateStatus(), loadEndpointStatus()])
  await loadQuarantineCatalog()
  quarantineTimer = setInterval(() => { void loadQuarantineCatalog() }, 5000)
}

async function loadEndpointStatus() {
  try { endpointStatus.value = await window.saferAPI.dlp.getEndpointControlStatus() }
  catch (error) { endpointStatus.value = { nativeAvailable: false, error: errorMessage(error, 'Endpoint controls unavailable') } }
}

function csvInput(event: Event): string[] {
  return (event.target as HTMLInputElement).value.split(',').map((item) => item.trim()).filter(Boolean)
}

function addRegistryTarget() {
  const path = registryTargetDraft.path.trim()
  if (!path) return
  store.policy.endpointControls.registry.targets.push({
    path,
    valueName: registryTargetDraft.valueName.trim(),
    action: registryTargetDraft.action,
  })
  Object.assign(registryTargetDraft, { path: '', valueName: '', action: 'audit' })
}

async function loadCertificateStatus() {
  try { certificateStatus.value = await window.saferAPI.proxy.getCertificateStatus() }
  catch (error) { certificateStatus.value = { available: false, error: errorMessage(error, 'Certificate status unavailable') } }
}

async function runCertificateAction(action: 'rotate' | 'repair' | 'uninstall') {
  certificateBusy.value = true
  saveMessage.value = ''
  try {
    if (action === 'uninstall' && !window.confirm('Remove the PersonalSafer HTTPS inspection CA from this user account?')) return
    const result = action === 'rotate'
      ? await window.saferAPI.proxy.rotateCertificateAuthority()
      : action === 'repair'
        ? await window.saferAPI.proxy.repairCertificateAuthority()
        : await window.saferAPI.proxy.uninstallCertificateAuthority()
    saveMessage.value = action === 'uninstall' ? 'HTTPS inspection CA removed' : `HTTPS inspection CA ${action} completed`
    certificateStatus.value = action === 'uninstall'
      ? { available: true, exists: false, trustedRoot: false, trustedPublisher: false }
      : result
  } catch (error) {
    showError('HTTPS certificate operation failed', error, 'Certificate operation failed')
  } finally {
    certificateBusy.value = false
  }
}

async function loadPolicySourceStatus() {
  try { policySourceStatus.value = await window.saferAPI.dlp.getPolicySourceStatus() }
  catch (error) { policySourceStatus.value = { enabled: false, running: false, lastError: errorMessage(error, '策略源状态不可用') } }
}

async function refreshPolicySource() {
  policySourceRefreshing.value = true
  try {
    policySourceStatus.value = await window.saferAPI.dlp.refreshPolicySource()
    if (policySourceStatus.value?.lastError) {
      showError('中心策略刷新失败', policySourceStatus.value.lastError, '中心策略刷新失败')
    } else {
      await store.loadPolicy()
      saveMessage.value = `中心策略 generation ${policySourceStatus.value?.lastGeneration || '-'} 已同步`
    }
  } catch (error) {
    showError('中心策略刷新失败', error, '中心策略刷新失败')
  } finally {
    policySourceRefreshing.value = false
  }
}

function formatFileSize(value: number | null): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) return '-'
  if (value < 1024) return `${value} B`
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`
  return `${(value / (1024 * 1024)).toFixed(1)} MB`
}

void initializeView()

onUnmounted(() => {
  if (quarantineTimer) clearInterval(quarantineTimer)
})

async function toggleLoadDriver() {
  saveMessage.value = ''
  try {
    if (store.status.driverLoaded) {
      const result = await store.unloadDriver()
      if (!result?.success) showError('驱动卸载失败', result?.error, '驱动卸载失败')
    } else {
      const result = await store.loadDriver()
      if (!result?.success) {
        showError('驱动加载失败', result?.error, '驱动加载失败')
      } else if (result?.warning) {
        showError('驱动代理启动失败', result.warning, '驱动已加载，但代理未能启动')
      }
    }
  } catch (error) {
    showError(store.status.driverLoaded ? '驱动卸载失败' : '驱动加载失败', error, '驱动操作失败')
  }
}

function addRule(key: RuleKey) {
  const value = drafts[key].trim()
  if (!value || store.policy[key].includes(value)) return
  store.policy[key] = [...store.policy[key], value]
  drafts[key] = ''
}

function removeRule(key: RuleKey, index: number) {
  store.policy[key] = store.policy[key].filter((_item, itemIndex) => itemIndex !== index)
}

function addPort() {
  const port = Number(portDraft.value)
  if (!Number.isInteger(port) || port < 1 || port > 65535 || store.policy.blockedPorts.includes(port)) return
  store.policy.blockedPorts = [...store.policy.blockedPorts, port]
  portDraft.value = ''
}

function removePort(index: number) {
  store.policy.blockedPorts = store.policy.blockedPorts.filter((_item, itemIndex) => itemIndex !== index)
}

function addContentRule(kind: 'keywords' | 'regexPatterns', draft: string) {
  const value = draft.trim()
  if (!value || store.policy.fileContentInspection[kind].includes(value)) return
  store.policy.fileContentInspection[kind] = [...store.policy.fileContentInspection[kind], value]
  if (kind === 'keywords') contentKeywordDraft.value = ''
  else contentRegexDraft.value = ''
}

function removeContentRule(kind: 'keywords' | 'regexPatterns', index: number) {
  store.policy.fileContentInspection[kind] = store.policy.fileContentInspection[kind]
    .filter((_item, itemIndex) => itemIndex !== index)
}

function ruleId(prefix: string, value: string) {
  const normalized = value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')
  return `${prefix}-${normalized || Date.now()}`.slice(0, 64)
}

function addDictionary() {
  const name = dictionaryDraft.name.trim()
  const terms = dictionaryDraft.terms.split(',').map((item) => item.trim()).filter(Boolean)
  if (!name || terms.length === 0) return
  store.policy.fileContentInspection.dictionaries.push({
    id: ruleId('dictionary', name), name, terms, minMatches: Math.max(1, Number(dictionaryDraft.minMatches) || 1),
  })
  Object.assign(dictionaryDraft, { name: '', terms: '', minMatches: 1 })
}

function addEdmRecord() {
  const fields = edmDraft.fields.split(',').map((item) => item.trim()).filter(Boolean)
  if (!edmDraft.id.trim() || fields.length === 0) return
  store.policy.fileContentInspection.edmRecords.push({
    id: edmDraft.id.trim(), fields, minFieldMatches: Math.min(fields.length, Math.max(1, Number(edmDraft.minFieldMatches) || 1)),
  })
  Object.assign(edmDraft, { id: '', fields: '', minFieldMatches: 2 })
}

function addIdmHash() {
  const hash = idmHashDraft.value.trim().toLowerCase()
  if (!/^[a-f0-9]{64}$/.test(hash) || store.policy.fileContentInspection.idmHashes.includes(hash)) return
  store.policy.fileContentInspection.idmHashes.push(hash)
  idmHashDraft.value = ''
}

function addLabel() {
  const name = labelDraft.name.trim()
  const patterns = labelDraft.patterns.split(',').map((item) => item.trim()).filter(Boolean)
  if (!name || patterns.length === 0) return
  store.policy.fileContentInspection.labels.push({
    id: ruleId('label', name), name, level: Math.min(10, Math.max(1, Number(labelDraft.level) || 1)),
    patterns, minMatches: Math.max(1, Number(labelDraft.minMatches) || 1),
  })
  Object.assign(labelDraft, { name: '', level: 1, patterns: '', minMatches: 1 })
}

function commaValues(value: string): string[] {
  return value.split(',').map((item) => item.trim()).filter(Boolean)
}

function addUnifiedRule() {
  const name = unifiedRuleDraft.name.trim()
  if (!name) return
  store.policy.unifiedRules = [...store.policy.unifiedRules, {
    id: ruleId('matrix', name),
    name,
    enabled: true,
    priority: Number(unifiedRuleDraft.priority) || 0,
    subjects: {
      processNames: commaValues(unifiedRuleDraft.processNames),
      userSids: commaValues(unifiedRuleDraft.userSids),
      userNames: commaValues(unifiedRuleDraft.userNames),
      groupSids: commaValues(unifiedRuleDraft.groupSids),
      groupNames: commaValues(unifiedRuleDraft.groupNames),
      sessionIds: commaValues(unifiedRuleDraft.sessionIds).map(Number).filter(Number.isInteger),
      publishers: commaValues(unifiedRuleDraft.publishers),
      processHashes: commaValues(unifiedRuleDraft.processHashes).map((item) => item.toLowerCase()),
      integrityLevels: commaValues(unifiedRuleDraft.integrityLevels),
      signatureTrusted: unifiedRuleDraft.signatureTrusted === 'any'
        ? undefined
        : unifiedRuleDraft.signatureTrusted === 'trusted',
    },
    channels: unifiedRuleDraft.channel ? [unifiedRuleDraft.channel] : [],
    directions: unifiedRuleDraft.direction ? [unifiedRuleDraft.direction] : [],
    classifications: commaValues(unifiedRuleDraft.classifications),
    minimumClassificationLevel: Number(unifiedRuleDraft.minimumClassificationLevel) || undefined,
    action: unifiedRuleDraft.action,
  }]
  Object.assign(unifiedRuleDraft, {
    name: '', priority: 100, action: 'block', channel: 'vmware', direction: 'outbound',
    processNames: '', userSids: '', userNames: '', groupSids: '', groupNames: '', sessionIds: '', publishers: '',
    processHashes: '', integrityLevels: '', signatureTrusted: 'any', classifications: '',
    minimumClassificationLevel: 0,
  })
}

function removeUnifiedRule(index: number) {
  store.policy.unifiedRules = store.policy.unifiedRules.filter((_rule, ruleIndex) => ruleIndex !== index)
}

async function savePolicy() {
  saving.value = true
  saveMessage.value = ''
  try {
    const policy: DlpPolicy = {
      ...store.policy,
      fileActions: { ...store.policy.fileActions },
      networkActions: { ...store.policy.networkActions }
    }
    const result = await store.savePolicy(policy)
    if (result?.success) {
      saveMessage.value = result?.warning || '策略已保存并通过内核回读验证'
    } else {
      showError('策略保存失败', result?.error, '策略保存失败')
    }
  } catch (error) {
    showError('策略保存失败', error, '策略保存失败')
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <div class="dlp-panel">
    <section class="status-section">
      <div class="section-heading">
        <h2>DLP 防护状态</h2>
        <button class="driver-button" :class="{ danger: store.status.driverLoaded }" :disabled="store.operationPending" @click="toggleLoadDriver">
          {{ store.operationPending ? '处理中...' : (store.status.driverLoaded ? '卸载驱动' : '加载驱动') }}
        </button>
      </div>

      <div class="status-grid">
        <div class="status-card">
          <span class="status-dot" :class="{ active: store.status.driverLoaded }" />
          <div>
            <div class="status-label">内核驱动</div>
            <div class="status-value">{{ store.status.driverLoaded ? '已加载' : '未加载' }}</div>
          </div>
        </div>
        <div class="status-card">
          <span class="status-dot" :class="{ active: store.status.fileFilterActive }" />
          <div>
            <div class="status-label">文件过滤</div>
            <div class="status-value">{{ store.status.fileFilterActive ? '监控中' : '未激活' }}</div>
          </div>
        </div>
        <div class="status-card">
          <span class="status-dot" :class="{ active: store.status.networkFilterActive }" />
          <div>
            <div class="status-label">网络过滤</div>
            <div class="status-value">{{ store.status.networkFilterActive ? '监控中' : '未激活' }}</div>
          </div>
        </div>
      </div>
    </section>

    <section class="status-section">
      <div class="section-heading">
        <h2>HTTPS inspection CA</h2>
        <div class="certificate-actions">
          <button class="driver-button" :disabled="certificateBusy" @click="runCertificateAction('repair')">Repair</button>
          <button class="driver-button" :disabled="certificateBusy" @click="runCertificateAction('rotate')">Rotate</button>
          <button class="driver-button danger" :disabled="certificateBusy || !certificateStatus?.exists" @click="runCertificateAction('uninstall')">Remove</button>
        </div>
      </div>
      <div class="source-status-grid">
        <div><span>Certificate</span><strong>{{ certificateStatus?.exists ? 'Installed' : 'Not installed' }}</strong></div>
        <div><span>Trust stores</span><strong>{{ certificateStatus?.trustedRoot && certificateStatus?.trustedPublisher ? 'Healthy' : 'Repair required' }}</strong></div>
        <div><span>Expires</span><strong>{{ certificateStatus?.notAfter ? new Date(certificateStatus.notAfter).toLocaleDateString() : '-' }}</strong></div>
        <div class="source-error"><span>Thumbprint</span><strong>{{ certificateStatus?.thumbprint || certificateStatus?.error || '-' }}</strong></div>
      </div>
    </section>

    <section class="status-section">
      <div class="section-heading">
        <h2>中心策略源</h2>
        <button class="driver-button" :disabled="policySourceRefreshing || !policySourceStatus?.enabled" @click="refreshPolicySource">
          {{ policySourceRefreshing ? '同步中...' : '立即同步' }}
        </button>
      </div>
      <div class="source-status-grid">
        <div><span>状态</span><strong>{{ policySourceStatus?.enabled ? (policySourceStatus?.running ? '运行中' : '已配置') : '未配置' }}</strong></div>
        <div><span>策略 generation</span><strong>{{ policySourceStatus?.lastGeneration ?? '-' }}</strong></div>
        <div><span>上次成功</span><strong>{{ policySourceStatus?.lastSuccessAt ? new Date(policySourceStatus.lastSuccessAt).toLocaleString('zh-CN') : '-' }}</strong></div>
        <div class="source-error"><span>最近错误</span><strong>{{ policySourceStatus?.lastError || '无' }}</strong></div>
      </div>
    </section>

    <section class="policy-section">
      <div class="section-heading">
        <h2>防护策略</h2>
        <button class="save-button" :disabled="saving" @click="savePolicy">
          {{ saving ? '保存中' : '保存策略' }}
        </button>
      </div>

      <div class="switch-grid">
        <label class="switch-row">
          <input v-model="store.policy.fileFilterEnabled" type="checkbox">
          <span>文件过滤防护</span>
        </label>
        <label class="switch-row">
          <input v-model="store.policy.networkFilterEnabled" type="checkbox">
          <span>网络过滤防护</span>
        </label>
        <label class="switch-row compact">
          <input v-model="store.policy.auditEnabled" type="checkbox">
          <span>审计日志</span>
        </label>
      </div>

      <div class="endpoint-policy">
        <div class="action-policy-title">Endpoint channel controls</div>
        <div class="endpoint-grid">
          <div class="endpoint-group">
            <label class="switch-row compact"><input v-model="store.policy.endpointControls.usb.enabled" type="checkbox"><span>USB device control</span></label>
            <label class="switch-row compact"><input v-model="store.policy.endpointControls.usb.blockUnlisted" type="checkbox"><span>Block devices outside whitelist</span></label>
            <label><span>Device instance whitelist</span><input :value="store.policy.endpointControls.usb.allowedInstanceIds.join(', ')" placeholder="USBSTOR\\..." @change="store.policy.endpointControls.usb.allowedInstanceIds = csvInput($event)"></label>
            <label><span>VID/PID whitelist</span><input :value="store.policy.endpointControls.usb.allowedVidPids.join(', ')" placeholder="0781:5581" @change="store.policy.endpointControls.usb.allowedVidPids = csvInput($event)"></label>
            <label><span>Serial whitelist</span><input :value="store.policy.endpointControls.usb.allowedSerialNumbers.join(', ')" placeholder="device serial" @change="store.policy.endpointControls.usb.allowedSerialNumbers = csvInput($event)"></label>
            <div class="endpoint-devices">{{ endpointStatus?.usbDevices?.length || 0 }} connected USB storage device(s)</div>
          </div>
          <div class="endpoint-group">
            <label class="switch-row compact"><input v-model="store.policy.endpointControls.print.enabled" type="checkbox"><span>Print job control</span></label>
            <label><span>Blocked printers</span><input :value="store.policy.endpointControls.print.blockedPrinterNames.join(', ')" placeholder="printer names" @change="store.policy.endpointControls.print.blockedPrinterNames = csvInput($event)"></label>
            <label><span>Blocked document patterns</span><input :value="store.policy.endpointControls.print.blockedDocumentPatterns.join(', ')" placeholder="confidential, secret" @change="store.policy.endpointControls.print.blockedDocumentPatterns = csvInput($event)"></label>
            <label class="switch-row compact"><input v-model="store.policy.endpointControls.print.inspectDocumentFiles" type="checkbox"><span>Inspect source document when available</span></label>
            <label class="switch-row compact"><input v-model="store.policy.endpointControls.print.blockWhenContentUnavailable" type="checkbox"><span>Block when print content is unavailable</span></label>
          </div>
          <div class="endpoint-group">
            <label class="switch-row compact"><input v-model="store.policy.endpointControls.clipboard.enabled" type="checkbox"><span>Clipboard control</span></label>
            <label><span>Blocked text patterns</span><input :value="store.policy.endpointControls.clipboard.blockedTextPatterns.join(', ')" placeholder="confidential, secret" @change="store.policy.endpointControls.clipboard.blockedTextPatterns = csvInput($event)"></label>
            <label class="switch-row compact"><input v-model="store.policy.endpointControls.clipboard.inspectFiles" type="checkbox"><span>Inspect clipboard files</span></label>
            <label class="switch-row compact"><input v-model="store.policy.endpointControls.clipboard.blockFiles" type="checkbox"><span>Block all file clipboard data</span></label>
            <label class="switch-row compact"><input v-model="store.policy.endpointControls.clipboard.blockImages" type="checkbox"><span>Block image clipboard data</span></label>
          </div>
          <div class="endpoint-group">
            <label class="switch-row compact"><input v-model="store.policy.endpointControls.screenshot.enabled" type="checkbox"><span>Screenshot control</span></label>
            <label class="switch-row compact"><input v-model="store.policy.endpointControls.screenshot.block" type="checkbox"><span>Block screenshots when sensitive content matches</span></label>
            <div class="endpoint-devices">Content monitoring: {{ endpointStatus?.screenshotContentMonitoring ? 'active' : 'inactive' }}</div>
          </div>
        </div>
        <div class="registry-policy">
          <label class="switch-row compact"><input v-model="store.policy.endpointControls.registry.enabled" type="checkbox"><span>Registry target control</span></label>
          <div v-for="(target, index) in store.policy.endpointControls.registry.targets" :key="`${target.path}:${target.valueName}`" class="registry-target-row">
            <span>{{ target.path }} {{ target.valueName ? `| ${target.valueName}` : '' }}</span><strong>{{ target.action }}</strong><button type="button" @click="store.policy.endpointControls.registry.targets.splice(index, 1)">x</button>
          </div>
          <div class="registry-target-editor"><input v-model="registryTargetDraft.path" placeholder="HKLM\\Software\\Vendor"><input v-model="registryTargetDraft.valueName" placeholder="Value name (optional)"><select v-model="registryTargetDraft.action"><option value="audit">Audit</option><option value="block">Block</option></select><button type="button" @click="addRegistryTarget">Add</button></div>
        </div>
      </div>

      <div class="endpoint-policy">
        <div class="action-policy-title">IM and cloud-drive egress</div>
        <div class="endpoint-grid">
          <div class="endpoint-group">
            <label class="switch-row compact"><input v-model="store.policy.applicationControl.enabled" type="checkbox"><span>Application-aware file control</span></label>
            <label><span>IM process names</span><input :value="store.policy.applicationControl.imProcessNames.join(', ')" placeholder="WeChat.exe, QQ.exe" @change="store.policy.applicationControl.imProcessNames = csvInput($event)"></label>
            <label><span>Trusted IM publishers</span><input :value="store.policy.applicationControl.imTrustedPublishers.join(', ')" placeholder="Tencent" @change="store.policy.applicationControl.imTrustedPublishers = csvInput($event)"></label>
            <label class="switch-row compact"><input v-model="store.policy.applicationControl.imNetworkFallbackBlock" type="checkbox"><span>Block all IM network traffic when inspection is unavailable</span></label>
          </div>
          <div class="endpoint-group">
            <label><span>Cloud-drive process names</span><input :value="store.policy.applicationControl.cloudProcessNames.join(', ')" placeholder="BaiduNetdisk.exe, OneDrive.exe" @change="store.policy.applicationControl.cloudProcessNames = csvInput($event)"></label>
            <label><span>Trusted cloud publishers</span><input :value="store.policy.applicationControl.cloudTrustedPublishers.join(', ')" placeholder="Microsoft, Dropbox" @change="store.policy.applicationControl.cloudTrustedPublishers = csvInput($event)"></label>
            <label><span>Sync directories</span><input :value="store.policy.applicationControl.syncDirectories.join(', ')" placeholder="C:\\Users\\name\\OneDrive" @change="store.policy.applicationControl.syncDirectories = csvInput($event)"></label>
            <label class="switch-row compact"><input v-model="store.policy.applicationControl.autoDiscoverSyncDirectories" type="checkbox"><span>Automatically discover known sync directories</span></label>
            <label class="switch-row compact"><input v-model="store.policy.applicationControl.cloudNetworkFallbackBlock" type="checkbox"><span>Block all cloud-client network traffic when inspection is unavailable</span></label>
          </div>
        </div>
      </div>

      <div class="endpoint-policy">
        <div class="action-policy-title">HTTPS application compatibility</div>
        <div class="endpoint-grid">
          <div class="endpoint-group">
            <label><span>Compatibility mode</span><select v-model="store.policy.httpsInspection.compatibilityMode"><option value="strict">Strict inspection</option><option value="explicit-bypass">Explicit bypass list</option></select></label>
            <label><span>Certificate pinning / mTLS bypass domains</span><input :value="store.policy.httpsInspection.bypassDomains.join(', ')" placeholder="pinned.example.com" @change="store.policy.httpsInspection.bypassDomains = csvInput($event)"></label>
          </div>
          <div class="endpoint-group">
            <label><span>Compatibility bypass processes</span><input :value="store.policy.httpsInspection.bypassProcessNames.join(', ')" placeholder="legacy-client.exe" @change="store.policy.httpsInspection.bypassProcessNames = csvInput($event)"></label>
            <div class="endpoint-devices">Bypassed TLS is audited but its encrypted content cannot be inspected.</div>
          </div>
        </div>
      </div>

      <div class="action-policy-grid">
        <div class="action-policy-group">
          <div class="action-policy-title">File actions</div>
          <label v-for="item in fileActionRows" :key="item.key" class="action-policy-row">
            <span>{{ item.label }}</span>
            <select v-model="store.policy.fileActions[item.key]">
              <option v-for="option in fileActionOptions" :key="option.value" :value="option.value">{{ option.label }}</option>
            </select>
          </label>
        </div>
        <div class="action-policy-group">
          <div class="action-policy-title">Network actions</div>
          <label v-for="item in networkActionRows" :key="item.key" class="action-policy-row">
            <span>{{ item.label }}</span>
            <select v-model="store.policy.networkActions[item.key]">
              <option v-for="option in networkActionOptions" :key="option.value" :value="option.value">{{ option.label }}</option>
            </select>
          </label>
        </div>
      </div>

      <div class="matrix-policy">
        <div class="action-policy-title">身份、分类与通道规则</div>
        <div v-if="store.policy.unifiedRules.length" class="matrix-rule-list">
          <div v-for="(rule, index) in store.policy.unifiedRules" :key="rule.id" class="matrix-rule-row">
            <label><input v-model="rule.enabled" type="checkbox"><span>{{ rule.name }}</span></label>
            <span>P{{ rule.priority }}</span><span>{{ rule.channels?.join(', ') || '全部通道' }}</span>
            <span>{{ rule.directions?.join(', ') || '全部方向' }}</span><strong>{{ rule.action }}</strong>
            <button type="button" title="删除规则" aria-label="删除规则" @click="removeUnifiedRule(index)">×</button>
          </div>
        </div>
        <div class="matrix-rule-editor">
          <input v-model="unifiedRuleDraft.name" placeholder="规则名称">
          <input v-model.number="unifiedRuleDraft.priority" type="number" min="-100000" max="100000" placeholder="优先级">
          <select v-model="unifiedRuleDraft.action"><option value="allow">允许</option><option value="audit">审计</option><option value="block">阻断</option><option value="quarantine">隔离</option></select>
          <select v-model="unifiedRuleDraft.channel"><option value="">全部通道</option><option value="local">本地文件</option><option value="vmware">VMware</option><option value="network_share">网络共享</option><option value="removable">可移动介质</option><option value="im">即时通讯</option><option value="cloud_drive">网盘</option><option value="network">网络</option><option value="usb">USB 设备</option><option value="print">打印</option><option value="clipboard">剪贴板</option><option value="screenshot">截屏</option><option value="registry">注册表</option></select>
          <select v-model="unifiedRuleDraft.direction"><option value="">全部方向</option><option value="local">本地</option><option value="inbound">入站</option><option value="outbound">出站</option></select>
          <select v-model="unifiedRuleDraft.signatureTrusted"><option value="any">任意签名状态</option><option value="trusted">可信签名</option><option value="untrusted">未签名或不可信</option></select>
          <input v-model="unifiedRuleDraft.processNames" placeholder="进程名，逗号分隔">
          <input v-model="unifiedRuleDraft.userSids" placeholder="用户 SID，逗号分隔">
          <input v-model="unifiedRuleDraft.userNames" placeholder="用户 DOMAIN\\name，逗号分隔">
          <input v-model="unifiedRuleDraft.groupSids" placeholder="组 SID，逗号分隔">
          <input v-model="unifiedRuleDraft.groupNames" placeholder="AD/本地组名称，逗号分隔">
          <input v-model="unifiedRuleDraft.sessionIds" placeholder="会话 ID，逗号分隔">
          <input v-model="unifiedRuleDraft.publishers" placeholder="签名发布者，逗号分隔">
          <input v-model="unifiedRuleDraft.processHashes" placeholder="进程 SHA-256，逗号分隔">
          <input v-model="unifiedRuleDraft.integrityLevels" placeholder="完整性级别：medium,high">
          <input v-model="unifiedRuleDraft.classifications" placeholder="内容分类，逗号分隔">
          <input v-model.number="unifiedRuleDraft.minimumClassificationLevel" type="number" min="0" max="10" placeholder="最低分类级别">
          <button type="button" :disabled="!unifiedRuleDraft.name.trim()" @click="addUnifiedRule">添加规则</button>
        </div>
      </div>

      <div class="content-policy">
        <label class="switch-row">
          <input v-model="store.policy.fileContentInspection.enabled" type="checkbox">
          <span>File content inspection</span>
        </label>
        <label class="content-control">
          <span>Broker timeout (s)</span>
          <input v-model.number="store.policy.fileContentInspection.brokerTimeoutSeconds" type="number" min="1" max="60">
        </label>
        <label class="content-control">
          <span>Match action</span>
          <select v-model="store.policy.fileContentInspection.matchAction">
            <option value="log">Audit only</option>
            <option value="block">Block</option>
            <option value="quarantine">Quarantine</option>
          </select>
        </label>
        <label class="content-control">
          <span>Timeout (ms)</span>
          <input v-model.number="store.policy.fileContentInspection.timeoutMs" type="number" min="100" max="60000">
        </label>
        <label class="switch-row compact">
          <input v-model="store.policy.fileContentInspection.ocr.enabled" type="checkbox">
          <span>OCR (English / Simplified Chinese)</span>
        </label>
        <label class="content-control">
          <span>OCR confidence</span>
          <input v-model.number="store.policy.fileContentInspection.ocr.minConfidence" type="number" min="0" max="100">
        </label>
      </div>

      <div class="content-channel-policy">
        <label class="content-control"><span>Source limit (MiB)</span><input :value="Math.round(store.policy.fileContentInspection.limits.maxSourceBytes / 1048576)" type="number" min="1" max="128" @input="store.policy.fileContentInspection.limits.maxSourceBytes = Number(($event.target as HTMLInputElement).value) * 1048576"></label>
        <label class="content-control"><span>Expanded limit (MiB)</span><input :value="Math.round(store.policy.fileContentInspection.limits.maxExpandedBytes / 1048576)" type="number" min="1" max="256" @input="store.policy.fileContentInspection.limits.maxExpandedBytes = Number(($event.target as HTMLInputElement).value) * 1048576"></label>
        <label class="content-control"><span>Archive entries</span><input v-model.number="store.policy.fileContentInspection.limits.maxArchiveEntries" type="number" min="1" max="4096"></label>
        <label class="content-control"><span>PDF pages</span><input v-model.number="store.policy.fileContentInspection.limits.maxPdfPages" type="number" min="1" max="1000"></label>
      </div>

      <div class="content-channel-policy">
        <label v-for="item in contentFailureChannels" :key="item.key" class="content-control">
          <span>{{ item.label }} failure</span>
          <select v-model="store.policy.fileContentInspection.failureModeByChannel[item.key]">
            <option value="log">Audit only</option>
            <option value="block">Block</option>
          </select>
        </label>
      </div>

      <div class="rules content-rules">
        <div class="rule-row">
          <div class="rule-label">Dictionaries</div>
          <div class="rule-editor">
            <div class="rule-tags"><span v-for="(item, index) in store.policy.fileContentInspection.dictionaries" :key="item.id" class="rule-tag">{{ item.name }} ({{ item.terms.length }})<button title="Delete" @click="store.policy.fileContentInspection.dictionaries.splice(index, 1)">x</button></span></div>
            <div class="rule-input"><input v-model="dictionaryDraft.name" placeholder="Financial"><input v-model="dictionaryDraft.terms" placeholder="account,card,customer"><input v-model.number="dictionaryDraft.minMatches" type="number" min="1"><button @click="addDictionary">Add</button></div>
          </div>
        </div>
        <div class="rule-row">
          <div class="rule-label">EDM records</div>
          <div class="rule-editor">
            <div class="rule-tags"><span v-for="(item, index) in store.policy.fileContentInspection.edmRecords" :key="item.id" class="rule-tag">{{ item.id }} ({{ item.fields.length }})<button title="Delete" @click="store.policy.fileContentInspection.edmRecords.splice(index, 1)">x</button></span></div>
            <div class="rule-input"><input v-model="edmDraft.id" placeholder="customer-001"><input v-model="edmDraft.fields" placeholder="name,id,email"><input v-model.number="edmDraft.minFieldMatches" type="number" min="1"><button @click="addEdmRecord">Add</button></div>
          </div>
        </div>
        <div class="rule-row">
          <div class="rule-label">IDM SHA-256</div>
          <div class="rule-editor"><div class="rule-tags"><span v-for="(item, index) in store.policy.fileContentInspection.idmHashes" :key="item" class="rule-tag">{{ item.slice(0, 12) }}...<button title="Delete" @click="store.policy.fileContentInspection.idmHashes.splice(index, 1)">x</button></span></div><div class="rule-input"><input v-model="idmHashDraft" placeholder="64-character SHA-256"><button @click="addIdmHash">Add</button></div></div>
        </div>
        <div class="rule-row">
          <div class="rule-label">Classification labels</div>
          <div class="rule-editor">
            <div class="rule-tags"><span v-for="(item, index) in store.policy.fileContentInspection.labels" :key="item.id" class="rule-tag">L{{ item.level }} {{ item.name }}<button title="Delete" @click="store.policy.fileContentInspection.labels.splice(index, 1)">x</button></span></div>
            <div class="rule-input"><input v-model="labelDraft.name" placeholder="Restricted"><input v-model.number="labelDraft.level" type="number" min="1" max="10"><input v-model="labelDraft.patterns" placeholder="confidential,internal only"><button @click="addLabel">Add</button></div>
          </div>
        </div>
      </div>

      <div class="rules content-rules">
        <div class="rule-row">
          <div class="rule-label">Content keywords</div>
          <div class="rule-editor">
            <div class="rule-tags">
              <span v-for="(item, index) in store.policy.fileContentInspection.keywords" :key="`content-keyword-${index}`" class="rule-tag">
                {{ item }}
                <button title="Delete" @click="removeContentRule('keywords', index)">x</button>
              </span>
            </div>
            <div class="rule-input">
              <input v-model="contentKeywordDraft" placeholder="confidential" @keyup.enter="addContentRule('keywords', contentKeywordDraft)">
              <button :disabled="!contentKeywordDraft.trim()" @click="addContentRule('keywords', contentKeywordDraft)">Add</button>
            </div>
          </div>
        </div>
        <div class="rule-row">
          <div class="rule-label">Content regex</div>
          <div class="rule-editor">
            <div class="rule-tags">
              <span v-for="(item, index) in store.policy.fileContentInspection.regexPatterns" :key="`content-regex-${index}`" class="rule-tag">
                {{ item }}
                <button title="Delete" @click="removeContentRule('regexPatterns', index)">x</button>
              </span>
            </div>
            <div class="rule-input">
              <input v-model="contentRegexDraft" placeholder="SECRET-[0-9]+" @keyup.enter="addContentRule('regexPatterns', contentRegexDraft)">
              <button :disabled="!contentRegexDraft.trim()" @click="addContentRule('regexPatterns', contentRegexDraft)">Add</button>
            </div>
          </div>
        </div>
      </div>

      <div class="rules">
        <div class="rule-row">
          <div class="rule-label">阻断端口</div>
          <div class="rule-editor">
            <div class="rule-tags">
              <span v-for="(port, index) in store.policy.blockedPorts" :key="`port-${port}-${index}`" class="rule-tag">
                {{ port }}
                <button :aria-label="`删除端口 ${port}`" title="删除" @click="removePort(index)">×</button>
              </span>
            </div>
            <div class="rule-input">
              <input v-model="portDraft" type="number" min="1" max="65535" placeholder="443" @keyup.enter="addPort">
              <button :disabled="!portDraft" @click="addPort">添加</button>
            </div>
          </div>
        </div>
        <div v-for="group in ruleGroups" :key="group.key" class="rule-row">
          <div class="rule-label">{{ group.label }}</div>
          <div class="rule-editor">
            <div class="rule-tags">
              <span v-for="(item, index) in store.policy[group.key]" :key="`${group.key}-${item}-${index}`" class="rule-tag">
                {{ item }}
                <button :aria-label="`删除 ${item}`" title="删除" @click="removeRule(group.key, index)">×</button>
              </span>
            </div>
            <div class="rule-input">
              <input v-model="drafts[group.key]" :placeholder="group.placeholder" @keyup.enter="addRule(group.key)">
              <button :disabled="!drafts[group.key].trim()" @click="addRule(group.key)">添加</button>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section class="quarantine-section">
      <div class="section-heading quarantine-heading">
        <h2>隔离目录</h2>
        <div class="catalog-actions">
          <input v-model="quarantineSearch" type="search" placeholder="搜索路径或进程">
          <button class="refresh-button" @click="loadQuarantineCatalog">刷新</button>
        </div>
      </div>
      <div class="catalog-table-wrapper">
        <table class="catalog-table">
          <thead>
            <tr>
              <th>原始路径</th>
              <th>隔离路径</th>
              <th>进程</th>
              <th>大小</th>
              <th>状态</th>
              <th>最近更新</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="entry in filteredQuarantineEntries" :key="entry.id">
              <td class="path-cell" :title="entry.originalPath">{{ entry.originalPath }}</td>
              <td class="path-cell" :title="entry.quarantinePath">{{ entry.quarantinePath }}</td>
              <td>{{ entry.processName }} ({{ entry.pid }})</td>
              <td>{{ formatFileSize(entry.size) }}</td>
              <td><span class="catalog-status" :class="entry.status">{{ entry.status === 'present' ? '存在' : '缺失' }}</span></td>
              <td>{{ new Date(entry.lastSeenAt).toLocaleString('zh-CN') }}</td>
              <td class="row-actions">
                <button title="恢复到原始路径" :disabled="entry.status !== 'present' || quarantineBusyId !== null" @click="runQuarantineAction(entry, 'restore')">恢复</button>
                <button class="danger" title="永久删除隔离文件" :disabled="entry.status !== 'present' || quarantineBusyId !== null" @click="runQuarantineAction(entry, 'purge')">删除</button>
              </td>
            </tr>
            <tr v-if="filteredQuarantineEntries.length === 0">
              <td colspan="7" class="catalog-empty">暂无隔离记录</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <div v-if="saveMessage" class="message">{{ saveMessage }}</div>
    <AppErrorDialog
      :open="errorDialog.open"
      :title="errorDialog.title"
      :message="errorDialog.message"
      @close="errorDialog.open = false"
    />
  </div>
</template>

<style scoped>
.dlp-panel { display: flex; flex-direction: column; gap: 20px; max-width: 1120px; margin: 0 auto; color: #e6edf5; }
.status-section, .policy-section, .quarantine-section { border: 1px solid #29354a; background: #151d2b; }
.section-heading { min-height: 52px; display: flex; align-items: center; justify-content: space-between; padding: 0 18px; border-bottom: 1px solid #29354a; }
.section-heading h2 { margin: 0; font-size: 15px; font-weight: 650; letter-spacing: 0; }
button, input, select { font: inherit; }
.driver-button, .save-button { height: 32px; padding: 0 14px; border: 1px solid #397a91; background: #16475a; color: #dff8ff; cursor: pointer; }
.driver-button.danger { border-color: #81434b; background: #4f252c; color: #ffdfe2; }
.certificate-actions { display: flex; gap: 8px; }
button:disabled { cursor: not-allowed; opacity: .48; }
.row-actions { display: flex; gap: 6px; white-space: nowrap; }
.row-actions button { height: 28px; padding: 0 9px; border: 1px solid #397a91; background: #16475a; color: #dff8ff; cursor: pointer; }
.row-actions button.danger { border-color: #81434b; background: #4f252c; color: #ffdfe2; }
.status-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 1px; background: #29354a; }
.status-card { min-height: 82px; display: flex; align-items: center; gap: 12px; padding: 0 18px; background: #151d2b; }
.status-dot { width: 10px; height: 10px; flex: 0 0 auto; border-radius: 50%; background: #697386; box-shadow: 0 0 0 4px rgba(105,115,134,.12); }
.status-dot.active { background: #40c786; box-shadow: 0 0 0 4px rgba(64,199,134,.13); }
.status-label { margin-bottom: 4px; color: #8f9caf; font-size: 12px; }
.status-value { color: #eef4fb; font-size: 15px; font-weight: 600; }
.source-status-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); }
.source-status-grid > div { min-height: 66px; padding: 13px 18px; border-right: 1px solid #29354a; }
.source-status-grid span { display: block; margin-bottom: 6px; color: #8f9caf; font-size: 11px; }
.source-status-grid strong { display: block; color: #eef4fb; font-size: 13px; font-weight: 600; overflow-wrap: anywhere; }
.source-status-grid .source-error { grid-column: 1 / -1; border-top: 1px solid #29354a; border-right: 0; }
.matrix-policy { padding: 16px 18px; border-bottom: 1px solid #29354a; }
.endpoint-policy { padding: 16px 18px; border-bottom: 1px solid #29354a; }
.endpoint-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; margin-top: 12px; }
.endpoint-group { display: flex; flex-direction: column; gap: 9px; padding: 12px; border: 1px solid #29354a; background: #111927; }
.endpoint-group > label:not(.switch-row) { display: grid; gap: 5px; color: #8f9caf; font-size: 11px; }
.endpoint-group input[type="text"], .endpoint-group > label:not(.switch-row) input { min-width: 0; height: 32px; padding: 0 9px; border: 1px solid #35445b; background: #101827; color: #dce6f1; }
.endpoint-devices { color: #8f9caf; font-size: 11px; overflow-wrap: anywhere; }
.registry-policy { margin-top: 12px; border-top: 1px solid #29354a; padding-top: 12px; }
.registry-target-row { display: grid; grid-template-columns: minmax(0, 1fr) 64px 28px; align-items: center; gap: 8px; min-height: 34px; border-bottom: 1px solid #253146; font-size: 12px; }
.registry-target-row span { overflow-wrap: anywhere; }.registry-target-row strong { color: #7ed6a8; }.registry-target-row button { border: 0; background: transparent; color: #aebccc; cursor: pointer; }
.registry-target-editor { display: grid; grid-template-columns: 2fr 1fr 90px 64px; gap: 8px; margin-top: 10px; }.registry-target-editor input,.registry-target-editor select,.registry-target-editor button { min-width: 0; height: 32px; padding: 0 8px; border: 1px solid #35445b; background: #101827; color: #dce6f1; }
.matrix-rule-list { margin-top: 11px; border-top: 1px solid #29354a; }
.matrix-rule-row { min-height: 39px; display: grid; grid-template-columns: minmax(160px, 1.5fr) 52px minmax(100px, 1fr) minmax(90px, 1fr) 74px 32px; align-items: center; gap: 8px; border-bottom: 1px solid #253146; color: #aebccc; font-size: 12px; }
.matrix-rule-row label { display: flex; align-items: center; gap: 8px; min-width: 0; color: #e6edf5; }
.matrix-rule-row label span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.matrix-rule-row strong { color: #7ed6a8; font-weight: 650; }
.matrix-rule-row button { width: 28px; height: 28px; border: 0; background: transparent; color: #aebccc; cursor: pointer; font-size: 18px; }
.matrix-rule-editor { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px; margin-top: 12px; }
.matrix-rule-editor input, .matrix-rule-editor select { width: 100%; min-width: 0; height: 32px; padding: 0 9px; border: 1px solid #35445b; background: #101827; color: #dce6f1; }
.matrix-rule-editor button { height: 32px; border: 1px solid #397a91; background: #16475a; color: #dff8ff; cursor: pointer; }
.switch-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); border-bottom: 1px solid #29354a; }
.switch-row { min-height: 58px; display: grid; grid-template-columns: auto 1fr; align-items: center; gap: 9px; padding: 0 16px; border-right: 1px solid #29354a; font-size: 13px; }
.switch-row:last-child { border-right: 0; }
.switch-row.compact { grid-template-columns: auto 1fr; }
.switch-row input { accent-color: #37a9c8; }
.switch-row select { height: 30px; border: 1px solid #34445d; background: #101725; color: #dbe5ef; padding: 0 8px; }
.action-policy-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); border-bottom: 1px solid #29354a; }
.action-policy-group { padding: 14px 18px; border-right: 1px solid #29354a; }
.action-policy-group:last-child { border-right: 0; }
.action-policy-title { margin-bottom: 8px; color: #8f9caf; font-size: 12px; }
.action-policy-row { min-height: 36px; display: grid; grid-template-columns: minmax(0, 1fr) 128px; align-items: center; gap: 12px; font-size: 13px; }
.action-policy-row select { height: 30px; border: 1px solid #34445d; background: #101725; color: #dbe5ef; padding: 0 8px; }
.rules { display: flex; flex-direction: column; }
.content-policy { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); border-bottom: 1px solid #29354a; }
.content-channel-policy { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); border-bottom: 1px solid #29354a; }
.content-control { min-height: 58px; display: grid; grid-template-columns: 1fr; align-content: center; gap: 4px; padding: 0 16px; border-left: 1px solid #29354a; color: #a8b5c7; font-size: 12px; }
.content-control select, .content-control input { height: 30px; box-sizing: border-box; border: 1px solid #34445d; background: #101725; color: #dbe5ef; padding: 0 8px; }
.content-rules { border-bottom: 1px solid #29354a; }
.rule-row { display: grid; grid-template-columns: 170px minmax(0, 1fr); gap: 16px; padding: 14px 18px; border-bottom: 1px solid #222e40; }
.rule-row:last-child { border-bottom: 0; }
.rule-label { padding-top: 7px; color: #a8b5c7; font-size: 13px; }
.rule-editor { min-width: 0; display: flex; flex-direction: column; gap: 8px; }
.rule-tags { min-height: 25px; display: flex; flex-wrap: wrap; gap: 6px; }
.rule-tag { max-width: 100%; display: inline-flex; align-items: center; gap: 6px; padding: 4px 7px 4px 9px; border: 1px solid #34566b; background: #142d3a; color: #bdeafa; font-size: 12px; overflow-wrap: anywhere; }
.rule-tag button { width: 18px; height: 18px; padding: 0; border: 0; background: transparent; color: #91a7b3; cursor: pointer; font-size: 16px; line-height: 16px; }
.rule-tag button:hover { color: #ff8e97; }
.rule-input { display: grid; grid-template-columns: minmax(0, 1fr) 62px; max-width: 520px; }
.rule-input input { min-width: 0; height: 31px; box-sizing: border-box; border: 1px solid #34445d; border-right: 0; background: #101725; color: #e6edf5; padding: 0 10px; outline: none; }
.rule-input input:focus { border-color: #3c9bb5; }
.rule-input button { border: 1px solid #397a91; background: #16475a; color: #dff8ff; cursor: pointer; }
.message { padding: 11px 14px; border: 1px solid #315b4b; background: #163126; color: #9ce0bd; font-size: 13px; }
.message.error { border-color: #713d45; background: #3b2026; color: #ffb5bc; }
.catalog-actions { display: flex; align-items: center; gap: 8px; }
.catalog-actions input { width: 220px; height: 31px; border: 1px solid #34445d; background: #101725; color: #e6edf5; padding: 0 9px; outline: none; }
.catalog-actions input:focus { border-color: #3c9bb5; }
.refresh-button { height: 31px; padding: 0 12px; border: 1px solid #397a91; background: #16475a; color: #dff8ff; cursor: pointer; }
.catalog-table-wrapper { overflow-x: auto; }
.catalog-table { width: 100%; border-collapse: collapse; table-layout: fixed; font-size: 12px; }
.catalog-table th, .catalog-table td { padding: 9px 11px; border-bottom: 1px solid #222e40; text-align: left; }
.catalog-table th { color: #8f9caf; background: #111927; font-weight: 500; }
.catalog-table td { color: #d4deea; }
.catalog-table th:nth-child(1), .catalog-table th:nth-child(2) { width: 27%; }
.catalog-table th:nth-child(3) { width: 15%; }
.path-cell { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-family: Consolas, monospace; color: #a9c9d8 !important; }
.catalog-status { display: inline-block; min-width: 38px; padding: 2px 6px; border: 1px solid #425168; color: #aeb9c8; text-align: center; }
.catalog-status.present { border-color: #317158; color: #79d6a7; }
.catalog-status.missing { border-color: #78434a; color: #ef9da5; }
.catalog-empty { padding: 28px !important; text-align: center !important; color: #718096 !important; }
@media (max-width: 760px) {
  .status-grid, .switch-grid, .action-policy-grid, .source-status-grid, .endpoint-grid { grid-template-columns: 1fr; }
  .registry-target-editor { grid-template-columns: 1fr; }
  .source-status-grid .source-error { grid-column: auto; }
  .matrix-rule-editor { grid-template-columns: 1fr; }
  .matrix-rule-row { grid-template-columns: minmax(0, 1fr) 44px 32px; }
  .matrix-rule-row > span:nth-of-type(n+2), .matrix-rule-row > strong { display: none; }
  .content-policy { grid-template-columns: 1fr; }
  .content-channel-policy { grid-template-columns: 1fr; }
  .action-policy-group { border-right: 0; border-bottom: 1px solid #29354a; }
  .status-card, .switch-row { border-right: 0; border-bottom: 1px solid #29354a; }
  .status-card:last-child, .switch-row:last-child { border-bottom: 0; }
  .rule-row { grid-template-columns: 1fr; gap: 6px; }
  .rule-label { padding-top: 0; }
  .quarantine-heading { align-items: flex-start; flex-direction: column; padding-top: 10px; padding-bottom: 10px; gap: 8px; }
  .catalog-actions, .catalog-actions input { width: 100%; }
}
</style>
