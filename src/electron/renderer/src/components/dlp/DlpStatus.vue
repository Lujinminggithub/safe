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
const quarantineEntries = ref<any[]>([])
const quarantineSearch = ref('')
const quarantineBusyId = ref<number | null>(null)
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
  await loadQuarantineCatalog()
  quarantineTimer = setInterval(() => { void loadQuarantineCatalog() }, 5000)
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
  .status-grid, .switch-grid, .action-policy-grid { grid-template-columns: 1fr; }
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
