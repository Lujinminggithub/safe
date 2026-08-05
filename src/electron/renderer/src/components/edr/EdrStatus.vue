<script setup lang="ts">
import { computed, onMounted } from 'vue'
import { useEdrStore, type EdrCapability, type EdrFinding } from '@/stores/edr'

const store = useEdrStore()
const severities = ['critical', 'high', 'medium', 'low', 'info'] as const
const activeCapabilities = computed(() => store.status?.capabilities || [])

function count(severity: string): number {
  return Number(store.status?.findingsBySeverity?.[severity] || 0)
}

function formatTime(timestampMs: number): string {
  return Number.isFinite(timestampMs) ? new Date(timestampMs).toLocaleString() : '-'
}

function targetText(finding: EdrFinding): string {
  return finding.target || finding.summary || '-'
}

onMounted(() => void store.refresh())
</script>

<template>
  <section class="edr-view">
    <div v-if="store.error" class="error-band" role="status">
      <strong>EDR runtime unavailable</strong>
      <span>{{ store.error }}</span>
      <button type="button" @click="store.refresh">Retry</button>
    </div>

    <div class="posture-band">
      <div>
        <span class="eyebrow">Endpoint posture</span>
        <strong>{{ store.statusText }}</strong>
      </div>
      <dl>
        <div><dt>Running processes</dt><dd>{{ store.status?.runningProcessCount ?? '-' }}</dd></div>
        <div><dt>Tracked instances</dt><dd>{{ store.status?.processCount ?? '-' }}</dd></div>
        <div><dt>Policy generation</dt><dd>{{ store.status?.policyGeneration ?? '-' }}</dd></div>
        <div><dt>Total findings</dt><dd>{{ store.status?.findingCount ?? 0 }}</dd></div>
      </dl>
      <button class="refresh-button" type="button" title="Refresh EDR data" @click="store.refresh">Refresh</button>
    </div>

    <div class="severity-strip" aria-label="Finding severity summary">
      <div v-for="severity in severities" :key="severity" :class="['severity-item', severity]">
        <span>{{ severity }}</span>
        <strong>{{ count(severity) }}</strong>
      </div>
    </div>

    <section class="data-section">
      <header><h2>Sensor capabilities</h2></header>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Sensor</th><th>State</th><th>Details</th><th>Updated</th></tr></thead>
          <tbody>
            <tr v-for="capability in activeCapabilities" :key="(capability as EdrCapability).id">
              <td>{{ (capability as EdrCapability).name }}</td>
              <td><span :class="['state', (capability as EdrCapability).state]">{{ (capability as EdrCapability).state }}</span></td>
              <td>{{ (capability as EdrCapability).details }}</td>
              <td>{{ formatTime((capability as EdrCapability).lastUpdatedMs) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="data-section">
      <header><h2>Detection policy</h2></header>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Rule</th><th>Severity</th><th>Mode</th><th>Response</th></tr></thead>
          <tbody>
            <tr v-for="rule in store.policy?.rules || []" :key="rule.id">
              <td><strong>{{ rule.id }}</strong><span class="secondary">{{ rule.name }}</span></td>
              <td>{{ rule.severity }}</td>
              <td>
                <select :value="rule.mode" :aria-label="`Mode for ${rule.id}`" @change="store.setRuleMode(rule.id, ($event.target as HTMLSelectElement).value as any)">
                  <option value="disabled">Disabled</option>
                  <option value="audit">Audit</option>
                  <option value="block">Block</option>
                </select>
              </td>
              <td>{{ rule.response }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="data-section incidents">
      <header>
        <h2>Recent findings</h2>
        <button type="button" :disabled="!store.findings.length" @click="store.clearFindings">Clear</button>
      </header>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Time</th><th>Severity</th><th>Rule</th><th>Process</th><th>Target</th></tr></thead>
          <tbody>
            <tr v-for="finding in store.findings" :key="finding.id">
              <td>{{ formatTime(finding.timestampMs) }}</td>
              <td><span :class="['severity-label', finding.severity]">{{ finding.severity }}</span></td>
              <td>{{ finding.ruleId }}</td>
              <td>{{ finding.processName }} <span class="secondary">PID {{ finding.pid }}</span></td>
              <td class="target" :title="targetText(finding)">{{ targetText(finding) }}</td>
            </tr>
            <tr v-if="!store.findings.length"><td class="empty" colspan="5">No findings recorded</td></tr>
          </tbody>
        </table>
      </div>
    </section>
  </section>
</template>

<style scoped>
.edr-view { display: grid; gap: 16px; color: #d9e2ec; }
.error-band, .posture-band, .severity-strip, .data-section { border: 1px solid #2b394b; background: #111a28; }
.error-band { display: flex; align-items: center; gap: 14px; padding: 10px 14px; border-left: 3px solid #d15b64; }
.error-band span { flex: 1; color: #aeb9c7; overflow-wrap: anywhere; }
button, select { min-height: 32px; border: 1px solid #3a5268; background: #15283a; color: #dbeaf4; cursor: pointer; }
button { padding: 0 12px; }
button:disabled { cursor: default; opacity: .45; }
.posture-band { min-height: 92px; display: grid; grid-template-columns: minmax(180px, 1fr) minmax(420px, 2fr) auto; align-items: center; gap: 24px; padding: 14px 18px; border-left: 3px solid #2eb67d; }
.posture-band > div { display: grid; gap: 5px; }
.posture-band strong { font-size: 18px; letter-spacing: 0; }
.eyebrow { color: #8798aa; font-size: 11px; text-transform: uppercase; }
.posture-band dl { display: grid; grid-template-columns: repeat(4, minmax(90px, 1fr)); margin: 0; }
.posture-band dl div { padding: 0 14px; border-left: 1px solid #2b394b; }
.posture-band dt { color: #8798aa; font-size: 11px; }
.posture-band dd { margin: 4px 0 0; font-size: 18px; font-weight: 650; }
.severity-strip { display: grid; grid-template-columns: repeat(5, 1fr); }
.severity-item { min-height: 58px; display: flex; align-items: center; justify-content: space-between; padding: 0 16px; border-right: 1px solid #2b394b; text-transform: capitalize; }
.severity-item:last-child { border-right: 0; }
.severity-item span { color: #9dabb9; font-size: 12px; }
.severity-item strong { font-size: 20px; }
.severity-item.critical strong, .severity-label.critical { color: #ff6673; }
.severity-item.high strong, .severity-label.high { color: #f09a58; }
.severity-item.medium strong, .severity-label.medium { color: #e2c05f; }
.severity-item.low strong, .severity-label.low { color: #59b8d1; }
.data-section header { min-height: 44px; display: flex; align-items: center; justify-content: space-between; padding: 0 14px; border-bottom: 1px solid #2b394b; }
.data-section h2 { margin: 0; font-size: 14px; font-weight: 650; letter-spacing: 0; }
.table-wrap { overflow: auto; }
table { width: 100%; border-collapse: collapse; table-layout: fixed; font-size: 12px; }
th { padding: 9px 12px; color: #8495a7; background: #0e1622; text-align: left; font-weight: 500; }
td { height: 40px; padding: 6px 12px; border-top: 1px solid #202d3d; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
td:first-child { width: 28%; }
.secondary { display: block; margin-top: 2px; color: #77889a; font-size: 11px; }
.state, .severity-label { font-weight: 650; text-transform: uppercase; }
.state.active { color: #47c78d; }
.state.degraded { color: #e2c05f; }
.state.unsupported { color: #758598; }
.target { width: 34%; }
.empty { height: 64px; color: #77889a; text-align: center; }
@media (max-width: 800px) {
  .error-band { display: grid; grid-template-columns: minmax(0, 1fr) auto; }
  .error-band span { grid-column: 1 / -1; grid-row: 2; }
  .posture-band { grid-template-columns: 1fr auto; }
  .posture-band dl { grid-column: 1 / -1; grid-template-columns: repeat(2, 1fr); order: 3; }
  .severity-strip { grid-template-columns: repeat(2, 1fr); }
  .severity-item { border-bottom: 1px solid #2b394b; }
}
</style>
