<script setup lang="ts">
import type { ScanFinding } from '@/stores/scanner'

defineProps<{ findings: ScanFinding[]; pendingId: string | null }>()
const emit = defineEmits<{
  reviewFinding: [id: string]
  restoreFinding: [id: string]
  deleteFinding: [id: string]
}>()

function restoreFinding(finding: ScanFinding): void {
  if (window.confirm(`确认将“${finding.filePath}”恢复到原位置？恢复后该文件可能再次带来风险。`)) {
    emit('restoreFinding', finding.id)
  }
}

function deleteFinding(finding: ScanFinding): void {
  if (window.confirm(`确认永久删除“${finding.filePath}”？此操作无法撤销。`)) {
    emit('deleteFinding', finding.id)
  }
}

function reviewFinding(finding: ScanFinding): void {
  emit('reviewFinding', finding.id)
}

const statusText: Record<ScanFinding['status'], string> = {
  recorded: '可疑，仅记录', quarantined: '已隔离', quarantine_failed: '隔离失败', restored: '已恢复', deleted: '已删除',
}
</script>

<template>
  <section class="scan-results" aria-labelledby="scan-results-title">
    <header>
      <div><span>扫描结果</span><h3 id="scan-results-title">发现 {{ findings.length }} 个需要关注的项目</h3></div>
    </header>
    <div class="table-wrap">
      <table>
        <thead><tr><th>威胁</th><th>文件</th><th>状态</th><th>发现时间</th><th>操作</th></tr></thead>
        <tbody>
          <tr v-for="finding in findings" :key="finding.id">
            <td><strong>{{ finding.threatName || '未知风险' }}</strong><small>{{ finding.engine }} · {{ finding.verdict === 'malicious' ? '恶意' : '可疑' }}</small></td>
            <td class="path" :title="finding.filePath">{{ finding.filePath }}</td>
            <td><span :class="['status', finding.status]">{{ statusText[finding.status] }}</span><small v-if="finding.errorCode">{{ finding.errorCode }}</small></td>
            <td>{{ new Date(finding.detectedAtMs).toLocaleString('zh-CN') }}</td>
            <td class="actions">
              <button v-if="finding.status === 'quarantined'" type="button" :disabled="pendingId !== null" @click="restoreFinding(finding)">恢复</button>
              <button v-if="finding.status === 'quarantined'" class="danger" type="button" :disabled="pendingId !== null" @click="deleteFinding(finding)">永久删除</button>
              <button v-if="finding.reviewedAtMs === 0 && ['recorded', 'quarantine_failed'].includes(finding.status)" type="button" :disabled="pendingId !== null" @click="reviewFinding(finding)">标记已查看</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>

<style scoped>
.scan-results { border: 1px solid #283b4c; border-radius: 8px; background: #101a27; overflow: hidden; }
header { padding: 20px 22px; border-bottom: 1px solid #283b4c; }
header span { color: #75a9bc; font-size: 12px; } h3 { margin: 6px 0 0; color: #eef6fa; font-size: 18px; letter-spacing: 0; }
.table-wrap { overflow-x: auto; } table { width: 100%; border-collapse: collapse; table-layout: fixed; min-width: 820px; }
th, td { padding: 14px 16px; text-align: left; border-bottom: 1px solid #223242; color: #c9d7df; font-size: 13px; vertical-align: middle; }
th { color: #7890a2; font-size: 12px; font-weight: 500; } th:nth-child(1) { width: 20%; } th:nth-child(2) { width: 32%; } th:nth-child(3) { width: 18%; } th:nth-child(4) { width: 16%; }
td strong, td small { display: block; } td small { margin-top: 4px; color: #728999; overflow-wrap: anywhere; }
.path { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: #aebfca; }
.status { color: #f0c56a; } .status.quarantined { color: #65d8b3; } .status.quarantine_failed { color: #f1848f; } .status.restored, .status.deleted { color: #879ba8; }
.actions { display: flex; flex-wrap: wrap; gap: 6px; } button { min-height: 30px; padding: 0 10px; border: 1px solid #355069; border-radius: 6px; background: #152538; color: #dce9f0; cursor: pointer; }
button.danger { border-color: #7b4550; color: #f4aab1; } button:disabled { opacity: .5; cursor: wait; }
</style>
