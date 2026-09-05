<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { PackageCheck, RefreshCw, Search } from '@lucide/vue'
import { useDevicesStore } from '@/stores/devices'
import { useSessionStore } from '@/stores/session'
import { dateTime, stateLabel, statusClass } from '@/utils/format'
const store = useDevicesStore(); const search = ref(''); const state = ref('')
const session = useSessionStore()
function load(){ void store.load({ search: search.value, state: state.value }) }
onMounted(load)
</script>
<template>
  <div class="page-title"><div><h1>终端</h1><p>查看已注册计算机的保护、在线和策略同步状态。</p></div><RouterLink v-if="session.user?.role === 'system_admin'" class="primary-action" to="/client-releases"><PackageCheck :size="16" />客户端发布</RouterLink></div>
  <section class="panel"><div class="section-head"><h2>终端清单</h2><div class="toolbar">
    <div class="search-box"><Search :size="15" /><input v-model.trim="search" placeholder="名称或设备 ID" @keyup.enter="load" /></div>
    <select v-model="state" @change="load"><option value="">全部状态</option><option value="protected">保护正常</option><option value="attention">需要关注</option><option value="repair_required">需要修复</option><option value="maintenance">维护中</option></select>
    <button class="icon-button" title="刷新" @click="load"><RefreshCw :size="17" /></button></div></div>
    <table class="data-table"><thead><tr><th style="width:22%">终端</th><th style="width:14%">状态</th><th style="width:10%">在线</th><th style="width:13%">Agent</th><th style="width:12%">策略代次</th><th style="width:13%">扫描</th><th>最后在线</th></tr></thead>
      <tbody><tr v-for="item in store.items" :key="item.id"><td><RouterLink :to="`/devices/${item.id}`" class="table-link">{{ item.name }}</RouterLink><small>{{ item.id }}</small></td>
        <td><span :class="['status', statusClass(item.state)]">{{ stateLabel(item.state) }}</span></td><td>{{ item.online ? '在线' : '离线' }}</td><td>{{ item.agentVersion }}</td><td>{{ item.policyGeneration }}</td>
        <td>{{ item.scan ? `${stateLabel(item.scan.state)} ${item.scan.progress ?? '—'}%` : '—' }}</td><td>{{ dateTime(item.lastSeenAt) }}</td></tr></tbody></table>
    <div v-if="!store.loading && !store.items.length" class="empty">没有符合条件的终端</div>
  </section>
</template>
<style scoped>.primary-action{height:36px;display:inline-flex;align-items:center;gap:7px;padding:0 14px;border:0;border-radius:6px;background:#087f72;color:#fff;cursor:pointer;font-weight:600;text-decoration:none}.search-box{height:36px;display:flex;align-items:center;gap:6px;padding-left:9px;border:1px solid #c8d4d9;border-radius:5px}.search-box input{min-width:220px;border:0!important;box-shadow:none!important}.table-link{color:#087f72;font-weight:600;text-decoration:none}.data-table small{display:block;margin-top:3px;color:#82929a;font-size:10px}</style>
