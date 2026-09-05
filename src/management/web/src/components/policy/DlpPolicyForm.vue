<script setup lang="ts">
import type { PolicyFormModel } from '@/stores/policies'
defineProps<{ model: PolicyFormModel['dlp'] }>()
function add(list: string[], event: Event) { const input = event.target as HTMLInputElement; const value=input.value.trim(); if(value&&!list.includes(value))list.push(value); input.value='' }
</script>
<template><section class="policy-section"><header><div><h2>数据防泄漏</h2><p>控制敏感内容外发。终端用户看不到具体规则。</p></div><label class="switch"><input v-model="model.enabled" type="checkbox"><span /></label></header>
  <div v-if="model.enabled" class="policy-fields"><label>处置方式<select v-model="model.mode"><option value="monitor">仅记录</option><option value="block">阻止外发</option></select></label>
    <label>敏感关键词<input placeholder="输入后按回车" @keyup.enter="add(model.keywords,$event)"></label><div class="tags"><button v-for="item in model.keywords" :key="item" type="button" @click="model.keywords.splice(model.keywords.indexOf(item),1)">{{ item }} ×</button></div>
    <label>阻止域名<input placeholder="example.com，输入后按回车" @keyup.enter="add(model.blockedDomains,$event)"></label><div class="tags"><button v-for="item in model.blockedDomains" :key="item" type="button" @click="model.blockedDomains.splice(model.blockedDomains.indexOf(item),1)">{{ item }} ×</button></div>
  </div></section></template>
