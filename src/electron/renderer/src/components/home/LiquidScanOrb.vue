<script setup lang="ts">
import { computed, useId } from 'vue'
import type { ScanView } from '@/stores/scanner'

const props = defineProps<{ scan: ScanView | null }>()
const clipId = `scan-liquid-${useId().replace(/:/gu, '')}`
const level = computed(() => Math.max(0, Math.min(100, props.scan?.displayProgress ?? 0)))
const waterTransform = computed(() => `translateY(${220 - level.value * 2.2}px)`)
const tone = computed(() => props.scan?.state === 'failed' ? 'danger' : (props.scan?.findings || 0) > 0 ? 'warning' : 'normal')
const progressText = computed(() => props.scan?.progressKind === 'estimated' ? '估算进度' : '扫描进度')
const stageText = computed(() => {
  if (!props.scan) return '准备就绪'
  const labels: Record<ScanView['stage'], string> = {
    queued: '等待扫描', counting: '正在统计', scanning: '正在扫描', paused: '已暂停',
    completed: '扫描完成', failed: '扫描失败', cancelled: '已取消',
  }
  return labels[props.scan.stage]
})
</script>

<template>
  <div :class="['liquid-orb', tone, { paused: scan?.state === 'paused' }]" role="img" :aria-label="`${stageText} ${level}%`" :data-progress="scan && scan.displayProgress">
    <svg viewBox="0 0 240 240" aria-hidden="true">
      <defs><clipPath :id="clipId"><circle cx="120" cy="120" r="101" /></clipPath></defs>
      <circle class="orb-base" cx="120" cy="120" r="104" />
      <g :clip-path="`url(#${clipId})`">
        <g class="water-level" :style="{ transform: waterTransform }">
          <rect class="water-body" x="0" y="12" width="240" height="240" />
          <g v-if="level < 100 && level > 0" class="wave wave-back">
            <path d="M-240 14 C-180 -2 -120 30 -60 14 C0 -2 60 30 120 14 C180 -2 240 30 300 14 C360 -2 420 30 480 14 L480 40 L-240 40 Z" />
          </g>
          <g v-if="level < 100 && level > 0" class="wave wave-front">
            <path d="M-240 15 C-170 30 -110 0 -40 15 C30 30 90 0 160 15 C230 30 290 0 360 15 C430 30 490 0 560 15 L560 42 L-240 42 Z" />
          </g>
        </g>
      </g>
      <circle class="orb-ring" cx="120" cy="120" r="108" />
    </svg>
    <div class="orb-copy">
      <strong>{{ `${level}%` }}</strong>
      <span>{{ stageText }}</span>
      <small v-if="scan">{{ progressText }}</small>
      <small v-if="scan">已检查 {{ scan.checkedItems.toLocaleString('zh-CN') }} 项</small>
    </div>
  </div>
</template>

<style scoped>
.liquid-orb { --liquid: #16c99a; --liquid-soft: #62e5c2; position: relative; width: 260px; aspect-ratio: 1; }
.liquid-orb.warning { --liquid: #f2b84b; --liquid-soft: #ffd77d; }
.liquid-orb.danger { --liquid: #ed5d6b; --liquid-soft: #ff9aa4; }
svg { width: 100%; height: 100%; filter: drop-shadow(0 18px 30px rgba(0, 0, 0, .28)); }
.orb-base { fill: #101c2b; stroke: #26394c; stroke-width: 3; }
.orb-ring { fill: none; stroke: color-mix(in srgb, var(--liquid) 70%, #d7e6ef); stroke-width: 5; opacity: .82; }
.water-level { transition: transform .8s cubic-bezier(.22, .72, .25, 1); }
.water-body { fill: var(--liquid); opacity: .86; }
.wave { fill: var(--liquid); transform-box: fill-box; transform-origin: center; }
.wave-back { fill: var(--liquid-soft); opacity: .56; animation: wave-left 5.8s linear infinite; }
.wave-front { opacity: .9; animation: wave-right 4.4s linear infinite; }
.liquid-orb.paused .wave { animation-play-state: paused; }
.orb-copy { position: absolute; inset: 0; display: grid; place-content: center; justify-items: center; pointer-events: none; text-shadow: 0 2px 12px #07101b; }
.orb-copy strong { font-size: 42px; line-height: 1; color: #f5fbff; letter-spacing: 0; }
.orb-copy span { margin-top: 10px; color: #e6f3f7; font-size: 15px; }
.orb-copy small { margin-top: 7px; color: #c1d1dc; font-size: 12px; }
@keyframes wave-left { to { transform: translateX(-200px); } }
@keyframes wave-right { from { transform: translateX(-200px); } to { transform: translateX(0); } }
@media (prefers-reduced-motion: reduce) {
  .wave { animation: none; }
  .water-level { transition-duration: .35s; }
}
</style>
