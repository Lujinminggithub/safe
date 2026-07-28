<script setup lang="ts">
defineProps<{
  open: boolean
  title: string
  message: string
}>()

defineEmits<{
  close: []
}>()
</script>

<template>
  <Teleport to="body">
    <Transition name="dialog-fade">
      <div v-if="open" class="dialog-backdrop" role="presentation" @keydown.esc="$emit('close')">
        <section
          class="error-dialog"
          role="alertdialog"
          aria-modal="true"
          aria-labelledby="error-dialog-title"
          aria-describedby="error-dialog-message"
        >
          <header class="dialog-header">
            <span class="error-mark" aria-hidden="true">!</span>
            <h2 id="error-dialog-title">{{ title }}</h2>
            <button class="close-button" type="button" title="关闭" aria-label="关闭" @click="$emit('close')">×</button>
          </header>
          <p id="error-dialog-message" class="dialog-message">{{ message }}</p>
          <footer class="dialog-actions">
            <button type="button" autofocus @click="$emit('close')">确定</button>
          </footer>
        </section>
      </div>
    </Transition>
  </Teleport>
</template>

<style scoped>
.dialog-backdrop {
  position: fixed;
  inset: 0;
  z-index: 1000;
  display: grid;
  place-items: center;
  padding: 16px;
  background: rgba(5, 10, 18, .76);
}
.error-dialog {
  width: min(420px, calc(100vw - 32px));
  border: 1px solid #45546b;
  border-top: 3px solid #d95d68;
  border-radius: 6px;
  background: #151d2b;
  color: #e6edf5;
  box-shadow: 0 18px 55px rgba(0, 0, 0, .48);
}
.dialog-header {
  min-height: 54px;
  display: grid;
  grid-template-columns: 28px minmax(0, 1fr) 32px;
  align-items: center;
  gap: 10px;
  padding: 0 14px;
  border-bottom: 1px solid #29354a;
}
.dialog-header h2 {
  margin: 0;
  font-size: 15px;
  font-weight: 650;
  letter-spacing: 0;
}
.error-mark {
  width: 24px;
  height: 24px;
  display: grid;
  place-items: center;
  border-radius: 50%;
  background: #b94551;
  color: #fff;
  font-size: 15px;
  font-weight: 700;
}
.close-button {
  width: 32px;
  height: 32px;
  padding: 0;
  border: 0;
  background: transparent;
  color: #9eabba;
  cursor: pointer;
  font-size: 22px;
  line-height: 1;
}
.close-button:hover { color: #fff; }
.dialog-message {
  min-height: 52px;
  margin: 0;
  padding: 18px 20px;
  color: #c9d3df;
  font-size: 13px;
  line-height: 1.65;
  overflow-wrap: anywhere;
  white-space: pre-wrap;
}
.dialog-actions {
  display: flex;
  justify-content: flex-end;
  padding: 11px 14px;
  border-top: 1px solid #29354a;
  background: #111927;
}
.dialog-actions button {
  min-width: 76px;
  height: 32px;
  border: 1px solid #397a91;
  background: #16475a;
  color: #dff8ff;
  cursor: pointer;
  font: inherit;
}
.dialog-actions button:focus-visible,
.close-button:focus-visible {
  outline: 2px solid #59c2df;
  outline-offset: 2px;
}
.dialog-fade-enter-active,
.dialog-fade-leave-active { transition: opacity .14s ease; }
.dialog-fade-enter-from,
.dialog-fade-leave-to { opacity: 0; }
</style>
