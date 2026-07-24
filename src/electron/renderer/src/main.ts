import { createApp } from 'vue'
import { createPinia } from 'pinia'
import App from './App.vue'

let bootCompleted = false

function showBootError(error: unknown): void {
  const root = document.getElementById('app')
  const message = error instanceof Error ? error.message : String(error)
  console.error('[Renderer bootstrap] failed:', error)
  if (bootCompleted) return
  if (root) {
    root.innerHTML = ''
    const status = document.createElement('div')
    status.className = 'boot-status'
    status.textContent = `PersonalSafer 页面加载失败：${message}`
    root.appendChild(status)
  }
}

window.addEventListener('error', (event) => showBootError(event.error || event.message))
window.addEventListener('unhandledrejection', (event) => showBootError(event.reason))

try {
  const app = createApp(App)
  app.use(createPinia())
  app.mount('#app')
  bootCompleted = true
} catch (error) {
  showBootError(error)
}
