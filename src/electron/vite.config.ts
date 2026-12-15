import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import electron from 'vite-plugin-electron'
import renderer from 'vite-plugin-electron-renderer'
import { resolve } from 'path'

export default defineConfig({
  root: 'renderer',
  plugins: [
    vue(),
    ...(process.env.PS_RENDERER_PREVIEW === '1' ? [] : [electron([
      {
        entry: {
          index: '../main/index.ts',
          broker_entry: '../main/broker_entry.ts',
          im_agent_entry: '../main/im_agent_entry.ts',
          content_scan_worker: '../main/workers/content_scan_worker.ts',
          pdf_worker: '../node_modules/pdfjs-dist/legacy/build/pdf.worker.mjs',
        },
        vite: {
          build: {
            outDir: '../dist-electron/main',
            rollupOptions: {
              external: ['electron', 'canvas', 'path2d']
            }
          }
        }
      },
      {
        entry: '../preload/index.ts',
        vite: {
          build: {
            outDir: '../dist-electron/preload'
          }
        }
      }
    ])]),
    renderer()
  ],
  resolve: {
    alias: {
      '@': resolve(__dirname, 'renderer/src')
    }
  },
  build: {
    outDir: '../dist',
    emptyOutDir: true
  },
  base: './'
})
