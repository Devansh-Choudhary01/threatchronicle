import {defineConfig} from 'vitest/config'
import react from '@vitejs/plugin-react'
import tailwind from '@tailwindcss/vite'

export default defineConfig({
  plugins: [react(), tailwind()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
    proxy: {'/api': {target: process.env.TC_DEV_API || 'http://127.0.0.1:8000', changeOrigin: true}}
  },
  preview: {host: '127.0.0.1', port: 5173, strictPort: true},
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          const path=id.replace(/\\/g,'/')
          if(path.includes('/node_modules/zrender/'))return 'echarts-renderer'
          if(path.includes('/node_modules/echarts/'))return 'echarts-core'
        }
      }
    }
  },
  test: {include: ['src/**/*.test.ts']}
})
