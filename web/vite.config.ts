import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

const outDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../internal/webui/static')

export default defineConfig({
  plugins: [
    react(),
    {
      name: 'preserve-gitkeep',
      closeBundle() {
        fs.mkdirSync(outDir, { recursive: true })
        fs.writeFileSync(path.join(outDir, '.gitkeep'), '')
      },
    },
  ],
  build: {
    outDir: '../internal/webui/static',
    emptyOutDir: true,
    sourcemap: false,
    target: 'es2022',
    cssCodeSplit: true,
  },
  server: {
    port: 5273,
    proxy: {
      '/api': 'http://127.0.0.1:8080',
    },
  },
})
