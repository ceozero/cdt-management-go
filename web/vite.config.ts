import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

const rootDir = path.dirname(fileURLToPath(import.meta.url))
const staticOutDir = path.resolve(rootDir, '../internal/webui/static')

const GLASS_FAVICON =
  "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='9' fill='%232589c2'/%3E%3Cg transform='translate(4 4) scale(1)' fill='none' stroke='%23ffffff' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='m17 2 4 4-4 4'/%3E%3Cpath d='M3 11v-1a4 4 0 0 1 4-4h14'/%3E%3Cpath d='m7 22-4-4 4-4'/%3E%3Cpath d='M21 13v1a4 4 0 0 1-4 4H3'/%3E%3C/g%3E%3C/svg%3E"

export default defineConfig(({ mode }) => {
  const isGlass = mode === 'glass'

  return {
    base: isGlass ? '/glass/' : '/',
    publicDir: isGlass ? 'public-glass' : false,
    plugins: [
      react(),
      {
        name: 'dual-skin-html',
        transformIndexHtml: {
          order: 'pre',
          handler(html) {
            if (!isGlass) return html
            return html
              .replace(/href="data:image\/svg\+xml,[^"]+"/, `href="${GLASS_FAVICON}"`)
              .replace('/src/main.tsx', '/src/entry-glass.tsx')
          },
        },
      },
      {
        name: 'preserve-gitkeep',
        closeBundle() {
          fs.mkdirSync(staticOutDir, { recursive: true })
          fs.writeFileSync(path.join(staticOutDir, '.gitkeep'), '')
        },
      },
    ],
    build: {
      outDir: isGlass ? '../internal/webui/static/glass' : '../internal/webui/static',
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
  }
})
