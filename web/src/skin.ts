/// <reference types="vite/client" />

export const SKIN: 'classic' | 'glass' =
  import.meta.env.MODE === 'glass' ||
  (typeof window !== 'undefined' && (window as { __BOOT_SKIN__?: string }).__BOOT_SKIN__ === 'glass')
    ? 'glass'
    : 'classic'

export const IS_GLASS = SKIN === 'glass'
