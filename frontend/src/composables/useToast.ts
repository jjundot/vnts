import { reactive } from 'vue'

export type ToastType = 'success' | 'error' | 'info'

export interface ToastItem {
  id: number
  key?: string
  type: ToastType
  title?: string
  message: string
  lines?: string[]
}

export interface ToastOptions {
  key?: string
  title?: string
  lines?: string[]
  type?: ToastType
  duration?: number
}

const toasts = reactive<ToastItem[]>([])
const timers = new Map<number, ReturnType<typeof setTimeout>>()
let seq = 0

export function useToast() {
  function clearTimer(id: number) {
    const handle = timers.get(id)
    if (handle) {
      clearTimeout(handle)
      timers.delete(id)
    }
  }

  function dismiss(id: number) {
    clearTimer(id)
    const index = toasts.findIndex((t) => t.id === id)
    if (index >= 0) toasts.splice(index, 1)
  }

  function dismissByKey(key: string) {
    const existing = toasts.find((t) => t.key === key)
    if (existing) dismiss(existing.id)
  }

  function scheduleDismiss(id: number, duration: number) {
    clearTimer(id)
    if (duration > 0) {
      timers.set(
        id,
        setTimeout(() => dismiss(id), duration),
      )
    }
  }

  function show(message: string, type: ToastType = 'info', duration = 3000) {
    const id = ++seq
    toasts.push({ id, type, message })
    scheduleDismiss(id, duration)
    return id
  }

  function showRich(message: string, options: ToastOptions = {}) {
    const type = options.type ?? 'info'
    const duration = options.duration ?? 4500
    if (options.key) {
      const existing = toasts.find((t) => t.key === options.key)
      if (existing) {
        existing.type = type
        existing.title = options.title
        existing.message = message
        existing.lines = options.lines
        scheduleDismiss(existing.id, duration)
        return existing.id
      }
    }
    const id = ++seq
    toasts.push({
      id,
      key: options.key,
      type,
      title: options.title,
      message,
      lines: options.lines,
    })
    scheduleDismiss(id, duration)
    return id
  }

  return {
    toasts,
    show,
    showRich,
    dismiss,
    dismissByKey,
    success: (message: string) => show(message, 'success'),
    error: (message: string) => show(message, 'error'),
    info: (message: string) => show(message, 'info'),
  }
}
