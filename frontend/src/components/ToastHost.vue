<script setup lang="ts">
import { AlertCircle, CheckCircle2, Info, X } from '@lucide/vue'
import { useToast } from '@/composables/useToast'

const { toasts, dismiss } = useToast()

const iconMap = {
  success: CheckCircle2,
  error: AlertCircle,
  info: Info,
} as const

const classMap = {
  success:
    'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300',
  error:
    'border-red-200 bg-red-50 text-red-800 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-300',
  info:
    'border-blue-200 bg-blue-50 text-blue-800 dark:border-blue-500/30 dark:bg-blue-500/10 dark:text-blue-300',
} as const
</script>

<template>
  <Teleport to="body">
    <div class="pointer-events-none fixed inset-x-0 top-4 z-[60] flex flex-col items-center gap-2 px-4">
      <TransitionGroup name="toast">
        <div
          v-for="t in toasts"
          :key="t.id"
          class="pointer-events-auto flex w-full max-w-md items-start gap-2.5 rounded-xl border px-4 py-3 text-sm shadow-lg backdrop-blur"
          :class="classMap[t.type]"
        >
          <component :is="iconMap[t.type]" :size="17" class="mt-0.5 shrink-0" />
          <div class="min-w-0 flex-1 break-words">
            <div v-if="t.title" class="font-semibold leading-5">{{ t.title }}</div>
            <div v-if="t.message" :class="t.title ? 'mt-0.5 text-xs opacity-90' : ''">{{ t.message }}</div>
            <div v-if="t.lines?.length" class="mt-1 space-y-0.5 font-mono text-xs opacity-90">
              <div v-for="(line, idx) in t.lines" :key="idx">{{ line }}</div>
            </div>
          </div>
          <button class="mt-0.5 shrink-0 opacity-60 transition hover:opacity-100" @click="dismiss(t.id)">
            <X :size="14" />
          </button>
        </div>
      </TransitionGroup>
    </div>
  </Teleport>
</template>

<style scoped>
.toast-enter-active,
.toast-leave-active {
  transition: all 0.25s ease;
}
.toast-enter-from,
.toast-leave-to {
  opacity: 0;
  transform: translateY(-8px);
}
</style>
