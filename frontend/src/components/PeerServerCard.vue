<script setup lang="ts">
import { Gauge, Server, Trash2 } from '@lucide/vue'
import type { PeerServerInfo } from '@/types'
import { formatDuration } from '@/utils/format'

defineProps<{ server: PeerServerInfo; direction: 'outbound' | 'inbound' }>()

const emit = defineEmits<{ remove: [] }>()
const poolRoleLabels = {
  primary: '主用',
  standby: '备用',
  connecting: '连接中',
  probing: '同步探测中',
  draining: '排空中',
}
</script>

<template>
  <div
    class="flex flex-col rounded-xl border p-4 shadow-sm transition"
    :class="server.connected ? 'border-emerald-200 bg-emerald-50/50 dark:border-emerald-500/30 dark:bg-emerald-500/10' : 'border-slate-200 bg-white dark:border-slate-700 dark:bg-slate-800'"
  >
    <div class="flex items-start justify-between gap-2">
      <div class="flex min-w-0 items-center gap-2.5">
        <div
          class="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg text-white"
          :class="direction === 'outbound' ? 'bg-blue-500' : 'bg-purple-500'"
        >
          <Server :size="17" />
        </div>
        <div class="min-w-0">
          <div class="truncate font-mono text-sm font-semibold text-slate-800 dark:text-slate-200">{{ server.addr }}</div>
          <div class="mt-0.5 flex items-center gap-1.5 text-xs">
            <span
              class="inline-flex items-center gap-1 font-medium"
              :class="server.connected ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400 dark:text-slate-500'"
            >
              <span
                class="h-1.5 w-1.5 rounded-full"
                :class="server.connected ? 'bg-emerald-500' : 'bg-slate-300 dark:bg-slate-600'"
              ></span>
              {{ server.connected ? '在线' : '离线' }}
            </span>
          </div>
        </div>
      </div>
      <button
        class="shrink-0 rounded-lg p-1.5 text-slate-400 transition hover:bg-red-50 hover:text-red-600 dark:text-slate-500 dark:hover:bg-red-500/10 dark:hover:text-red-400"
        title="删除"
        @click="emit('remove')"
      >
        <Trash2 :size="15" />
      </button>
    </div>

    <div v-if="server.tcp_connections?.length" class="mt-3 border-t border-slate-200 pt-3 dark:border-slate-700">
      <div class="text-xs font-semibold text-slate-700 dark:text-slate-200">
        TCP 连接池
        <span class="ml-1 text-slate-500">{{ server.tcp_connections.filter(link => link.uptime_secs !== null).length }}/{{ server.tcp_connections.length }} 已连接</span>
      </div>
      <div class="mt-2 overflow-x-auto">
        <table class="w-full whitespace-nowrap text-left text-xs text-slate-600 dark:text-slate-300">
          <thead class="text-slate-500 dark:text-slate-400">
            <tr><th>连接</th><th>角色</th><th>在线时长</th><th class="text-right">RTT</th></tr>
          </thead>
          <tbody>
            <tr v-for="link in server.tcp_connections" :key="link.slot" class="border-t border-slate-200/70 dark:border-slate-700">
              <td class="py-1.5">{{ link.slot }}</td>
              <td :class="{ 'font-semibold text-emerald-700 dark:text-emerald-300': link.role === 'primary' }">{{ poolRoleLabels[link.role] }}</td>
              <td class="tabular-nums">{{ link.uptime_secs === 0 ? '0秒' : formatDuration(link.uptime_secs) }}</td>
              <td class="text-right tabular-nums">{{ link.rtt_ms === null ? '—' : `${link.rtt_ms} ms` }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
    <div v-else class="mt-3 flex items-center gap-1.5 border-t border-slate-100 pt-3 text-xs text-slate-500 dark:border-slate-700 dark:text-slate-400">
      <Gauge :size="13" class="shrink-0 text-slate-400 dark:text-slate-500" />
      延迟
      <span class="font-semibold tabular-nums text-slate-700 dark:text-slate-300">{{ server.latency_ms }} ms</span>
    </div>
  </div>
</template>