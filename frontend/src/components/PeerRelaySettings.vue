<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import BaseModal from '@/components/BaseModal.vue'
import { networkApi, settingsApi } from '@/api/modules'
import type { SettingsSectionState } from '@/composables/useSettingsNavigation'
import type {
  PeerRelayDeviceOption,
  PeerRelayOptionsResponse,
  PeerRelayPeerOption,
  PeerRelayRule,
} from '@/types'

type ViewMode = 'all' | 'network' | 'source' | 'destination' | 'peer'

interface IndexedRule {
  index: number
  rule: PeerRelayRule
}

interface RuleGroup {
  key: string
  title: string
  subtitle?: string
  badge?: string
  items: IndexedRule[]
}

const ANY_NODE_KEY = '__ANY_NODE__'
const ANY_PEER_KEY = '__ANY_PEER__'

const emit = defineEmits<{ state: [value: SettingsSectionState] }>()
const rules = ref<PeerRelayRule[]>([])
const options = ref<PeerRelayOptionsResponse>({ devices: {}, peer_servers: [] })
const networkCodes = ref<string[]>([])
const viewMode = ref<ViewMode>('all')
const saved = ref('')
const loading = ref(true)
const refreshingOptions = ref(false)
const saving = ref(false)
const error = ref('')

// Create / Edit modal state
const modalOpen = ref(false)
const editingIndex = ref<number | null>(null)
const draft = ref<PeerRelayRule>({
  network_code: '',
  source_any: false,
  source_device_ids: [],
  destination_any: false,
  destination_device_ids: [],
  target_peer_any: false,
  target_peers: [],
})
const draftError = ref('')
const sourceSearch = ref('')
const destSearch = ref('')

const viewTabs: { id: ViewMode; label: string }[] = [
  { id: 'all', label: '全部规则' },
  { id: 'network', label: '网络视图' },
  { id: 'source', label: '源设备视图' },
  { id: 'destination', label: '目标设备视图' },
  { id: 'peer', label: '目标 VNTS 视图' },
]

const availableNetworks = computed(() => {
  const set = new Set<string>(networkCodes.value)
  for (const code of Object.keys(options.value.devices)) {
    set.add(code)
  }
  for (const rule of rules.value) {
    if (rule.network_code) set.add(rule.network_code)
  }
  return [...set].sort()
})

const peerMap = computed(() => {
  const map = new Map<string, PeerRelayPeerOption>()
  for (const peer of options.value.peer_servers) {
    map.set(peer.addr, peer)
  }
  return map
})

const dirty = computed(() => saved.value !== '' && JSON.stringify(rules.value) !== saved.value)
const canEdit = computed(() => !loading.value && !saving.value && saved.value !== '')
const inputClass = 'w-full rounded-lg border border-slate-300 bg-transparent px-3 py-2 text-sm dark:border-slate-600'

watch([dirty, loading, error], () => {
  emit('state', {
    dirty: dirty.value,
    status: loading.value ? '正在读取' : error.value ? '操作失败' : dirty.value ? '未保存' : '已同步',
    tone: loading.value ? 'neutral' : error.value ? 'danger' : dirty.value ? 'warning' : 'success',
  })
}, { immediate: true })

function normalizeRule(rule: PeerRelayRule): PeerRelayRule {
  return {
    network_code: rule.network_code.trim(),
    source_any: Boolean(rule.source_any),
    source_device_ids: rule.source_any ? [] : [...new Set(rule.source_device_ids.map(id => id.trim()).filter(Boolean))],
    destination_any: Boolean(rule.destination_any),
    destination_device_ids: rule.destination_any ? [] : [...new Set(rule.destination_device_ids.map(id => id.trim()).filter(Boolean))],
    target_peer_any: Boolean(rule.target_peer_any),
    target_peers: rule.target_peer_any ? [] : [...new Set(rule.target_peers.map(addr => addr.trim()).filter(Boolean))],
  }
}

function devicesFor(code: string): PeerRelayDeviceOption[] {
  return options.value.devices[code] ?? []
}

function isDeviceOnline(dev: PeerRelayDeviceOption | undefined): boolean {
  return Boolean(dev && (dev.local_online || dev.remote_peers.length > 0))
}

function onlineCountFor(code: string): number {
  return devicesFor(code).filter(isDeviceOnline).length
}

function findDevice(code: string, deviceId: string): PeerRelayDeviceOption | undefined {
  return devicesFor(code).find(d => d.device_id === deviceId)
}

function findDeviceAnywhere(deviceId: string): PeerRelayDeviceOption | undefined {
  for (const list of Object.values(options.value.devices)) {
    const found = list.find(d => d.device_id === deviceId)
    if (found) return found
  }
  return undefined
}

function formatDeviceName(dev: PeerRelayDeviceOption | undefined, deviceId: string): string {
  if (!dev) return deviceId
  const name = dev.device_name.trim()
  return name && name !== deviceId ? name : deviceId
}

function formatDeviceAddr(dev: PeerRelayDeviceOption | undefined): string {
  if (!dev) return ''
  if (dev.connection_id) return `ID:${dev.connection_id}`
  return dev.ip ?? ''
}

function formatDeviceChip(code: string, deviceId: string): { label: string; addr: string; online: boolean } {
  const dev = findDevice(code, deviceId)
  return {
    label: formatDeviceName(dev, deviceId),
    addr: formatDeviceAddr(dev),
    online: isDeviceOnline(dev),
  }
}

const groupedViews = computed<RuleGroup[]>(() => {
  const indexed: IndexedRule[] = rules.value.map((rule, index) => ({ index, rule }))
  if (viewMode.value === 'all') {
    return []
  }

  if (viewMode.value === 'network') {
    const map = new Map<string, IndexedRule[]>()
    for (const item of indexed) {
      const list = map.get(item.rule.network_code) ?? []
      list.push(item)
      map.set(item.rule.network_code, list)
    }
    return [...map.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([code, items]) => ({
        key: code,
        title: code,
        subtitle: `设备 ${devicesFor(code).length} 台（${onlineCountFor(code)} 在线）`,
        items,
      }))
  }

  if (viewMode.value === 'source' || viewMode.value === 'destination') {
    const isSource = viewMode.value === 'source'
    const map = new Map<string, { code: string; items: IndexedRule[] }>()
    for (const item of indexed) {
      const isAny = isSource ? item.rule.source_any : item.rule.destination_any
      const ids = isSource ? item.rule.source_device_ids : item.rule.destination_device_ids
      if (isAny) {
        const entry = map.get(ANY_NODE_KEY) ?? { code: item.rule.network_code, items: [] }
        entry.items.push(item)
        map.set(ANY_NODE_KEY, entry)
      } else {
        for (const id of ids) {
          const entry = map.get(id) ?? { code: item.rule.network_code, items: [] }
          entry.items.push(item)
          map.set(id, entry)
        }
      }
    }
    return [...map.entries()]
      .sort(([a], [b]) => {
        if (a === ANY_NODE_KEY) return 1
        if (b === ANY_NODE_KEY) return -1
        return a.localeCompare(b)
      })
      .map(([key, entry]) => {
        if (key === ANY_NODE_KEY) {
          return {
            key,
            title: '任意节点',
            badge: '通配',
            items: entry.items,
          }
        }
        const dev = findDevice(entry.code, key) ?? findDeviceAnywhere(key)
        const addr = formatDeviceAddr(dev)
        return {
          key,
          title: formatDeviceName(dev, key),
          subtitle: addr ? `${addr} · ${key}` : key,
          badge: dev ? (dev.local_online ? '本机在线' : dev.remote_peers.length ? '远端在线' : '离线') : '离线',
          items: entry.items,
        }
      })
  }

  // peer view
  const map = new Map<string, IndexedRule[]>()
  for (const item of indexed) {
    if (item.rule.target_peer_any) {
      const list = map.get(ANY_PEER_KEY) ?? []
      list.push(item)
      map.set(ANY_PEER_KEY, list)
    } else {
      for (const addr of item.rule.target_peers) {
        const list = map.get(addr) ?? []
        list.push(item)
        map.set(addr, list)
      }
    }
  }
  return [...map.entries()]
    .sort(([a], [b]) => {
      if (a === ANY_PEER_KEY) return 1
      if (b === ANY_PEER_KEY) return -1
      return a.localeCompare(b)
    })
    .map(([key, items]) => {
      if (key === ANY_PEER_KEY) {
        return {
          key,
          title: '任意 VNTS',
          badge: '通配',
          items,
        }
      }
      const peer = peerMap.value.get(key)
      return {
        key,
        title: key,
        subtitle: peer ? (peer.connected ? `已连接 · ${peer.latency_ms}ms` : '未连接') : '未在当前互联列表',
        badge: peer ? (peer.is_outbound ? '主动连接' : '被动接受') : '离线',
        items,
      }
    })
})

function isSubsequence(needle: string, haystack: string): boolean {
  let i = 0
  for (let j = 0; j < haystack.length && i < needle.length; j++) {
    if (haystack[j] === needle[i]) i++
  }
  return i === needle.length
}

function matchesDeviceQuery(dev: PeerRelayDeviceOption, rawQuery: string): boolean {
  const query = rawQuery.trim().toLowerCase()
  if (!query) return true
  const name = dev.device_name.toLowerCase()
  const fields = [
    name,
    dev.device_id.toLowerCase(),
    (dev.ip ?? '').toLowerCase(),
    (dev.connection_id ?? '').toLowerCase(),
    ...dev.remote_peers.map(p => p.toLowerCase()),
  ]
  const tokens = query.split(/\s+/).filter(Boolean)
  return tokens.every(token => {
    if (fields.some(field => field.includes(token))) return true
    if (/[^0-9.]/.test(token) && isSubsequence(token, name)) return true
    return false
  })
}

const filteredSourceDevices = computed(() =>
  devicesFor(draft.value.network_code).filter(dev => matchesDeviceQuery(dev, sourceSearch.value)),
)

const filteredDestDevices = computed(() =>
  devicesFor(draft.value.network_code).filter(dev => matchesDeviceQuery(dev, destSearch.value)),
)

function openCreateModal() {
  editingIndex.value = null
  draftError.value = ''
  sourceSearch.value = ''
  destSearch.value = ''
  const defaultNet = availableNetworks.value[0] ?? ''
  draft.value = {
    network_code: defaultNet,
    source_any: false,
    source_device_ids: [],
    destination_any: false,
    destination_device_ids: [],
    target_peer_any: options.value.peer_servers.length === 0,
    target_peers: [],
  }
  modalOpen.value = true
}

function openEditModal(index: number) {
  const target = rules.value[index]
  if (!target) return
  editingIndex.value = index
  draftError.value = ''
  sourceSearch.value = ''
  destSearch.value = ''
  draft.value = {
    network_code: target.network_code,
    source_any: target.source_any,
    source_device_ids: [...target.source_device_ids],
    destination_any: target.destination_any,
    destination_device_ids: [...target.destination_device_ids],
    target_peer_any: target.target_peer_any,
    target_peers: [...target.target_peers],
  }
  modalOpen.value = true
}

function onDraftNetworkChange(newCode: string) {
  if (draft.value.network_code === newCode) return
  draft.value.network_code = newCode
  draft.value.source_device_ids = []
  draft.value.destination_device_ids = []
  sourceSearch.value = ''
  destSearch.value = ''
  draftError.value = ''
}

function toggleItem(list: string[], value: string) {
  const idx = list.indexOf(value)
  if (idx >= 0) {
    list.splice(idx, 1)
  } else {
    list.push(value)
  }
  draftError.value = ''
}

function onToggleDraftAny(field: 'source' | 'destination' | 'target_peer', checked: boolean) {
  if (field === 'source') {
    draft.value.source_any = checked
    if (checked) draft.value.source_device_ids = []
  } else if (field === 'destination') {
    draft.value.destination_any = checked
    if (checked) draft.value.destination_device_ids = []
  } else {
    draft.value.target_peer_any = checked
    if (checked) draft.value.target_peers = []
  }
  draftError.value = ''
}

function commitDraft() {
  const normalized = normalizeRule(draft.value)
  if (!normalized.network_code) {
    draftError.value = '请选择所在网络'
    return
  }
  if (!normalized.source_any && normalized.source_device_ids.length === 0) {
    draftError.value = '请选择源设备，或勾选「任意节点」'
    return
  }
  if (!normalized.destination_any && normalized.destination_device_ids.length === 0) {
    draftError.value = '请选择目标设备，或勾选「任意节点」'
    return
  }
  if (!normalized.target_peer_any && normalized.target_peers.length === 0) {
    draftError.value = '请选择目标 VNTS，或勾选「任意 VNTS」'
    return
  }

  if (editingIndex.value === null) {
    rules.value.push(normalized)
  } else {
    rules.value.splice(editingIndex.value, 1, normalized)
  }
  modalOpen.value = false
  error.value = ''
}

function removeRule(index: number) {
  rules.value.splice(index, 1)
}

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [loaded, loadedOptions, codes] = await Promise.all([
      settingsApi.getPeerRelayAllowlist(),
      settingsApi.getPeerRelayOptions(),
      networkApi.codes(),
    ])
    rules.value = loaded.map(normalizeRule)
    options.value = loadedOptions
    networkCodes.value = [...new Set(codes)].sort()
    saved.value = JSON.stringify(rules.value)
  } catch (cause) {
    error.value = cause instanceof Error ? cause.message : '读取规则失败'
  } finally {
    loading.value = false
  }
}

async function refreshOptions() {
  if (refreshingOptions.value || loading.value) return
  refreshingOptions.value = true
  error.value = ''
  try {
    const [loadedOptions, codes] = await Promise.all([
      settingsApi.getPeerRelayOptions(),
      networkApi.codes(),
    ])
    options.value = loadedOptions
    networkCodes.value = [...new Set(codes)].sort()
  } catch (cause) {
    error.value = cause instanceof Error ? cause.message : '刷新在线设备失败'
  } finally {
    refreshingOptions.value = false
  }
}

async function save() {
  if (!canEdit.value || !dirty.value) return
  const normalized = rules.value.map(normalizeRule)
  const remaining = new Set(normalized.map(rule => rule.network_code))
  const previous: PeerRelayRule[] = JSON.parse(saved.value)
  const cleared = [...new Set(previous.map(rule => rule.network_code))].filter(code => !remaining.has(code))
  if (cleared.length && !window.confirm(`网络「${cleared.join('、')}」将允许所有跨 VNTS 出站中继，确定保存吗？`)) return

  saving.value = true
  error.value = ''
  try {
    const updated = await settingsApi.updatePeerRelayAllowlist(normalized)
    rules.value = updated.map(normalizeRule)
    saved.value = JSON.stringify(rules.value)
  } catch (cause) {
    error.value = cause instanceof Error ? cause.message : '保存规则失败'
  } finally {
    saving.value = false
  }
}

onMounted(load)
</script>

<template>
  <section class="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-700 dark:bg-slate-800">
    <div class="flex flex-wrap items-start justify-between gap-3">
      <div>
        <h2 class="font-semibold text-slate-950 dark:text-white">跨 VNTS 中继白名单</h2>
        <p class="mt-1.5 text-sm text-slate-600 dark:text-slate-300">
          仅检查本机发往其他 VNTS 的中继。没有规则的网络默认放行全部，保存后立即生效。
        </p>
      </div>
      <div v-if="saved" class="flex flex-wrap items-center gap-2">
        <button
          type="button"
          :disabled="refreshingOptions || loading"
          class="rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-600 dark:text-slate-200 dark:hover:bg-slate-700/60"
          @click="refreshOptions"
        >
          {{ refreshingOptions ? '刷新中…' : '刷新在线状态' }}
        </button>
        <button
          type="button"
          :disabled="!canEdit"
          class="rounded-lg bg-blue-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-blue-700 disabled:opacity-50"
          @click="openCreateModal"
        >
          + 创建规则
        </button>
      </div>
    </div>

    <p v-if="loading" class="mt-4 text-sm text-slate-500 dark:text-slate-400">正在读取规则…</p>
    <p v-if="error" role="alert" class="mt-4 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-700 dark:border-red-900/50 dark:bg-red-950/40 dark:text-red-300">{{ error }}</p>
    <button v-if="!loading && !saved" type="button" class="mt-4 text-sm text-blue-600 hover:underline dark:text-blue-400" @click="load">重试读取</button>

    <div v-if="saved" class="mt-4 space-y-4">
      <!-- 视图切换栏 -->
      <div class="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3 dark:border-slate-700">
        <div class="inline-flex flex-wrap gap-1 rounded-lg bg-slate-100 p-1 dark:bg-slate-900/70">
          <button
            v-for="tab in viewTabs"
            :key="tab.id"
            type="button"
            class="rounded-md px-3 py-1.5 text-xs font-medium transition"
            :class="viewMode === tab.id
              ? 'bg-white text-slate-950 shadow-sm dark:bg-slate-700 dark:text-white'
              : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'"
            @click="viewMode = tab.id"
          >
            {{ tab.label }}
          </button>
        </div>
        <span class="text-xs text-slate-500 dark:text-slate-400">
          共 {{ rules.length }} 条规则
        </span>
      </div>

      <!-- 空状态 -->
      <div
        v-if="rules.length === 0"
        class="rounded-xl border border-dashed border-slate-300 px-4 py-10 text-center text-sm text-slate-500 dark:border-slate-600 dark:text-slate-400"
      >
        当前未配置白名单规则，所有网络的跨 VNTS 出站中继默认放行。点击右上角「创建规则」开始配置。
      </div>

      <!-- 全部规则列表视图 -->
      <div v-else-if="viewMode === 'all'" class="space-y-2">
        <div
          v-for="(rule, idx) in rules"
          :key="idx"
          class="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg border border-slate-200 bg-slate-50/50 px-3.5 py-2.5 text-xs dark:border-slate-700 dark:bg-slate-900/40"
        >
          <span class="rounded bg-slate-200/80 px-2 py-0.5 font-mono text-[11px] font-medium text-slate-700 dark:bg-slate-700 dark:text-slate-200" :title="rule.network_code">
            {{ rule.network_code }}
          </span>

          <!-- 源 -->
          <div class="flex flex-wrap items-center gap-1">
            <span class="text-[11px] text-slate-400">源</span>
            <span
              v-if="rule.source_any"
              class="rounded-full border border-blue-200 bg-blue-50 px-2 py-0.5 font-medium text-blue-700 dark:border-blue-800 dark:bg-blue-950/50 dark:text-blue-300"
            >
              任意节点
            </span>
            <template v-else>
              <span
                v-for="id in rule.source_device_ids"
                :key="id"
                class="inline-flex items-center gap-1 rounded-full border px-2 py-0.5"
                :class="formatDeviceChip(rule.network_code, id).online
                  ? 'border-slate-300 bg-white text-slate-800 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100'
                  : 'border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-300'"
                :title="id"
              >
                <span>{{ formatDeviceChip(rule.network_code, id).label }}</span>
                <span v-if="formatDeviceChip(rule.network_code, id).addr" class="font-mono text-[10px] text-slate-400">
                  {{ formatDeviceChip(rule.network_code, id).addr }}
                </span>
                <span v-if="!formatDeviceChip(rule.network_code, id).online" class="text-[10px]">离线</span>
              </span>
            </template>
          </div>

          <span class="font-semibold text-slate-400">→</span>

          <!-- 目标 -->
          <div class="flex flex-wrap items-center gap-1">
            <span class="text-[11px] text-slate-400">目标</span>
            <span
              v-if="rule.destination_any"
              class="rounded-full border border-blue-200 bg-blue-50 px-2 py-0.5 font-medium text-blue-700 dark:border-blue-800 dark:bg-blue-950/50 dark:text-blue-300"
            >
              任意节点
            </span>
            <template v-else>
              <span
                v-for="id in rule.destination_device_ids"
                :key="id"
                class="inline-flex items-center gap-1 rounded-full border px-2 py-0.5"
                :class="formatDeviceChip(rule.network_code, id).online
                  ? 'border-slate-300 bg-white text-slate-800 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-100'
                  : 'border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-300'"
                :title="id"
              >
                <span>{{ formatDeviceChip(rule.network_code, id).label }}</span>
                <span v-if="formatDeviceChip(rule.network_code, id).addr" class="font-mono text-[10px] text-slate-400">
                  {{ formatDeviceChip(rule.network_code, id).addr }}
                </span>
                <span v-if="!formatDeviceChip(rule.network_code, id).online" class="text-[10px]">离线</span>
              </span>
            </template>
          </div>

          <!-- 目标 VNTS -->
          <div class="flex flex-wrap items-center gap-1">
            <span class="text-[11px] text-slate-400">经由</span>
            <span
              v-if="rule.target_peer_any"
              class="rounded-full border border-indigo-200 bg-indigo-50 px-2 py-0.5 font-medium text-indigo-700 dark:border-indigo-800 dark:bg-indigo-950/50 dark:text-indigo-300"
            >
              任意 VNTS
            </span>
            <template v-else>
              <span
                v-for="addr in rule.target_peers"
                :key="addr"
                class="rounded-full border px-2 py-0.5 font-mono text-[11px]"
                :class="peerMap.has(addr)
                  ? 'border-indigo-200 bg-indigo-50/70 text-indigo-700 dark:border-indigo-800 dark:bg-indigo-950/40 dark:text-indigo-300'
                  : 'border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-300'"
              >
                {{ addr }}
              </span>
            </template>
          </div>

          <div class="ml-auto flex shrink-0 items-center gap-1">
            <button
              type="button"
              :disabled="!canEdit"
              class="rounded px-2 py-1 text-xs font-medium text-blue-600 hover:bg-blue-50 disabled:opacity-50 dark:text-blue-400 dark:hover:bg-blue-950/40"
              @click="openEditModal(idx)"
            >
              编辑
            </button>
            <button
              type="button"
              :disabled="!canEdit"
              class="rounded px-2 py-1 text-xs font-medium text-red-600 hover:bg-red-50 disabled:opacity-50 dark:text-red-400 dark:hover:bg-red-950/40"
              @click="removeRule(idx)"
            >
              删除
            </button>
          </div>
        </div>
      </div>

      <!-- 分组视图（网络 / 源设备 / 目标设备 / 目标 VNTS） -->
      <div v-else class="space-y-3">
        <section
          v-for="group in groupedViews"
          :key="group.key"
          class="rounded-xl border border-slate-200 bg-slate-50/50 p-3.5 dark:border-slate-700 dark:bg-slate-900/30"
        >
          <div class="mb-2.5 flex flex-wrap items-center justify-between gap-2">
            <div class="flex flex-wrap items-center gap-2">
              <h3 class="break-all text-sm font-semibold text-slate-900 dark:text-white" :class="viewMode === 'network' || viewMode === 'peer' ? 'font-mono' : ''">
                {{ group.title }}
              </h3>
              <span
                v-if="group.badge"
                class="rounded px-1.5 py-0.5 text-[10px] font-medium"
                :class="group.badge === '离线'
                  ? 'bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-300'
                  : group.badge === '通配'
                    ? 'bg-blue-100 text-blue-700 dark:bg-blue-900/40 dark:text-blue-300'
                    : 'bg-emerald-100 text-emerald-700 dark:bg-emerald-900/40 dark:text-emerald-300'"
              >
                {{ group.badge }}
              </span>
              <span v-if="group.subtitle" class="font-mono text-xs text-slate-500 dark:text-slate-400">
                {{ group.subtitle }}
              </span>
            </div>
            <span class="text-xs text-slate-500 dark:text-slate-400">{{ group.items.length }} 条规则</span>
          </div>

          <div class="space-y-1.5">
            <div
              v-for="{ index, rule } in group.items"
              :key="`${group.key}-${index}`"
              class="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs dark:border-slate-700 dark:bg-slate-800/90"
            >
              <span
                v-if="viewMode !== 'network'"
                class="rounded bg-slate-100 px-2 py-0.5 font-mono text-[11px] text-slate-600 dark:bg-slate-700 dark:text-slate-300"
                :title="rule.network_code"
              >
                {{ rule.network_code }}
              </span>

              <div v-if="viewMode !== 'source'" class="flex flex-wrap items-center gap-1">
                <span class="text-[11px] text-slate-400">源</span>
                <span
                  v-if="rule.source_any"
                  class="rounded-full border border-blue-200 bg-blue-50 px-2 py-0.5 font-medium text-blue-700 dark:border-blue-800 dark:bg-blue-950/50 dark:text-blue-300"
                >
                  任意节点
                </span>
                <template v-else>
                  <span
                    v-for="id in rule.source_device_ids"
                    :key="id"
                    class="inline-flex items-center gap-1 rounded-full border px-2 py-0.5"
                    :class="formatDeviceChip(rule.network_code, id).online
                      ? 'border-slate-300 bg-slate-50 text-slate-800 dark:border-slate-600 dark:bg-slate-900/50 dark:text-slate-100'
                      : 'border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-300'"
                    :title="id"
                  >
                    <span>{{ formatDeviceChip(rule.network_code, id).label }}</span>
                    <span v-if="formatDeviceChip(rule.network_code, id).addr" class="font-mono text-[10px] text-slate-400">
                      {{ formatDeviceChip(rule.network_code, id).addr }}
                    </span>
                  </span>
                </template>
              </div>

              <span v-if="viewMode !== 'source' && viewMode !== 'destination'" class="font-semibold text-slate-400">→</span>

              <div v-if="viewMode !== 'destination'" class="flex flex-wrap items-center gap-1">
                <span class="text-[11px] text-slate-400">目标</span>
                <span
                  v-if="rule.destination_any"
                  class="rounded-full border border-blue-200 bg-blue-50 px-2 py-0.5 font-medium text-blue-700 dark:border-blue-800 dark:bg-blue-950/50 dark:text-blue-300"
                >
                  任意节点
                </span>
                <template v-else>
                  <span
                    v-for="id in rule.destination_device_ids"
                    :key="id"
                    class="inline-flex items-center gap-1 rounded-full border px-2 py-0.5"
                    :class="formatDeviceChip(rule.network_code, id).online
                      ? 'border-slate-300 bg-slate-50 text-slate-800 dark:border-slate-600 dark:bg-slate-900/50 dark:text-slate-100'
                      : 'border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-300'"
                    :title="id"
                  >
                    <span>{{ formatDeviceChip(rule.network_code, id).label }}</span>
                    <span v-if="formatDeviceChip(rule.network_code, id).addr" class="font-mono text-[10px] text-slate-400">
                      {{ formatDeviceChip(rule.network_code, id).addr }}
                    </span>
                  </span>
                </template>
              </div>

              <div v-if="viewMode !== 'peer'" class="flex flex-wrap items-center gap-1">
                <span class="text-[11px] text-slate-400">经由</span>
                <span
                  v-if="rule.target_peer_any"
                  class="rounded-full border border-indigo-200 bg-indigo-50 px-2 py-0.5 font-medium text-indigo-700 dark:border-indigo-800 dark:bg-indigo-950/50 dark:text-indigo-300"
                >
                  任意 VNTS
                </span>
                <template v-else>
                  <span
                    v-for="addr in rule.target_peers"
                    :key="addr"
                    class="rounded-full border px-2 py-0.5 font-mono text-[11px]"
                    :class="peerMap.has(addr)
                      ? 'border-indigo-200 bg-indigo-50/70 text-indigo-700 dark:border-indigo-800 dark:bg-indigo-950/40 dark:text-indigo-300'
                      : 'border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-300'"
                  >
                    {{ addr }}
                  </span>
                </template>
              </div>

              <div class="ml-auto flex shrink-0 items-center gap-1">
                <button
                  type="button"
                  :disabled="!canEdit"
                  class="rounded px-2 py-1 text-xs font-medium text-blue-600 hover:bg-blue-50 disabled:opacity-50 dark:text-blue-400 dark:hover:bg-blue-950/40"
                  @click="openEditModal(index)"
                >
                  编辑
                </button>
                <button
                  type="button"
                  :disabled="!canEdit"
                  class="rounded px-2 py-1 text-xs font-medium text-red-600 hover:bg-red-50 disabled:opacity-50 dark:text-red-400 dark:hover:bg-red-950/40"
                  @click="removeRule(index)"
                >
                  删除
                </button>
              </div>
            </div>
          </div>
        </section>
      </div>

      <!-- 保存按钮 -->
      <div class="flex items-center gap-3 pt-1">
        <button
          type="button"
          :disabled="!canEdit || !dirty"
          class="rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold text-white hover:bg-blue-700 disabled:opacity-50"
          @click="save"
        >
          {{ saving ? '保存中…' : '保存规则' }}
        </button>
        <span v-if="dirty" class="text-xs text-amber-600 dark:text-amber-400">
          有未保存的规则变更
        </span>
      </div>
    </div>

    <!-- 创建 / 编辑规则弹窗 -->
    <BaseModal
      :open="modalOpen"
      :title="editingIndex === null ? '创建中继规则' : '编辑中继规则'"
      wide
      @close="modalOpen = false"
    >
      <form class="space-y-4" @submit.prevent="commitDraft">
        <p v-if="draftError" role="alert" class="rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700 dark:border-red-900/50 dark:bg-red-950/40 dark:text-red-300">
          {{ draftError }}
        </p>

        <!-- 所在网络 -->
        <div>
          <label class="mb-1.5 block text-xs font-semibold text-slate-700 dark:text-slate-200">所在网络</label>
          <select
            :value="draft.network_code"
            :class="inputClass"
            @change="onDraftNetworkChange(($event.target as HTMLSelectElement).value)"
          >
            <option value="" disabled>{{ availableNetworks.length ? '请选择所在网络' : '暂无可选网络' }}</option>
            <option v-for="code in availableNetworks" :key="code" :value="code">
              {{ code }}（{{ devicesFor(code).length }} 台设备，{{ onlineCountFor(code) }} 在线）
            </option>
          </select>
        </div>

        <!-- 源设备 / 目标设备 -->
        <div class="grid gap-4 sm:grid-cols-2">
          <!-- 源设备 -->
          <div class="flex flex-col rounded-lg border border-slate-200 p-3 dark:border-slate-700">
            <div class="flex items-center justify-between gap-2">
              <span class="text-xs font-semibold text-slate-700 dark:text-slate-200">源设备</span>
              <label class="inline-flex cursor-pointer items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300">
                <input
                  type="checkbox"
                  :checked="draft.source_any"
                  class="rounded border-slate-300 text-blue-600 focus:ring-blue-500 dark:border-slate-600"
                  @change="onToggleDraftAny('source', ($event.target as HTMLInputElement).checked)"
                />
                任意节点
              </label>
            </div>

            <div
              v-if="draft.source_any"
              class="mt-2.5 rounded-md bg-blue-50 px-2.5 py-2 text-xs text-blue-700 dark:bg-blue-950/40 dark:text-blue-300"
            >
              允许该网络任意源节点
            </div>

            <template v-else>
              <div v-if="draft.source_device_ids.length" class="mt-2 flex flex-wrap gap-1.5">
                <span
                  v-for="id in draft.source_device_ids"
                  :key="id"
                  class="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs"
                  :class="formatDeviceChip(draft.network_code, id).online
                    ? 'border-blue-200 bg-blue-50 text-blue-700 dark:border-blue-800 dark:bg-blue-950/50 dark:text-blue-300'
                    : 'border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-300'"
                >
                  <span class="max-w-32 truncate">{{ formatDeviceChip(draft.network_code, id).label }}</span>
                  <span v-if="!formatDeviceChip(draft.network_code, id).online" class="text-[10px]">离线</span>
                  <button type="button" class="leading-none opacity-70 hover:opacity-100" @click="toggleItem(draft.source_device_ids, id)">×</button>
                </span>
              </div>

              <div class="relative mt-2">
                <input
                  v-model="sourceSearch"
                  type="text"
                  placeholder="搜索名称、IP 或设备 ID…"
                  class="w-full rounded-md border border-slate-300 bg-transparent py-1.5 pl-2.5 pr-7 text-xs placeholder:text-slate-400 focus:border-blue-500 focus:outline-none dark:border-slate-600"
                />
                <button
                  v-if="sourceSearch"
                  type="button"
                  aria-label="清空源设备搜索"
                  class="absolute right-1.5 top-1/2 -translate-y-1/2 rounded px-1 text-xs text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                  @click="sourceSearch = ''"
                >
                  ×
                </button>
              </div>

              <div class="mt-2 max-h-44 space-y-1 overflow-y-auto pr-1">
                <p
                  v-if="devicesFor(draft.network_code).length === 0"
                  class="rounded border border-dashed border-slate-200 px-2.5 py-3 text-center text-xs text-slate-400 dark:border-slate-700"
                >
                  当前无可选设备
                </p>
                <p
                  v-else-if="filteredSourceDevices.length === 0"
                  class="rounded border border-dashed border-slate-200 px-2.5 py-3 text-center text-xs text-slate-400 dark:border-slate-700"
                >
                  未找到匹配「{{ sourceSearch.trim() }}」的设备
                </p>
                <label
                  v-for="dev in filteredSourceDevices"
                  :key="dev.device_id"
                  class="flex cursor-pointer items-start gap-2 rounded-md border px-2.5 py-1.5 text-xs transition"
                  :class="draft.source_device_ids.includes(dev.device_id)
                    ? 'border-blue-400 bg-blue-50/70 dark:border-blue-600 dark:bg-blue-950/30'
                    : 'border-slate-200 hover:bg-slate-50 dark:border-slate-700 dark:hover:bg-slate-700/40'"
                >
                  <input
                    type="checkbox"
                    :checked="draft.source_device_ids.includes(dev.device_id)"
                    class="mt-0.5 rounded border-slate-300 text-blue-600 focus:ring-blue-500 dark:border-slate-600"
                    @change="toggleItem(draft.source_device_ids, dev.device_id)"
                  />
                  <span class="min-w-0 flex-1">
                    <span class="flex flex-wrap items-center gap-1.5">
                      <span class="truncate font-medium text-slate-900 dark:text-slate-100">
                        {{ formatDeviceName(dev, dev.device_id) }}
                      </span>
                      <span v-if="dev.local_online" class="rounded bg-emerald-100 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700 dark:bg-emerald-900/40 dark:text-emerald-300">
                        本机在线
                      </span>
                      <span v-if="dev.remote_peers.length" class="rounded bg-sky-100 px-1.5 py-0.5 text-[10px] font-medium text-sky-700 dark:bg-sky-900/40 dark:text-sky-300">
                        远端在线
                      </span>
                      <span v-if="!dev.local_online && !dev.remote_peers.length" class="rounded bg-slate-200/80 px-1.5 py-0.5 text-[10px] font-medium text-slate-600 dark:bg-slate-700 dark:text-slate-300">
                        离线
                      </span>
                    </span>
                    <span class="mt-0.5 block truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {{ formatDeviceAddr(dev) ? `${formatDeviceAddr(dev)} · ` : '' }}{{ dev.device_id }}
                    </span>
                  </span>
                </label>
              </div>
            </template>
          </div>

          <!-- 目标设备 -->
          <div class="flex flex-col rounded-lg border border-slate-200 p-3 dark:border-slate-700">
            <div class="flex items-center justify-between gap-2">
              <span class="text-xs font-semibold text-slate-700 dark:text-slate-200">目标设备</span>
              <label class="inline-flex cursor-pointer items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300">
                <input
                  type="checkbox"
                  :checked="draft.destination_any"
                  class="rounded border-slate-300 text-blue-600 focus:ring-blue-500 dark:border-slate-600"
                  @change="onToggleDraftAny('destination', ($event.target as HTMLInputElement).checked)"
                />
                任意节点
              </label>
            </div>

            <div
              v-if="draft.destination_any"
              class="mt-2.5 rounded-md bg-blue-50 px-2.5 py-2 text-xs text-blue-700 dark:bg-blue-950/40 dark:text-blue-300"
            >
              允许发往该网络任意目标节点
            </div>

            <template v-else>
              <div v-if="draft.destination_device_ids.length" class="mt-2 flex flex-wrap gap-1.5">
                <span
                  v-for="id in draft.destination_device_ids"
                  :key="id"
                  class="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs"
                  :class="formatDeviceChip(draft.network_code, id).online
                    ? 'border-blue-200 bg-blue-50 text-blue-700 dark:border-blue-800 dark:bg-blue-950/50 dark:text-blue-300'
                    : 'border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-300'"
                >
                  <span class="max-w-32 truncate">{{ formatDeviceChip(draft.network_code, id).label }}</span>
                  <span v-if="!formatDeviceChip(draft.network_code, id).online" class="text-[10px]">离线</span>
                  <button type="button" class="leading-none opacity-70 hover:opacity-100" @click="toggleItem(draft.destination_device_ids, id)">×</button>
                </span>
              </div>

              <div class="relative mt-2">
                <input
                  v-model="destSearch"
                  type="text"
                  placeholder="搜索名称、IP 或设备 ID…"
                  class="w-full rounded-md border border-slate-300 bg-transparent py-1.5 pl-2.5 pr-7 text-xs placeholder:text-slate-400 focus:border-blue-500 focus:outline-none dark:border-slate-600"
                />
                <button
                  v-if="destSearch"
                  type="button"
                  aria-label="清空目标设备搜索"
                  class="absolute right-1.5 top-1/2 -translate-y-1/2 rounded px-1 text-xs text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                  @click="destSearch = ''"
                >
                  ×
                </button>
              </div>

              <div class="mt-2 max-h-44 space-y-1 overflow-y-auto pr-1">
                <p
                  v-if="devicesFor(draft.network_code).length === 0"
                  class="rounded border border-dashed border-slate-200 px-2.5 py-3 text-center text-xs text-slate-400 dark:border-slate-700"
                >
                  当前无可选设备
                </p>
                <p
                  v-else-if="filteredDestDevices.length === 0"
                  class="rounded border border-dashed border-slate-200 px-2.5 py-3 text-center text-xs text-slate-400 dark:border-slate-700"
                >
                  未找到匹配「{{ destSearch.trim() }}」的设备
                </p>
                <label
                  v-for="dev in filteredDestDevices"
                  :key="dev.device_id"
                  class="flex cursor-pointer items-start gap-2 rounded-md border px-2.5 py-1.5 text-xs transition"
                  :class="draft.destination_device_ids.includes(dev.device_id)
                    ? 'border-blue-400 bg-blue-50/70 dark:border-blue-600 dark:bg-blue-950/30'
                    : 'border-slate-200 hover:bg-slate-50 dark:border-slate-700 dark:hover:bg-slate-700/40'"
                >
                  <input
                    type="checkbox"
                    :checked="draft.destination_device_ids.includes(dev.device_id)"
                    class="mt-0.5 rounded border-slate-300 text-blue-600 focus:ring-blue-500 dark:border-slate-600"
                    @change="toggleItem(draft.destination_device_ids, dev.device_id)"
                  />
                  <span class="min-w-0 flex-1">
                    <span class="flex flex-wrap items-center gap-1.5">
                      <span class="truncate font-medium text-slate-900 dark:text-slate-100">
                        {{ formatDeviceName(dev, dev.device_id) }}
                      </span>
                      <span v-if="dev.local_online" class="rounded bg-emerald-100 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700 dark:bg-emerald-900/40 dark:text-emerald-300">
                        本机在线
                      </span>
                      <span v-if="dev.remote_peers.length" class="rounded bg-sky-100 px-1.5 py-0.5 text-[10px] font-medium text-sky-700 dark:bg-sky-900/40 dark:text-sky-300">
                        远端在线
                      </span>
                      <span v-if="!dev.local_online && !dev.remote_peers.length" class="rounded bg-slate-200/80 px-1.5 py-0.5 text-[10px] font-medium text-slate-600 dark:bg-slate-700 dark:text-slate-300">
                        离线
                      </span>
                    </span>
                    <span class="mt-0.5 block truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {{ formatDeviceAddr(dev) ? `${formatDeviceAddr(dev)} · ` : '' }}{{ dev.device_id }}
                    </span>
                  </span>
                </label>
              </div>
            </template>
          </div>
        </div>

        <!-- 目标 VNTS -->
        <div class="flex flex-col rounded-lg border border-slate-200 p-3 dark:border-slate-700">
          <div class="flex items-center justify-between gap-2">
            <span class="text-xs font-semibold text-slate-700 dark:text-slate-200">目标 VNTS</span>
            <label class="inline-flex cursor-pointer items-center gap-1.5 text-xs text-slate-600 dark:text-slate-300">
              <input
                type="checkbox"
                :checked="draft.target_peer_any"
                class="rounded border-slate-300 text-blue-600 focus:ring-blue-500 dark:border-slate-600"
                @change="onToggleDraftAny('target_peer', ($event.target as HTMLInputElement).checked)"
              />
              任意 VNTS
            </label>
          </div>

          <div
            v-if="draft.target_peer_any"
            class="mt-2.5 rounded-md bg-blue-50 px-2.5 py-2 text-xs text-blue-700 dark:bg-blue-950/40 dark:text-blue-300"
          >
            允许转发至任意互联 VNTS
          </div>

          <template v-else>
            <div v-if="draft.target_peers.length" class="mt-2 flex flex-wrap gap-1.5">
              <span
                v-for="addr in draft.target_peers"
                :key="addr"
                class="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-xs"
                :class="peerMap.has(addr)
                  ? 'border-indigo-200 bg-indigo-50 text-indigo-700 dark:border-indigo-800 dark:bg-indigo-950/50 dark:text-indigo-300'
                  : 'border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-300'"
              >
                <span>{{ addr }}</span>
                <button type="button" class="font-sans leading-none opacity-70 hover:opacity-100" @click="toggleItem(draft.target_peers, addr)">×</button>
              </span>
            </div>

            <div class="mt-2.5 grid max-h-40 gap-1.5 overflow-y-auto pr-1 sm:grid-cols-2">
              <p
                v-if="options.peer_servers.length === 0"
                class="col-span-full rounded border border-dashed border-slate-200 px-2.5 py-3 text-center text-xs text-slate-400 dark:border-slate-700"
              >
                暂无互联 VNTS
              </p>
              <label
                v-for="peer in options.peer_servers"
                :key="peer.addr"
                class="flex cursor-pointer items-start gap-2 rounded-md border px-2.5 py-1.5 text-xs transition"
                :class="draft.target_peers.includes(peer.addr)
                  ? 'border-blue-400 bg-blue-50/70 dark:border-blue-600 dark:bg-blue-950/30'
                  : 'border-slate-200 hover:bg-slate-50 dark:border-slate-700 dark:hover:bg-slate-700/40'"
              >
                <input
                  type="checkbox"
                  :checked="draft.target_peers.includes(peer.addr)"
                  class="mt-0.5 rounded border-slate-300 text-blue-600 focus:ring-blue-500 dark:border-slate-600"
                  @change="toggleItem(draft.target_peers, peer.addr)"
                />
                <span class="min-w-0 flex-1">
                  <span class="block truncate font-mono font-medium text-slate-900 dark:text-slate-100" :title="peer.addr">
                    {{ peer.addr }}
                  </span>
                  <span class="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10px]">
                    <span
                      class="rounded px-1.5 py-0.5 font-medium"
                      :class="peer.is_outbound
                        ? 'bg-indigo-100 text-indigo-700 dark:bg-indigo-900/40 dark:text-indigo-300'
                        : 'bg-purple-100 text-purple-700 dark:bg-purple-900/40 dark:text-purple-300'"
                    >
                      {{ peer.is_outbound ? '主动连接' : '被动接受' }}
                    </span>
                    <span :class="peer.connected ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'">
                      {{ peer.connected ? `已连接 · ${peer.latency_ms}ms` : '未连接' }}
                    </span>
                  </span>
                </span>
              </label>
            </div>
          </template>
        </div>

        <div class="flex justify-end gap-2 pt-2">
          <button
            type="button"
            class="rounded-lg border border-slate-300 px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-600 dark:text-slate-200 dark:hover:bg-slate-700/60"
            @click="modalOpen = false"
          >
            取消
          </button>
          <button
            type="submit"
            class="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-700"
          >
            {{ editingIndex === null ? '添加到列表' : '更新规则' }}
          </button>
        </div>
      </form>
    </BaseModal>
  </section>
</template>
