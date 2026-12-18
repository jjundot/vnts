<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { networkApi, settingsApi } from '@/api/modules'
import type { SettingsSectionState } from '@/composables/useSettingsNavigation'
import type { PeerRelayRule } from '@/types'

const emit = defineEmits<{ state: [value: SettingsSectionState] }>()
const rules = ref<PeerRelayRule[]>([])
const networkCodes = ref<string[]>([])
const selectedNetwork = ref('')
const groups = computed(() => {
  const grouped = new Map<string, PeerRelayRule[]>()
  for (const rule of rules.value) {
    const group = grouped.get(rule.network_code) ?? []
    group.push(rule)
    grouped.set(rule.network_code, group)
  }
  return [...grouped].sort(([left], [right]) => left.localeCompare(right))
})
const saved = ref('')
const loading = ref(true)
const saving = ref(false)
const error = ref('')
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

async function load() {
  loading.value = true
  error.value = ''
  try {
    const [loaded, codes] = await Promise.all([settingsApi.getPeerRelayAllowlist(), networkApi.codes()])
    rules.value = loaded
    networkCodes.value = [...new Set(codes)].sort()
    saved.value = JSON.stringify(rules.value)
  } catch (cause) {
    error.value = cause instanceof Error ? cause.message : '读取规则失败'
  } finally {
    loading.value = false
  }
}

async function save() {
  if (!canEdit.value || !dirty.value) return
  const remaining = new Set(rules.value.map(rule => rule.network_code))
  const previous: PeerRelayRule[] = JSON.parse(saved.value)
  const cleared = [...new Set(previous.map(rule => rule.network_code))].filter(code => !remaining.has(code))
  if (cleared.length && !window.confirm(`网络「${cleared.join('、')}」将允许所有跨 VNTS 出站中继，确定保存吗？`)) return
  saving.value = true
  error.value = ''
  try {
    rules.value = await settingsApi.updatePeerRelayAllowlist(rules.value.map(rule => ({
      network_code: rule.network_code,
      source: rule.source.trim(),
      destination: rule.destination.trim(),
    })))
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
    <h2 class="font-semibold text-slate-950 dark:text-white">跨 VNTS 中继白名单</h2>
    <p class="mt-2 text-sm text-slate-600 dark:text-slate-300">
      仅检查本机发往其他 VNTS 的中继。按网络编号匹配，源和目标须命中该组的同一条规则。没有规则的组允许全部，保存后立即生效。
    </p>
    <p v-if="loading" class="mt-4 text-sm">正在读取规则…</p>
    <p v-if="error" role="alert" class="mt-4 text-sm text-red-600 dark:text-red-400">{{ error }}</p>
    <button v-if="!loading && !saved" type="button" class="mt-4 text-sm text-blue-600" @click="load">重试读取</button>
    <form v-if="saved" class="mt-4 space-y-3" @submit.prevent="save">
      <fieldset :disabled="!canEdit" class="space-y-3">
        <div class="flex flex-wrap items-end gap-3">
          <label class="text-sm">网络编号
            <select v-model="selectedNetwork" :class="inputClass">
              <option value="" disabled>{{ networkCodes.length ? '请选择网络编号' : '暂无可选网络' }}</option>
              <option v-for="code in networkCodes" :key="code" :value="code">{{ code }}</option>
            </select>
          </label>
          <button type="button" :disabled="!selectedNetwork" class="rounded-lg border border-slate-300 px-3 py-2 text-sm disabled:opacity-50 dark:border-slate-600" @click="rules.push({ network_code: selectedNetwork, source: '', destination: '' })">添加规则</button>
        </div>
        <section v-for="[code, group] in groups" :key="code" class="space-y-3 rounded-lg border border-slate-200 p-3 dark:border-slate-700">
          <h3 class="break-all text-sm font-semibold">{{ code }}</h3>
          <div v-for="(rule, index) in group" :key="index" class="grid items-end gap-3 sm:grid-cols-[1fr_1fr_auto]">
            <label class="text-sm">源 IPv4 CIDR
              <input v-model="rule.source" required :class="inputClass" placeholder="10.26.0.10/32" />
            </label>
            <label class="text-sm">目标 IPv4 CIDR
              <input v-model="rule.destination" required :class="inputClass" placeholder="10.26.2.0/24" />
            </label>
            <button type="button" class="rounded-lg px-3 py-2 text-sm text-red-600 dark:text-red-400" @click="rules.splice(rules.indexOf(rule), 1)">删除</button>
          </div>
        </section>
      </fieldset>
      <button type="submit" :disabled="!canEdit || !dirty" class="rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold text-white disabled:opacity-50">
        {{ saving ? '保存中…' : '保存规则' }}
      </button>
    </form>
  </section>
</template>
