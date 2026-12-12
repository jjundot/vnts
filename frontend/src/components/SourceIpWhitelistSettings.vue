<script setup lang="ts">
import {
  AlertCircle,
  CheckCircle2,
  Database,
  Download,
  Globe,
  Info,
  LoaderCircle,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  X,
} from '@lucide/vue'
import { computed, onMounted, ref, watch } from 'vue'
import { ApiError } from '@/api/client'
import { settingsApi } from '@/api/modules'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import RegionMultiSelect from '@/components/RegionMultiSelect.vue'
import { useToast } from '@/composables/useToast'
import type { SettingsSectionState } from '@/composables/useSettingsNavigation'
import type { IpGeoConfig, IpGeoStatus, RegionCatalogResponse, SourceIpWhitelistSettings } from '@/types'
import { formatBytes } from '@/utils/format'
import { describeRegionRule, emptyRegionCatalog } from '@/utils/regions'

const emit = defineEmits<{
  state: [value: SettingsSectionState]
}>()

const toast = useToast()
const loading = ref(false)
const saving = ref(false)
const updatingGeoDb = ref(false)
const loadError = ref('')
const confirmClearOpen = ref(false)

const ruleModes = [
  { value: 'regions', label: '地区 / 省市' },
  { value: 'cidrs', label: 'IP / 网段 (CIDR)' },
] as const
type RuleMode = keyof SourceIpWhitelistSettings

const defaultGeoConfig = (): IpGeoConfig => ({
  enabled: false,
  ip2region_path: 'data/ip2region_v4.xdb',
  ip2region_url: 'https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb',
  update_interval_hours: 168,
  geolite2_path: '',
  tencent_lbs_key: '',
})

const savedRules = ref<SourceIpWhitelistSettings>({ cidrs: [], regions: [] })
const rules = ref<SourceIpWhitelistSettings>({ cidrs: [], regions: [] })
const savedGeo = ref<IpGeoConfig>(defaultGeoConfig())
const geoConfig = ref<IpGeoConfig>(defaultGeoConfig())
const geoStatus = ref<IpGeoStatus>({
  enabled: false,
  ready: false,
  ip2region_loaded: false,
  ip2region_size_bytes: 0,
  ip2region_updated_at: null,
  geolite2_loaded: false,
  updating: false,
  last_error: null,
})

const input = ref('')
const ruleMode = ref<RuleMode>('regions')
const regionPickerRef = ref<InstanceType<typeof RegionMultiSelect> | null>(null)
const regionCatalog = ref<RegionCatalogResponse>(emptyRegionCatalog())

const ruleCount = computed(() => rules.value.cidrs.length + rules.value.regions.length)

const hasWhitelistChanges = computed(() =>
  ruleModes.some(({ value }) => {
    const current = rules.value[value]
    const saved = new Set(savedRules.value[value])
    return current.length !== saved.size || current.some((rule) => !saved.has(rule))
  }),
)

const hasGeoChanges = computed(
  () =>
    geoConfig.value.enabled !== savedGeo.value.enabled ||
    geoConfig.value.ip2region_path.trim() !== savedGeo.value.ip2region_path.trim() ||
    geoConfig.value.ip2region_url.trim() !== savedGeo.value.ip2region_url.trim() ||
    Number(geoConfig.value.update_interval_hours) !== Number(savedGeo.value.update_interval_hours) ||
    geoConfig.value.geolite2_path.trim() !== savedGeo.value.geolite2_path.trim() ||
    geoConfig.value.tencent_lbs_key.trim() !== savedGeo.value.tencent_lbs_key.trim(),
)

const hasChanges = computed(() => hasWhitelistChanges.value || hasGeoChanges.value)

const status = computed(() => {
  if (loadError.value) return { text: '加载失败', tone: 'danger' as const }
  if (loading.value) return { text: '正在读取', tone: 'neutral' as const }
  if (ruleCount.value === 0 && !geoConfig.value.enabled) {
    return { text: '允许全部来源 IP', tone: 'warning' as const }
  }
  return { text: `${ruleCount.value} 条白名单规则`, tone: 'success' as const }
})

const geoBadge = computed(() => {
  if (!geoStatus.value.enabled) return { text: '未启用', tone: 'neutral' as const }
  if (updatingGeoDb.value || geoStatus.value.updating) return { text: '更新中…', tone: 'warning' as const }
  if (geoStatus.value.ready) return { text: '离线库已就绪', tone: 'success' as const }
  if (geoStatus.value.last_error) return { text: '加载异常', tone: 'danger' as const }
  return { text: '初始化下载中', tone: 'warning' as const }
})

const updatedAtText = computed(() => {
  const ts = geoStatus.value.ip2region_updated_at
  if (!ts) return '-'
  return new Date(ts * 1000).toLocaleString()
})

watch(
  [status, hasChanges],
  () => emit('state', { status: status.value.text, tone: status.value.tone, dirty: hasChanges.value }),
  { immediate: true },
)

async function loadSettings() {
  loading.value = true
  loadError.value = ''
  try {
    const [whitelist, geoResp, catalog] = await Promise.all([
      settingsApi.getSourceIpWhitelist(),
      settingsApi.getIpGeo(),
      settingsApi.getIpGeoRegions(),
    ])
    savedRules.value = whitelist
    savedGeo.value = geoResp.config
    geoStatus.value = geoResp.status
    regionCatalog.value = catalog
    resetChanges()
  } catch (error) {
    loadError.value = error instanceof ApiError ? error.message : '无法读取源 IP 与归属地配置'
  } finally {
    loading.value = false
  }
}

function addRule(raw: string, mode: RuleMode) {
  const value = raw.trim()
  if (!value) return true
  if (mode === 'regions' && new TextEncoder().encode(value).length > 64) {
    toast.error(`地区规则“${value}”超过 64 字节`)
    return false
  }
  const exists =
    mode === 'regions'
      ? rules.value.regions.some((item) => item.toLowerCase() === value.toLowerCase())
      : rules.value.cidrs.includes(value)
  if (!exists) rules.value[mode].push(value)
  return true
}

function addTokens(raw: string) {
  const invalid = raw.split(/[,，\n\r]+/).filter((token) => !addRule(token, ruleMode.value))
  input.value = invalid.join(', ')
  return invalid.length === 0
}

function commitInput() {
  return addTokens(input.value)
}

function handleKeydown(event: KeyboardEvent) {
  if (event.key !== 'Enter' && event.key !== ',' && event.key !== '，') return
  event.preventDefault()
  commitInput()
}

function handlePaste(event: ClipboardEvent) {
  const text = event.clipboardData?.getData('text') ?? ''
  if (!/[,，\n\r]/.test(text)) return
  event.preventDefault()
  addTokens(text)
}

function removeRule(value: string, mode: RuleMode) {
  rules.value[mode] = rules.value[mode].filter((item) => item !== value)
}

function resetChanges() {
  rules.value = {
    cidrs: [...savedRules.value.cidrs],
    regions: [...savedRules.value.regions],
  }
  geoConfig.value = { ...savedGeo.value }
  input.value = ''
  regionPickerRef.value?.resetQuery()
}

function requestSave() {
  const pendingOk = ruleMode.value === 'regions'
    ? (regionPickerRef.value?.commitPendingInput() ?? true)
    : commitInput()
  if (saving.value || !pendingOk || !hasChanges.value) return
  if (hasWhitelistChanges.value && ruleCount.value === 0 && (savedRules.value.cidrs.length + savedRules.value.regions.length > 0)) {
    confirmClearOpen.value = true
    return
  }
  void saveSettings()
}

async function saveSettings() {
  if (saving.value) return
  saving.value = true
  try {
    if (hasGeoChanges.value) {
      const geoResp = await settingsApi.updateIpGeo({
        ...geoConfig.value,
        update_interval_hours: Math.max(0, Math.floor(Number(geoConfig.value.update_interval_hours) || 0)),
      })
      savedGeo.value = geoResp.config
      geoConfig.value = { ...geoResp.config }
      geoStatus.value = geoResp.status
    }
    if (hasWhitelistChanges.value) {
      const updated = await settingsApi.updateSourceIpWhitelist(rules.value)
      savedRules.value = updated
      rules.value = { cidrs: [...updated.cidrs], regions: [...updated.regions] }
    }
    input.value = ''
    confirmClearOpen.value = false
    toast.success('源 IP 与离线归属地策略已保存')
  } catch (error) {
    toast.error(error instanceof ApiError ? error.message : '保存配置失败')
  } finally {
    saving.value = false
  }
}

async function updateIp2RegionNow() {
  if (updatingGeoDb.value) return
  if (hasGeoChanges.value) {
    toast.info('请先保存当前归属地配置后再触发更新')
    return
  }
  updatingGeoDb.value = true
  try {
    const resp = await settingsApi.triggerIpGeoUpdate()
    savedGeo.value = resp.config
    geoConfig.value = { ...resp.config }
    geoStatus.value = resp.status
    toast.success('ip2region 离线库更新完成')
  } catch (error) {
    toast.error(error instanceof ApiError ? error.message : '更新 ip2region 离线库失败')
    try {
      const latest = await settingsApi.getIpGeo()
      geoStatus.value = latest.status
    } catch {
      // ignore refresh failure
    }
  } finally {
    updatingGeoDb.value = false
  }
}

onMounted(loadSettings)
</script>

<template>
  <section aria-labelledby="source-ip-whitelist-title" class="space-y-4">
    <header class="rounded-xl border border-slate-200 bg-white px-5 py-4 shadow-sm dark:border-slate-700 dark:bg-slate-800 sm:px-6">
      <div class="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div class="flex items-start gap-3">
          <div class="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-blue-50 text-blue-600 dark:bg-blue-500/10 dark:text-blue-400">
            <Globe :size="21" />
          </div>
          <div class="min-w-0">
            <div class="flex flex-wrap items-center gap-2">
              <h2 id="source-ip-whitelist-title" class="font-semibold text-slate-950 dark:text-white">源 IP 白名单与离线归属地</h2>
              <span class="status-pill" :class="`status-${status.tone}`">{{ status.text }}</span>
            </div>
            <p class="mt-1 text-sm leading-5 text-slate-500 dark:text-slate-400">
              基于本地离线库（ip2region + 可选 GeoLite2）查询归属地并按 CIDR / 地区限制客户端隧道接入，不影响 Web 管理后台。
            </p>
            <details class="help-details mt-2">
              <summary>工作原理与默认行为</summary>
              <p>归属地功能默认关闭：关闭时不下载数据库、不占用内存、不校验地区规则（仅配置的 CIDR 白名单生效）。</p>
              <p>启用后，首次若本地不存在 ip2region.xdb 将自动从配置 URL 下载，并按设定周期后台更新；客户端仅在建连/换 IP 时微秒级查本地库，不向外部发查询请求。若配置了地区白名单且归属地不匹配或库未就绪，则拒绝客户端连接（局域网/回环 IP 默认放行）。</p>
            </details>
          </div>
        </div>
      </div>
    </header>

    <div v-if="loading" class="rounded-xl border border-slate-200 bg-white p-6 shadow-sm dark:border-slate-700 dark:bg-slate-800" aria-label="正在加载设置">
      <div class="animate-pulse space-y-5">
        <div class="h-20 rounded-lg bg-slate-100 dark:bg-slate-700/70"></div>
        <div class="h-10 rounded-lg bg-slate-100 dark:bg-slate-700/70"></div>
        <div class="h-32 rounded-lg bg-slate-100 dark:bg-slate-700/70"></div>
      </div>
    </div>

    <div v-else-if="loadError" class="rounded-xl border border-red-200 bg-white p-8 text-center shadow-sm dark:border-red-500/30 dark:bg-slate-800">
      <AlertCircle :size="26" class="mx-auto text-red-500" />
      <h3 class="mt-3 font-semibold text-slate-900 dark:text-slate-100">策略加载失败</h3>
      <p class="mx-auto mt-1 max-w-md text-sm text-slate-500 dark:text-slate-400">{{ loadError }}</p>
      <button type="button" class="secondary-button mt-5" @click="loadSettings">
        <RefreshCw :size="15" />重新加载
      </button>
    </div>

    <template v-else>
      <!-- 离线归属地库配置 -->
      <div class="rounded-xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-700 dark:bg-slate-800 sm:p-6">
        <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div class="flex items-center gap-2.5">
            <Database :size="18" class="text-blue-600 dark:text-blue-400" />
            <h3 class="text-sm font-semibold text-slate-900 dark:text-slate-100">离线归属地数据库（ip2region / GeoLite2）</h3>
            <span class="status-pill" :class="`status-${geoBadge.tone}`">{{ geoBadge.text }}</span>
          </div>
          <label class="inline-flex cursor-pointer items-center gap-2.5 select-none">
            <input
              v-model="geoConfig.enabled"
              type="checkbox"
              class="h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-500 dark:border-slate-600 dark:bg-slate-900"
            />
            <span class="text-sm font-medium text-slate-700 dark:text-slate-200">启用归属地查询与地区限制</span>
          </label>
        </div>

        <div class="mt-4 grid gap-4 sm:grid-cols-2">
          <div>
            <label for="ip2region-path" class="mb-1.5 block text-xs font-medium text-slate-600 dark:text-slate-300">
              ip2region 本地文件路径
            </label>
            <input
              id="ip2region-path"
              v-model="geoConfig.ip2region_path"
              type="text"
              class="field w-full font-mono text-xs"
              placeholder="data/ip2region_v4.xdb"
            />
          </div>
          <div>
            <label for="ip2region-interval" class="mb-1.5 block text-xs font-medium text-slate-600 dark:text-slate-300">
              自动更新间隔（小时，0 为不自动更新）
            </label>
            <input
              id="ip2region-interval"
              v-model.number="geoConfig.update_interval_hours"
              type="number"
              min="0"
              max="8760"
              class="field w-full font-mono text-xs"
              placeholder="168"
            />
          </div>
          <div class="sm:col-span-2">
            <label for="ip2region-url" class="mb-1.5 block text-xs font-medium text-slate-600 dark:text-slate-300">
              ip2region 下载地址（首次下载与定期更新）
            </label>
            <input
              id="ip2region-url"
              v-model="geoConfig.ip2region_url"
              type="text"
              class="field w-full font-mono text-xs"
              placeholder="https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb"
            />
          </div>
          <div class="sm:col-span-2">
            <label for="geolite2-path" class="mb-1.5 block text-xs font-medium text-slate-600 dark:text-slate-300">
              GeoLite2-City.mmdb 本地路径（可选，提供原生英文/时区/IPv6 支持）
            </label>
            <input
              id="geolite2-path"
              v-model="geoConfig.geolite2_path"
              type="text"
              class="field w-full font-mono text-xs"
              placeholder="留空则仅使用 ip2region"
            />
          </div>
          <div class="sm:col-span-2">
            <label for="tencent-lbs-key" class="mb-1.5 block text-xs font-medium text-slate-600 dark:text-slate-300">
              腾讯位置服务 Key（可选兜底：本地库不存在或地区不匹配时通过 apis.map.qq.com 二次校验）
            </label>
            <input
              id="tencent-lbs-key"
              v-model="geoConfig.tencent_lbs_key"
              type="text"
              class="field w-full font-mono text-xs"
              placeholder="留空则禁用腾讯位置服务兜底"
            />
          </div>
        </div>

        <div class="mt-4 flex flex-col gap-3 rounded-lg border border-slate-100 bg-slate-50/70 px-4 py-3 text-xs text-slate-600 dark:border-slate-700 dark:bg-slate-900/40 dark:text-slate-300 sm:flex-row sm:items-center sm:justify-between">
          <div class="space-y-1">
            <div class="flex flex-wrap gap-x-4 gap-y-1">
              <span>ip2region：<strong>{{ geoStatus.ip2region_loaded ? `已加载 (${formatBytes(geoStatus.ip2region_size_bytes)})` : '未加载' }}</strong></span>
              <span>GeoLite2：<strong>{{ geoStatus.geolite2_loaded ? '已加载' : '未配置/未加载' }}</strong></span>
              <span v-if="geoStatus.ip2region_updated_at">更新时间：{{ updatedAtText }}</span>
            </div>
            <p v-if="geoStatus.last_error" class="text-red-600 dark:text-red-400">
              最近异常：{{ geoStatus.last_error }}
            </p>
          </div>
          <button
            type="button"
            class="secondary-button"
            :disabled="!geoStatus.enabled || updatingGeoDb || geoStatus.updating || hasGeoChanges"
            @click="updateIp2RegionNow"
          >
            <LoaderCircle v-if="updatingGeoDb || geoStatus.updating" :size="15" class="animate-spin" />
            <Download v-else :size="15" />
            {{ updatingGeoDb || geoStatus.updating ? '正在更新…' : '立即下载 / 更新 ip2region' }}
          </button>
        </div>
      </div>

      <!-- 源 IP / 地区白名单 -->
      <div class="rounded-xl border border-slate-200 bg-white p-5 shadow-sm dark:border-slate-700 dark:bg-slate-800 sm:p-6">
        <div>
          <h3 class="text-sm font-semibold text-slate-900 dark:text-slate-100">源 IP 白名单规则</h3>
          <div
            class="mt-3 flex gap-3 rounded-lg border px-4 py-3"
            :class="ruleCount === 0
              ? 'border-amber-200 bg-amber-50/70 dark:border-amber-500/25 dark:bg-amber-500/5'
              : 'border-emerald-200 bg-emerald-50/70 dark:border-emerald-500/25 dark:bg-emerald-500/5'"
          >
            <Info v-if="ruleCount === 0" :size="18" class="mt-0.5 shrink-0 text-amber-600 dark:text-amber-400" />
            <CheckCircle2 v-else :size="18" class="mt-0.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
            <div>
              <p class="text-sm font-semibold text-slate-800 dark:text-slate-200">
                {{ ruleCount === 0 ? '允许全部来源 IP 接入' : '仅允许匹配白名单或局域网来源 IP 接入' }}
              </p>
              <p class="mt-1 text-sm leading-5 text-slate-500 dark:text-slate-400">
                {{ ruleCount === 0 ? '未配置任何 CIDR 或地区规则。' : '仅在客户端建连或来源 IP 变化时校验；Web 管理后台不受此限制。' }}
              </p>
              <p v-if="rules.regions.length > 0 && !geoConfig.enabled" class="mt-1 text-xs font-medium text-amber-700 dark:text-amber-300">
                提示：你配置了地区规则，但上方“启用归属地查询与地区限制”尚未开启，开启并保存后地区白名单才会生效。
              </p>
            </div>
          </div>
        </div>

        <div class="mt-5 border-t border-slate-100 pt-5 dark:border-slate-700">
          <label for="source-ip-rule-mode" class="sr-only">规则类型</label>
          <label for="source-ip-rule-input" class="sr-only">白名单规则</label>
          <div
            v-if="ruleMode === 'cidrs'"
            class="grid grid-cols-[minmax(0,1fr)_auto] gap-2 sm:grid-cols-[auto_minmax(0,1fr)_auto]"
          >
            <select id="source-ip-rule-mode" v-model="ruleMode" class="field col-span-2 w-full sm:col-span-1 sm:w-auto">
              <option v-for="mode in ruleModes" :key="mode.value" :value="mode.value">{{ mode.label }}</option>
            </select>
            <input
              id="source-ip-rule-input"
              v-model="input"
              type="text"
              class="field w-full min-w-0"
              placeholder="例如 1.2.3.4/32 或 114.80.0.0/16"
              @keydown="handleKeydown"
              @paste="handlePaste"
            />
            <button type="button" class="secondary-button" :disabled="!input.trim()" @click="commitInput">
              <Plus :size="16" />添加
            </button>
          </div>
          <div v-else class="grid grid-cols-1 gap-2 sm:grid-cols-[auto_minmax(0,1fr)]">
            <select id="source-ip-rule-mode" v-model="ruleMode" class="field w-full sm:w-auto">
              <option v-for="mode in ruleModes" :key="mode.value" :value="mode.value">{{ mode.label }}</option>
            </select>
            <RegionMultiSelect
              ref="regionPickerRef"
              v-model="rules.regions"
              :catalog="regionCatalog"
              @error="toast.error($event)"
            />
          </div>
          <details class="help-details mt-2">
            <summary>格式与多选说明</summary>
            <p>仅按编码精确匹配，不支持模糊文本：中国省/市使用国标 6 位行政区划码（GB/T 2260 adcode），支持多选并自由混选——只选省（如 440000 广东省）匹配该省内任意城市，选市（如 331000 浙江台州 vs 321200 江苏泰州）按市级编码精确匹配；海外地区使用 2 位 ISO 3166-1 国家码（如 US、JP、SG）。</p>
            <p>CIDR 支持单个 IP（自动按 /32 或 /128 规范化）以及 IPv4 / IPv6 网段，支持以逗号或换行批量粘贴。</p>
          </details>
        </div>

        <div class="mt-5 border-t border-slate-100 pt-5 dark:border-slate-700">
          <div class="mb-3 flex items-center justify-between gap-3">
            <h3 class="text-sm font-semibold text-slate-900 dark:text-slate-100">当前列表</h3>
            <span class="text-sm text-slate-400 dark:text-slate-500">{{ ruleCount }} 项</span>
          </div>
          <div v-if="ruleCount === 0" class="rounded-lg border border-dashed border-slate-300 px-4 py-9 text-center dark:border-slate-600">
            <Globe :size="24" class="mx-auto text-slate-300 dark:text-slate-600" />
            <p class="mt-2 text-sm font-medium text-slate-600 dark:text-slate-300">源 IP 白名单为空</p>
            <p class="mt-1 text-sm text-slate-400 dark:text-slate-500">当前允许来自任意公网 IP 的客户端连接。</p>
          </div>
          <div v-else class="flex max-h-48 min-h-24 flex-wrap content-start gap-2 overflow-y-auto rounded-lg border border-slate-200 bg-slate-50/60 p-3 dark:border-slate-600 dark:bg-slate-900/40" tabindex="0" aria-label="允许的源 IP 规则列表">
            <span v-for="cidr in rules.cidrs" :key="`cidr-${cidr}`" class="code-chip font-mono">
              <span class="font-sans text-xs opacity-80">CIDR</span>
              {{ cidr }}
              <button type="button" class="rounded p-0.5 transition hover:bg-blue-100 hover:text-blue-900 dark:hover:bg-blue-500/20 dark:hover:text-blue-100" :aria-label="`移除 CIDR ${cidr}`" @click="removeRule(cidr, 'cidrs')">
                <X :size="13" />
              </button>
            </span>
            <span v-for="region in rules.regions" :key="`region-${region}`" class="region-chip">
              <span class="text-xs opacity-80">{{ describeRegionRule(region, regionCatalog).tag }}</span>
              {{ describeRegionRule(region, regionCatalog).display }}
              <span v-if="describeRegionRule(region, regionCatalog).code" class="font-mono text-[11px] opacity-70">{{ describeRegionRule(region, regionCatalog).code }}</span>
              <button type="button" class="rounded p-0.5 transition hover:bg-emerald-100 hover:text-emerald-900 dark:hover:bg-emerald-500/20 dark:hover:text-emerald-100" :aria-label="`移除地区 ${describeRegionRule(region, regionCatalog).display}`" @click="removeRule(region, 'regions')">
                <X :size="13" />
              </button>
            </span>
          </div>
        </div>
      </div>
    </template>

    <Transition name="action-bar">
      <div v-if="hasChanges" class="sticky bottom-4 z-10 flex flex-col gap-3 rounded-xl border border-amber-200 bg-white/95 px-4 py-3 shadow-lg shadow-slate-900/10 backdrop-blur dark:border-amber-500/30 dark:bg-slate-800/95 sm:flex-row sm:items-center sm:justify-between">
        <p class="text-sm font-medium text-amber-700 dark:text-amber-300">源 IP 与归属地配置有未保存的修改</p>
        <div class="flex justify-end gap-2">
          <button type="button" class="ghost-button" :disabled="saving" @click="resetChanges"><RotateCcw :size="15" />撤销</button>
          <button type="button" class="primary-button" :disabled="saving" @click="requestSave">
            <LoaderCircle v-if="saving" :size="15" class="animate-spin" />
            <Save v-else :size="15" />{{ saving ? '保存中...' : '保存策略' }}
          </button>
        </div>
      </div>
    </Transition>

    <ConfirmDialog
      :open="confirmClearOpen"
      message="确定要清空源 IP 白名单吗？清空后将允许来自任意 IP 的客户端接入隧道。"
      confirm-text="确认清空"
      :loading="saving"
      @close="confirmClearOpen = false"
      @confirm="saveSettings"
    />
  </section>
</template>

<style scoped>
@reference "../style.css";
.field { @apply rounded-lg border border-slate-200 bg-white px-3.5 py-2.5 text-sm text-slate-800 placeholder:text-slate-400 outline-none transition focus:border-blue-400 focus:ring-2 focus:ring-blue-100 dark:border-slate-600 dark:bg-slate-900 dark:text-slate-200 dark:focus:border-blue-500 dark:focus:ring-blue-500/20; }
.status-pill { @apply inline-flex w-fit shrink-0 items-center rounded-full px-2.5 py-1 text-xs font-semibold; }
.status-neutral { @apply bg-slate-100 text-slate-600 dark:bg-slate-700 dark:text-slate-300; }
.status-success { @apply bg-emerald-50 text-emerald-700 dark:bg-emerald-500/10 dark:text-emerald-300; }
.status-warning { @apply bg-amber-50 text-amber-700 dark:bg-amber-500/10 dark:text-amber-300; }
.status-danger { @apply bg-red-50 text-red-700 dark:bg-red-500/10 dark:text-red-300; }
.secondary-button { @apply inline-flex shrink-0 items-center justify-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3.5 py-2.5 text-sm font-semibold text-slate-700 transition hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700; }
.ghost-button { @apply inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-sm font-medium text-slate-600 transition hover:bg-slate-100 disabled:opacity-50 dark:text-slate-300 dark:hover:bg-slate-700; }
.primary-button { @apply inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-blue-700 disabled:opacity-50; }
.code-chip { @apply inline-flex h-8 items-center gap-1.5 rounded-lg border border-blue-200 bg-blue-50 px-2.5 text-sm font-medium text-blue-700 dark:border-blue-500/30 dark:bg-blue-500/10 dark:text-blue-300; }
.region-chip { @apply inline-flex h-8 items-center gap-1.5 rounded-lg border border-emerald-200 bg-emerald-50 px-2.5 text-sm font-medium text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300; }
.help-details summary { @apply inline-flex cursor-pointer list-none items-center gap-1 text-sm font-medium text-blue-600 hover:text-blue-700 dark:text-blue-400 dark:hover:text-blue-300; }
.help-details summary::after { content: ''; @apply h-1.5 w-1.5 rotate-45 border-b border-r border-current transition-transform; }
.help-details[open] summary::after { @apply rotate-[225deg]; }
.help-details p { @apply mt-2 max-w-2xl text-sm leading-6 text-slate-500 dark:text-slate-400; }
.action-bar-enter-active, .action-bar-leave-active { transition: opacity 0.16s ease, transform 0.16s ease; }
.action-bar-enter-from, .action-bar-leave-to { opacity: 0; transform: translateY(8px); }
</style>
