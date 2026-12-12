<script setup lang="ts">
import {
  Check,
  ChevronDown,
  ChevronRight,
  MapPin,
  Plus,
  Search,
  X,
} from '@lucide/vue'
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import type {
  RegionCatalogCity,
  RegionCatalogGlobal,
  RegionCatalogProvince,
  RegionCatalogResponse,
} from '@/types'
import {
  describeRegionRule,
  findCityRuleIndex,
  findGlobalRuleIndex,
  findProvinceRuleIndex,
  isIsoCountryCode,
} from '@/utils/regions'

const props = defineProps<{
  modelValue: string[]
  catalog: RegionCatalogResponse
}>()

const emit = defineEmits<{
  'update:modelValue': [value: string[]]
  error: [message: string]
}>()

const rootRef = ref<HTMLElement | null>(null)
const searchInputRef = ref<HTMLInputElement | null>(null)
const open = ref(false)
const activeTab = ref<'china' | 'global'>('china')
const query = ref('')
const expandedProvinces = ref<Record<string, boolean>>({})

const selectedCount = computed(() => props.modelValue.length)

function isProvinceSelected(prov: RegionCatalogProvince): boolean {
  return findProvinceRuleIndex(props.modelValue, prov) !== -1
}

function isCitySelected(city: RegionCatalogCity): boolean {
  return findCityRuleIndex(props.modelValue, city) !== -1
}

function isGlobalSelected(item: RegionCatalogGlobal): boolean {
  return findGlobalRuleIndex(props.modelValue, item) !== -1
}

function toggleProvince(prov: RegionCatalogProvince) {
  const next = [...props.modelValue]
  const provIdx = findProvinceRuleIndex(next, prov)
  if (provIdx !== -1) {
    next.splice(provIdx, 1)
  } else {
    // 勾选全省时，清理该省下已单独勾选的冗余城市，写入 6 位国标省码
    for (const city of prov.cities) {
      const cityIdx = findCityRuleIndex(next, city)
      if (cityIdx !== -1) next.splice(cityIdx, 1)
    }
    next.push(prov.adcode)
  }
  emit('update:modelValue', next)
}

function toggleCity(prov: RegionCatalogProvince, city: RegionCatalogCity) {
  const next = [...props.modelValue]
  const cityIdx = findCityRuleIndex(next, city)
  if (cityIdx !== -1) {
    next.splice(cityIdx, 1)
  } else {
    // 若该省原本勾选了“全省”，点选具体城市时自动切换为按市级 adcode 精细匹配
    const provIdx = findProvinceRuleIndex(next, prov)
    if (provIdx !== -1) next.splice(provIdx, 1)
    next.push(city.adcode)
  }
  emit('update:modelValue', next)
}

function toggleGlobal(item: RegionCatalogGlobal) {
  const next = [...props.modelValue]
  const idx = findGlobalRuleIndex(next, item)
  if (idx !== -1) {
    next.splice(idx, 1)
  } else {
    next.push(item.value)
  }
  emit('update:modelValue', next)
}

function selectedCityCount(prov: RegionCatalogProvince): number {
  return prov.cities.filter((city) => isCitySelected(city)).length
}

function toggleExpand(adcode: string) {
  expandedProvinces.value = {
    ...expandedProvinces.value,
    [adcode]: !expandedProvinces.value[adcode],
  }
}

const directIsoCodeCandidate = computed(() => {
  const trimmed = query.value.trim()
  if (!isIsoCountryCode(trimmed)) return null
  const upper = trimmed.toUpperCase()
  const existsInCatalog = props.catalog.countries.some((c) => c.value.toUpperCase() === upper)
  if (existsInCatalog) return null
  const alreadySelected = props.modelValue.some((item) => item.trim().toUpperCase() === upper)
  return alreadySelected ? null : upper
})

function addDirectIsoCode() {
  const code = directIsoCodeCandidate.value
  if (!code) return
  emit('update:modelValue', [...props.modelValue, code])
  query.value = ''
}

function handleSearchKeydown(event: KeyboardEvent) {
  if (event.key === 'Escape') {
    open.value = false
    return
  }
  if (event.key === 'Enter') {
    event.preventDefault()
    if (directIsoCodeCandidate.value) {
      addDirectIsoCode()
    } else if (searchResults.value.length === 1) {
      searchResults.value[0]?.onToggle()
    }
  }
}

function clearAllRegions() {
  emit('update:modelValue', [])
}

function toggleOpen() {
  open.value = !open.value
  if (open.value) {
    void nextTick(() => searchInputRef.value?.focus())
  }
}

function handleDocumentClick(event: MouseEvent) {
  if (!open.value || !rootRef.value) return
  if (!rootRef.value.contains(event.target as Node)) {
    open.value = false
  }
}

function handleDocumentKeydown(event: KeyboardEvent) {
  if (event.key === 'Escape' && open.value) {
    open.value = false
  }
}

onMounted(() => {
  document.addEventListener('mousedown', handleDocumentClick)
  document.addEventListener('keydown', handleDocumentKeydown)
})

onBeforeUnmount(() => {
  document.removeEventListener('mousedown', handleDocumentClick)
  document.removeEventListener('keydown', handleDocumentKeydown)
})

interface SearchResultItem {
  key: string
  label: string
  code: string
  badge: string
  subtext?: string
  selected: boolean
  onToggle: () => void
}

const searchResults = computed<SearchResultItem[]>(() => {
  const q = query.value.trim().toLowerCase()
  if (!q) return []

  const hit = (...fields: string[]) =>
    fields.some((f) => f.toLowerCase().includes(q))

  const results: SearchResultItem[] = []

  for (const prov of props.catalog.provinces) {
    if (hit(prov.name, prov.short_name, prov.en, prov.adcode, prov.iso)) {
      results.push({
        key: `prov-${prov.adcode}`,
        label: prov.name,
        code: prov.adcode,
        badge: prov.is_municipality ? '直辖/特区' : '全省',
        subtext: prov.is_municipality ? undefined : '匹配该省内任意城市',
        selected: isProvinceSelected(prov),
        onToggle: () => toggleProvince(prov),
      })
    }
    for (const city of prov.cities) {
      if (hit(city.name, city.short_name, city.en, city.adcode, `${prov.short_name}${city.short_name}`)) {
        results.push({
          key: `city-${city.adcode}`,
          label: city.name,
          code: city.adcode,
          badge: '城市',
          subtext: prov.name,
          selected: isCitySelected(city),
          onToggle: () => toggleCity(prov, city),
        })
      }
    }
  }

  for (const country of props.catalog.countries) {
    if (['810000', '820000', '710000'].includes(country.value)) continue
    if (hit(country.name, country.en, country.code, country.value)) {
      results.push({
        key: `country-${country.value}`,
        label: country.name,
        code: country.code,
        badge: '国家/地区',
        selected: isGlobalSelected(country),
        onToggle: () => toggleGlobal(country),
      })
    }
  }

  return results.slice(0, 80)
})

const triggerSummary = computed(() => {
  if (props.modelValue.length === 0) return '点击多选中国省/市（6位国标码）或国家（ISO 2位码）…'
  const labels = props.modelValue.map((rule) => {
    const info = describeRegionRule(rule, props.catalog)
    return info.tag === '全省' ? `${info.display}(全省)` : info.display
  })
  const preview = labels.slice(0, 3).join('、')
  return labels.length > 3 ? `${preview} 等 ${labels.length} 项` : preview
})

defineExpose({
  commitPendingInput: () => true,
  resetQuery: () => {
    query.value = ''
    open.value = false
  },
})
</script>

<template>
  <div ref="rootRef" class="relative w-full min-w-0">
    <!-- 下拉触发器 -->
    <button
      type="button"
      class="trigger-button"
      :class="open ? 'border-blue-400 ring-2 ring-blue-100 dark:border-blue-500 dark:ring-blue-500/20' : ''"
      :aria-expanded="open"
      aria-haspopup="listbox"
      @click="toggleOpen"
    >
      <MapPin :size="16" class="shrink-0 text-emerald-600 dark:text-emerald-400" />
      <span
        class="min-w-0 flex-1 truncate text-left text-sm"
        :class="selectedCount === 0 ? 'text-slate-400 dark:text-slate-500' : 'text-slate-800 dark:text-slate-100'"
      >
        {{ triggerSummary }}
      </span>
      <span
        v-if="selectedCount > 0"
        class="shrink-0 rounded-full bg-emerald-50 px-2 py-0.5 text-xs font-semibold text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300"
      >
        已选 {{ selectedCount }}
      </span>
      <ChevronDown
        :size="16"
        class="shrink-0 text-slate-400 transition-transform"
        :class="open ? 'rotate-180' : ''"
      />
    </button>

    <!-- 多选下拉面板 -->
    <div
      v-if="open"
      class="absolute left-0 right-0 z-30 mt-2 overflow-hidden rounded-xl border border-slate-200 bg-white shadow-xl shadow-slate-900/10 dark:border-slate-600 dark:bg-slate-800"
    >
      <!-- 搜索栏 -->
      <div class="border-b border-slate-100 p-3 dark:border-slate-700">
        <div class="flex items-center gap-2">
          <div class="relative min-w-0 flex-1">
            <Search :size="15" class="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
            <input
              ref="searchInputRef"
              v-model="query"
              type="text"
              class="search-input"
              placeholder="搜索省/市/国标码/国家码（如 广东、440300、台州、JP、US）"
              @keydown="handleSearchKeydown"
            />
            <button
              v-if="query"
              type="button"
              class="absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-0.5 text-slate-400 hover:bg-slate-100 hover:text-slate-600 dark:hover:bg-slate-700 dark:hover:text-slate-200"
              aria-label="清空搜索"
              @click="query = ''"
            >
              <X :size="14" />
            </button>
          </div>
          <button
            v-if="directIsoCodeCandidate"
            type="button"
            class="add-custom-btn"
            @click="addDirectIsoCode"
          >
            <Plus :size="14" />添加 {{ directIsoCodeCandidate }}
          </button>
        </div>

        <!-- 分类切换（无搜索词时） -->
        <div v-if="!query.trim()" class="mt-2.5 flex items-center justify-between gap-2">
          <div class="inline-flex rounded-lg bg-slate-100 p-0.5 dark:bg-slate-900/70">
            <button
              type="button"
              class="tab-btn"
              :class="activeTab === 'china' ? 'tab-btn-active' : ''"
              @click="activeTab = 'china'"
            >
              中国省 / 市（34 省 · 全量地级市）
            </button>
            <button
              type="button"
              class="tab-btn"
              :class="activeTab === 'global' ? 'tab-btn-active' : ''"
              @click="activeTab = 'global'"
            >
              国家 / 地区（ISO 国家码）
            </button>
          </div>
          <span class="hidden text-xs text-slate-400 dark:text-slate-500 sm:inline">
            支持多选；只勾省匹配全省，选市按 6 位国标码精确匹配
          </span>
        </div>
      </div>

      <!-- 搜索结果列表 -->
      <div v-if="query.trim()" class="max-h-72 overflow-y-auto p-2">
        <div v-if="searchResults.length > 0" class="space-y-1">
          <button
            v-for="item in searchResults"
            :key="item.key"
            type="button"
            class="option-row"
            :class="item.selected ? 'option-row-selected' : ''"
            @click="item.onToggle()"
          >
            <span class="checkbox-box" :class="item.selected ? 'checkbox-box-checked' : ''">
              <Check v-if="item.selected" :size="12" :stroke-width="3" />
            </span>
            <span class="min-w-0 flex-1 text-left">
              <span class="text-sm font-medium text-slate-800 dark:text-slate-100">{{ item.label }}</span>
              <span class="ml-1.5 font-mono text-[11px] text-slate-400 dark:text-slate-500">{{ item.code }}</span>
              <span v-if="item.subtext" class="ml-2 text-xs text-slate-400 dark:text-slate-500">· {{ item.subtext }}</span>
            </span>
            <span class="rounded bg-slate-100 px-1.5 py-0.5 text-[11px] font-medium text-slate-600 dark:bg-slate-700 dark:text-slate-300">
              {{ item.badge }}
            </span>
          </button>
        </div>
        <div v-else class="px-3 py-5 text-center text-sm text-slate-500 dark:text-slate-400">
          未匹配到内置省/市或国家；海外国家也可直接输入 2 位 ISO 国家码（如 CH、SE、BR）添加。
        </div>
      </div>

      <!-- 中国省 / 市 树形多选 -->
      <div v-else-if="activeTab === 'china'" class="max-h-80 overflow-y-auto p-2">
        <p class="mb-2 rounded-lg bg-emerald-50/70 px-3 py-1.5 text-xs text-emerald-800 dark:bg-emerald-500/10 dark:text-emerald-300 sm:hidden">
          支持多选；只勾省匹配全省，展开可精细勾选地级市
        </p>
        <div class="space-y-1">
          <div
            v-for="prov in catalog.provinces"
            :key="prov.adcode"
            class="rounded-lg border border-transparent transition"
            :class="expandedProvinces[prov.adcode] ? 'border-slate-200 bg-slate-50/70 dark:border-slate-700 dark:bg-slate-900/40' : ''"
          >
            <div class="flex items-center gap-1.5 px-2 py-1.5">
              <!-- 勾选省（全省匹配） -->
              <button
                type="button"
                class="flex min-w-0 flex-1 items-center gap-2.5 rounded-md px-1.5 py-1 text-left transition hover:bg-slate-100/80 dark:hover:bg-slate-700/50"
                @click="toggleProvince(prov)"
              >
                <span
                  class="checkbox-box"
                  :class="isProvinceSelected(prov) ? 'checkbox-box-checked' : ''"
                >
                  <Check v-if="isProvinceSelected(prov)" :size="12" :stroke-width="3" />
                </span>
                <span class="truncate text-sm font-medium text-slate-800 dark:text-slate-100">
                  {{ prov.name }}
                </span>
                <span class="hidden shrink-0 font-mono text-[11px] text-slate-400 dark:text-slate-500 sm:inline">
                  {{ prov.adcode }}
                </span>
                <span
                  v-if="isProvinceSelected(prov)"
                  class="shrink-0 rounded-full bg-emerald-100 px-2 py-0.5 text-[11px] font-semibold text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300"
                >
                  {{ prov.is_municipality ? '已选' : '全省' }}
                </span>
                <span
                  v-else-if="selectedCityCount(prov) > 0"
                  class="shrink-0 rounded-full bg-blue-50 px-2 py-0.5 text-[11px] font-medium text-blue-700 dark:bg-blue-500/15 dark:text-blue-300"
                >
                  已选 {{ selectedCityCount(prov) }} 市
                </span>
              </button>

              <!-- 展开具体城市按钮 -->
              <button
                v-if="prov.cities.length > 0"
                type="button"
                class="inline-flex shrink-0 items-center gap-1 rounded-md px-2 py-1 text-xs font-medium text-slate-500 transition hover:bg-slate-100 hover:text-slate-800 dark:text-slate-400 dark:hover:bg-slate-700 dark:hover:text-slate-100"
                @click="toggleExpand(prov.adcode)"
              >
                <span>选城市 ({{ prov.cities.length }})</span>
                <ChevronDown v-if="expandedProvinces[prov.adcode]" :size="14" />
                <ChevronRight v-else :size="14" />
              </button>
            </div>

            <!-- 展开后的城市多选网格 -->
            <div
              v-if="prov.cities.length > 0 && expandedProvinces[prov.adcode]"
              class="border-t border-slate-200/70 px-3 pb-2.5 pt-2 dark:border-slate-700/70"
            >
              <div class="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  class="city-pill"
                  :class="isProvinceSelected(prov) ? 'city-pill-selected' : ''"
                  @click="toggleProvince(prov)"
                >
                  <Check v-if="isProvinceSelected(prov)" :size="12" :stroke-width="3" />
                  <span>不限城市（全省）</span>
                </button>
                <button
                  v-for="city in prov.cities"
                  :key="city.adcode"
                  type="button"
                  class="city-pill"
                  :class="isCitySelected(city) ? 'city-pill-selected' : ''"
                  :title="`${city.name} (${city.adcode})`"
                  @click="toggleCity(prov, city)"
                >
                  <Check v-if="isCitySelected(city)" :size="12" :stroke-width="3" />
                  <span>{{ city.short_name }}</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- 国家 / 地区多选（ISO 两位国家码） -->
      <div v-else class="max-h-80 overflow-y-auto p-3">
        <p class="mb-2 text-xs text-slate-500 dark:text-slate-400">
          常用国家/地区按 ISO 3166-1 两位国家码匹配（其余海外国家可在搜索框直接输入 2 位 ISO 国家码添加）
        </p>
        <div class="grid grid-cols-2 gap-1.5 sm:grid-cols-3">
          <button
            v-for="country in catalog.countries"
            :key="country.value"
            type="button"
            class="country-card"
            :class="isGlobalSelected(country) ? 'country-card-selected' : ''"
            @click="toggleGlobal(country)"
          >
            <span class="checkbox-box" :class="isGlobalSelected(country) ? 'checkbox-box-checked' : ''">
              <Check v-if="isGlobalSelected(country)" :size="12" :stroke-width="3" />
            </span>
            <span class="min-w-0 truncate text-left">
              <span class="block truncate text-xs font-medium text-slate-800 dark:text-slate-100">{{ country.name }}</span>
              <span class="block truncate text-[11px] text-slate-400 dark:text-slate-500">{{ country.en }} ({{ country.code }})</span>
            </span>
          </button>
        </div>
      </div>

      <!-- 底部操作栏 -->
      <div class="flex items-center justify-between gap-2 border-t border-slate-100 bg-slate-50/80 px-3 py-2 dark:border-slate-700 dark:bg-slate-900/50">
        <div class="flex items-center gap-3 text-xs text-slate-500 dark:text-slate-400">
          <span>已选 <strong class="text-slate-700 dark:text-slate-200">{{ selectedCount }}</strong> 个地区</span>
          <button
            v-if="selectedCount > 0"
            type="button"
            class="font-medium text-red-600 hover:text-red-700 dark:text-red-400 dark:hover:text-red-300"
            @click="clearAllRegions"
          >
            清空地区
          </button>
        </div>
        <button
          type="button"
          class="rounded-lg bg-blue-600 px-3 py-1 text-xs font-semibold text-white transition hover:bg-blue-700"
          @click="open = false"
        >
          完成
        </button>
      </div>
    </div>
  </div>
</template>

<style scoped>
@reference "../style.css";
.trigger-button {
  @apply flex w-full items-center gap-2 rounded-lg border border-slate-200 bg-white px-3.5 py-2.5 text-sm transition hover:border-slate-300 focus:outline-none dark:border-slate-600 dark:bg-slate-900 dark:hover:border-slate-500;
}
.search-input {
  @apply w-full rounded-lg border border-slate-200 bg-slate-50 py-2 pl-9 pr-8 text-sm text-slate-800 placeholder:text-slate-400 outline-none transition focus:border-blue-400 focus:bg-white focus:ring-2 focus:ring-blue-100 dark:border-slate-600 dark:bg-slate-900 dark:text-slate-200 dark:focus:border-blue-500 dark:focus:ring-blue-500/20;
}
.add-custom-btn {
  @apply inline-flex shrink-0 items-center gap-1 rounded-lg bg-emerald-600 px-3 py-2 text-xs font-semibold text-white transition hover:bg-emerald-700;
}
.tab-btn {
  @apply rounded-md px-2.5 py-1 text-xs font-medium text-slate-600 transition hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200;
}
.tab-btn-active {
  @apply bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-white;
}
.option-row {
  @apply flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 transition hover:bg-slate-100/80 dark:hover:bg-slate-700/50;
}
.option-row-selected {
  @apply bg-emerald-50/70 hover:bg-emerald-50 dark:bg-emerald-500/10 dark:hover:bg-emerald-500/15;
}
.checkbox-box {
  @apply flex h-4 w-4 shrink-0 items-center justify-center rounded border border-slate-300 bg-white text-white transition dark:border-slate-500 dark:bg-slate-900;
}
.checkbox-box-checked {
  @apply border-emerald-600 bg-emerald-600 dark:border-emerald-500 dark:bg-emerald-500;
}
.city-pill {
  @apply inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 transition hover:border-emerald-300 hover:bg-emerald-50/50 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200 dark:hover:border-emerald-500/50 dark:hover:bg-emerald-500/10;
}
.city-pill-selected {
  @apply border-emerald-500 bg-emerald-50 text-emerald-700 dark:border-emerald-500/70 dark:bg-emerald-500/15 dark:text-emerald-300;
}
.country-card {
  @apply flex items-center gap-2 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 transition hover:border-emerald-300 hover:bg-emerald-50/40 dark:border-slate-600 dark:bg-slate-800 dark:hover:border-emerald-500/50 dark:hover:bg-emerald-500/10;
}
.country-card-selected {
  @apply border-emerald-500 bg-emerald-50/70 dark:border-emerald-500/70 dark:bg-emerald-500/15;
}
</style>
