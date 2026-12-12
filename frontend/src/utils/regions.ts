import type {
  RegionCatalogCity,
  RegionCatalogGlobal,
  RegionCatalogProvince,
  RegionCatalogResponse,
} from '@/types'

export function emptyRegionCatalog(): RegionCatalogResponse {
  return {
    provinces: [],
    countries: [],
  }
}

export function isAdcode(raw: string): boolean {
  return /^\d{6}$/.test(raw.trim())
}

export function isIsoCountryCode(raw: string): boolean {
  return /^[A-Za-z]{2}$/.test(raw.trim())
}

export function findProvinceRuleIndex(rules: string[], prov: RegionCatalogProvince): number {
  return rules.findIndex((rule) => rule.trim() === prov.adcode)
}

export function findCityRuleIndex(rules: string[], city: RegionCatalogCity): number {
  return rules.findIndex((rule) => rule.trim() === city.adcode)
}

export function findGlobalRuleIndex(rules: string[], item: RegionCatalogGlobal): number {
  return rules.findIndex((rule) => rule.trim().toUpperCase() === item.value.toUpperCase())
}

export interface DescribedRegionRule {
  tag: string
  display: string
  code: string
}

export function describeRegionRule(
  rule: string,
  catalog: RegionCatalogResponse,
): DescribedRegionRule {
  const trimmed = rule.trim()
  const upper = trimmed.toUpperCase()

  for (const prov of catalog.provinces) {
    if (trimmed === prov.adcode) {
      return {
        tag: prov.is_municipality ? '直辖/特区' : '全省',
        display: prov.name,
        code: prov.adcode,
      }
    }
    for (const city of prov.cities) {
      if (trimmed === city.adcode) {
        return {
          tag: '城市',
          display: `${prov.short_name} · ${city.name}`,
          code: city.adcode,
        }
      }
    }
  }

  for (const country of catalog.countries) {
    if (upper === country.value.toUpperCase()) {
      return {
        tag: '国家/地区',
        display: country.name,
        code: country.code,
      }
    }
  }

  if (isAdcode(trimmed)) {
    return {
      tag: '行政码',
      display: trimmed,
      code: '',
    }
  }

  if (isIsoCountryCode(trimmed)) {
    return {
      tag: '国家码',
      display: upper,
      code: '',
    }
  }

  return {
    tag: '无效编码',
    display: trimmed,
    code: '',
  }
}
