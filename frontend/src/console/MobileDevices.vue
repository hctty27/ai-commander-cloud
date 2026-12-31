<script setup lang="ts">
import type { ConsoleState } from './state'
import Icon from './Icon.vue'
import DeviceName from './DeviceName.vue'
import VersionInfo from './VersionInfo.vue'
import DeviceStatus from './DeviceStatus.vue'
import Pager from './Pager.vue'
import StatusFilter from './StatusFilter.vue'
const props = defineProps<{ s: ConsoleState }>()
function clearFilters() {
  props.s.search = ''
  props.s.status = 'all'
  props.s.group = 'all'
}
</script>
<template>
  <section class="mobile-devices" data-console-view="devices">
    <header class="mobile-page-head">
      <div>
        <h1>{{ s.t('Devices', '设备') }}</h1>
        <p>
          <span id="summary-total">{{ s.data.devices.length }}</span>
          {{ s.t(s.data.devices.length === 1 ? 'device' : 'devices', '台设备') }} ·
          <span class="green"
            ><span id="summary-online">{{ s.online }}</span> {{ s.t('online', '在线') }}</span
          >
        </p>
      </div>
      <button
        id="add-device"
        class="primary mobile-primary"
        :aria-label="s.t('Add device', '添加设备')"
        @click="s.open('pair')"
      >
        <Icon name="plus" />{{ s.t('Add device', '添加设备') }}
      </button>
    </header>
    <label class="search-box mobile-search"
      ><Icon name="search" :size="19" /><input
        id="device-search"
        v-model="s.search"
        :placeholder="s.t('Search devices', '搜索设备')"
        :aria-label="s.t('Search devices', '搜索设备')"
    /></label>
    <div class="mobile-filters">
      <button
        v-if="s.capability.deviceGroups"
        id="device-group-filter"
        class="secondary"
        :class="{ 'is-filter-active': s.group !== 'all' }"
        aria-haspopup="dialog"
        @click="s.open('groups')"
      >
        <Icon name="folder" :size="16" /><span>{{
          s.group === 'all'
            ? s.t('All groups', '全部分组')
            : s.group === 'none'
              ? s.t('Ungrouped', '未分组')
              : s.data.groups.find((g) => g.id === s.group)?.name
        }}</span
        ><Icon name="down" :size="15" /></button
      ><StatusFilter :s="s" /><button
        id="reload"
        class="icon-btn border"
        :aria-label="s.t('Refresh', '刷新')"
        :disabled="s.refreshing"
        :aria-busy="s.refreshing"
        @click="s.manualRefresh()"
      >
        <Icon name="refresh" :size="17" :class="{ spinning: s.refreshing }" />
      </button>
    </div>
    <p v-if="s.loadState.devices === 'error'" class="inline-note" role="status">
      {{ s.t('Device list could not be refreshed.', '无法刷新设备列表。') }}
    </p>
    <p v-if="s.capability.deviceGroups && s.loadState.groups === 'error'" class="inline-note">
      {{ s.tr('Group refresh unavailable') }}
    </p>
    <div class="mobile-list">
      <article
        v-for="d in s.rows"
        :key="d.id"
        :data-device="d.id"
        class="mobile-device device-card"
      >
        <div class="mobile-row-main">
          <DeviceName :d="d" /><button
            data-action="device-menu"
            class="icon-btn"
            aria-haspopup="dialog"
            :aria-label="s.t('Device actions', '设备操作') + ' ' + d.name"
            @click="s.askDevice('device-actions', d)"
          >
            <Icon name="more" />
          </button>
        </div>
        <div class="mobile-row-meta">
          <DeviceStatus :d="d" :t="s.t" />
          <span v-if="d.group" class="mobile-row-group">
            <Icon name="folder" :size="13" />
            <span class="mobile-group-name">{{
              s.data.groups.find((g) => g.id === d.group)?.name
            }}</span>
          </span>
          <VersionInfo :d="d" :s="s" />
        </div>
      </article>
    </div>
    <div v-if="s.loadState.devices === 'loading' && !s.rows.length" class="empty" role="status">
      <span class="spinner" />
      <p>{{ s.tr('Loading…') }}</p>
    </div>
    <div v-else-if="!s.rows.length && !s.data.devices.length" class="empty">
      <Icon name="devices" :size="35" />
      <h3>{{ s.t('No devices yet', '还没有设备') }}</h3>
      <p class="muted">{{ s.tr('No devices yet. Pair a device to get started.') }}</p>
      <button class="primary" @click="s.open('pair')">
        <Icon name="plus" />{{ s.t('Add device', '添加设备') }}
      </button>
    </div>
    <div v-else-if="!s.rows.length" class="empty filter-empty">
      <Icon name="devices" :size="35" />
      <h3>{{ s.t('No devices found', '没有匹配的设备') }}</h3>
      <button class="secondary" @click="clearFilters">
        {{ s.t('Clear filters', '清除筛选') }}
      </button>
    </div>
    <Pager :s="s" />
  </section>
</template>
