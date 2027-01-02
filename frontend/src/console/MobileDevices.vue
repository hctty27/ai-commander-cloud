<script setup lang="ts">
import type { ConsoleState } from './state'
import Icon from './Icon.vue'
import DeviceName from './DeviceName.vue'
import MobileDeviceMeta from './MobileDeviceMeta.vue'
import Pager from './Pager.vue'
import DeviceStatusTabs from './DeviceStatusTabs.vue'
import DeviceGroupSelect from './DeviceGroupSelect.vue'
import { computed, ref, watch } from 'vue'
import { deviceTree } from '../device-groups'
const props = defineProps<{ s: ConsoleState }>()
const collapsed = ref(new Set<string>())
const seenFolders = new Set<string>()
watch(
  () => props.s.data.groups.map((g) => g.id),
  (ids) => {
    const next = new Set(collapsed.value)
    for (const id of ids)
      if (!seenFolders.has(id)) {
        seenFolders.add(id)
        next.add(id)
      }
    for (const id of seenFolders)
      if (!ids.includes(id)) {
        seenFolders.delete(id)
        next.delete(id)
      }
    collapsed.value = next
  },
  { immediate: true }
)

const treeMode = computed(() => props.s.treeEnabled && props.s.group === 'all')
const treeRows = computed(() =>
  deviceTree(
    props.s.data.groups,
    props.s.filtered,
    collapsed.value,
    !!props.s.search.trim() || props.s.status !== 'all'
  )
)
function toggleFolder(id: string) {
  const next = new Set(collapsed.value)
  if (next.has(id)) next.delete(id)
  else next.add(id)
  collapsed.value = next
}
function clearFilters() {
  props.s.search = ''
  props.s.status = 'all'
  props.s.group = 'all'
}
</script>
<template>
  <section class="mobile-devices" data-console-view="devices">
    <header class="mobile-page-head resource-title">
      <h1>{{ s.t('Devices', '设备') }}</h1>
      <button
        id="add-device"
        class="primary mobile-primary"
        :aria-label="s.t('Add device', '添加设备')"
        @click="s.open('pair')"
      >
        <Icon name="plus" />{{ s.t('Add device', '添加设备') }}
      </button>
    </header>
    <div class="mobile-resource-block mobile-device-filters">
      <DeviceStatusTabs :s="s" />
      <label class="search-box mobile-search"
        ><Icon name="search" :size="19" /><input
          id="device-search"
          v-model="s.search"
          :placeholder="s.t('Search devices', '搜索设备')"
          :aria-label="s.t('Search devices', '搜索设备')"
      /></label>
      <div class="mobile-filters resource-filter-row">
        <DeviceGroupSelect :s="s" />
        <button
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
    </div>
    <p v-if="s.loadState.devices === 'error'" class="inline-note" role="status">
      {{ s.t('Device list could not be refreshed.', '无法刷新设备列表。') }}
    </p>
    <p v-if="s.capability.deviceGroups && s.loadState.groups === 'error'" class="inline-note">
      {{ s.tr('Group refresh unavailable') }}
    </p>
    <div class="mobile-resource-block mobile-device-results">
      <header class="panel-heading">
        <h3>{{ s.t('Device list', '设备列表') }}</h3>
        <button v-if="treeMode" class="secondary" @click="s.open('new-group')">
          <Icon name="plus" :size="16" />{{ s.t('New folder', '新建目录') }}
        </button>
      </header>
      <div class="mobile-list">
        <template
          v-for="row in treeMode
            ? treeRows
            : s.rows.map((device) => ({ kind: 'device' as const, device, depth: 0 }))"
          :key="row.kind === 'group' ? row.group.id : row.device.id"
        >
          <div
            v-if="row.kind === 'group'"
            class="mobile-directory"
            :data-directory="row.group.id"
            :style="{ paddingInlineStart: Math.min(row.depth, 5) * 14 + 10 + 'px' }"
          >
            <button
              class="directory-toggle"
              :aria-expanded="!collapsed.has(row.group.id)"
              @click="toggleFolder(row.group.id)"
            >
              <span :class="{ closed: collapsed.has(row.group.id) }">⌄</span
              ><Icon name="folder" :size="18" /><b>{{ row.group.name }}</b
              ><small>{{ row.count }}</small></button
            ><button
              class="icon-btn"
              data-action="group-menu"
              :aria-label="s.t('Group actions', '目录操作') + ' ' + row.group.name"
              @click="s.open('group-actions', { group: row.group })"
            >
              <Icon name="more" />
            </button>
          </div>
          <article
            v-else
            :data-device="row.device.id"
            :style="{
              paddingInlineStart: treeMode ? Math.min(row.depth, 5) * 14 + 12 + 'px' : undefined
            }"
            class="mobile-device device-card"
          >
            <div class="mobile-row-main">
              <DeviceName :d="row.device" /><button
                data-action="device-menu"
                class="icon-btn"
                aria-haspopup="dialog"
                :aria-label="s.t('Device actions', '设备操作') + ' ' + row.device.name"
                @click="s.askDevice('device-actions', row.device)"
              >
                <Icon name="more" />
              </button>
            </div>
            <MobileDeviceMeta :d="row.device" :s="s" :hide-group="treeMode" />
          </article>
        </template>
      </div>
      <div v-if="s.loadState.devices === 'loading' && !s.rows.length" class="empty" role="status">
        <span class="spinner" />
        <p>{{ s.tr('Loading…') }}</p>
      </div>
      <div
        v-else-if="!s.rows.length && !s.data.devices.length && !(treeMode && treeRows.length)"
        class="empty"
      >
        <Icon name="devices" :size="35" />
        <h3>{{ s.t('No devices yet', '还没有设备') }}</h3>
        <p class="muted">{{ s.tr('No devices yet. Pair a device to get started.') }}</p>
        <button class="primary" @click="s.open('pair')">
          <Icon name="plus" />{{ s.t('Add device', '添加设备') }}
        </button>
      </div>
      <div v-else-if="!s.rows.length && !(treeMode && treeRows.length)" class="empty filter-empty">
        <Icon name="devices" :size="35" />
        <h3>{{ s.t('No devices found', '没有匹配的设备') }}</h3>
        <button class="secondary" @click="clearFilters">
          {{ s.t('Clear filters', '清除筛选') }}
        </button>
      </div>
      <Pager v-if="!treeMode" :s="s" />
    </div>
  </section>
</template>

<style scoped>
.mobile-directory {
  display: flex;
  align-items: center;
  gap: 6px;
  min-height: 46px;
  border-bottom: 1px solid rgba(128, 128, 128, 0.14);
  padding-inline-end: 8px;
}
.directory-toggle {
  border: 0;
  background: transparent;
  color: inherit;
  display: flex;
  align-items: center;
  gap: 7px;
  min-height: 44px;
  text-align: left;
  flex: 1;
  min-width: 0;
}
.directory-toggle b {
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  font-weight: 600;
}
.directory-toggle small {
  opacity: 0.6;
}
.directory-toggle span.closed {
  transform: rotate(-90deg);
}
</style>
