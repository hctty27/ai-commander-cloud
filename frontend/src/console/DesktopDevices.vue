<script setup lang="ts">
import type { ConsoleState } from './state'
import Icon from './Icon.vue'
import DeviceName from './DeviceName.vue'
import VersionInfo from './VersionInfo.vue'
import DeviceStatus from './DeviceStatus.vue'
import Pager from './Pager.vue'
import StatusFilter from './StatusFilter.vue'
import { ref, onMounted, onUnmounted, nextTick } from 'vue'
const props = defineProps<{ s: ConsoleState }>()
const menu = ref<{ device?: any; group?: any; x: number; y: number; above: boolean } | null>(null)
let trigger: HTMLElement | null = null
function show(e: MouseEvent, target: any) {
  e.stopPropagation()
  const rect = (e.currentTarget as HTMLElement).getBoundingClientRect()
  if (
    menu.value &&
    ((menu.value.device?.id === target.device?.id && target.device) ||
      (menu.value.group?.id === target.group?.id && target.group))
  ) {
    closeMenu()
    return
  }
  trigger = e.currentTarget as HTMLElement
  menu.value = {
    ...target,
    x: Math.max(12, rect.right - 208),
    y: rect.bottom + 6,
    above: false
  }
  nextTick(() => {
    const popup = document.querySelector<HTMLElement>('.desktop-popover')
    if (!popup || !menu.value) return
    const width = popup.offsetWidth
    const height = popup.offsetHeight
    const below = rect.bottom + 6
    const above = rect.top - height - 6
    menu.value.x = Math.max(8, Math.min(rect.right - width, innerWidth - width - 8))
    menu.value.y = Math.max(
      8,
      Math.min(below + height <= innerHeight - 8 ? below : above, innerHeight - height - 8)
    )
    popup.querySelector<HTMLElement>('button')?.focus()
  })
}
function closeMenu(restore = true) {
  if (menu.value) {
    menu.value = null
    if (restore) trigger?.focus()
    trigger = null
  }
}
function outside(e: MouseEvent) {
  if (menu.value && !(e.target as HTMLElement).closest('.desktop-popover')) closeMenu(false)
}
function dismissMenu() {
  closeMenu(false)
}
function key(e: KeyboardEvent) {
  if (!menu.value) return
  if (e.key === 'Escape') {
    e.preventDefault()
    closeMenu()
    return
  }
  if (['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) {
    const items = Array.from(
      document.querySelectorAll<HTMLElement>('.desktop-popover button:not(:disabled)')
    )
    if (!items.length) return
    e.preventDefault()
    const i = items.indexOf(document.activeElement as HTMLElement)
    items[
      e.key === 'Home'
        ? 0
        : e.key === 'End'
          ? items.length - 1
          : (i + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length
    ].focus()
  }
}
function clearFilters() {
  props.s.search = ''
  props.s.status = 'all'
  props.s.group = 'all'
}
function choose(kind: string) {
  const m = menu.value
  if (!m) return
  closeMenu()
  props.s.open(kind, m.device ? { device: m.device } : { group: m.group })
}
onMounted(() => {
  document.addEventListener('click', outside)
  document.addEventListener('keydown', key)
  window.addEventListener('scroll', dismissMenu, true)
  window.addEventListener('resize', dismissMenu)
})
onUnmounted(() => {
  document.removeEventListener('click', outside)
  document.removeEventListener('keydown', key)
  window.removeEventListener('scroll', dismissMenu, true)
  window.removeEventListener('resize', dismissMenu)
})
</script>
<template>
  <section class="desktop-devices" data-console-view="devices">
    <div class="page-heading">
      <div>
        <h1>{{ s.t('Devices', '设备') }}</h1>
        <div class="heading-sub">
          <span id="summary-total">{{ s.data.devices.length }}</span>
          {{ s.t(s.data.devices.length === 1 ? 'device' : 'devices', '台设备') }}
          <span class="bullet" />
          <span class="inline-good"
            ><i class="dot" /><span id="summary-online">{{ s.online }}</span>
            {{ s.t('online', '在线') }}</span
          >
        </div>
      </div>
      <button id="add-device" class="primary" @click="s.open('pair')">
        <Icon name="plus" />{{ s.t('Add device', '添加设备') }}
      </button>
    </div>
    <div class="device-workspace" :class="{ 'no-groups': !s.capability.deviceGroups }">
      <aside v-if="s.capability.deviceGroups" class="group-rail">
        <div class="rail-title">
          {{ s.t('Groups', '分组')
          }}<button
            id="group-create"
            class="icon-btn slim"
            :aria-label="s.t('New group', '新建分组')"
            @click="s.open('new-group')"
          >
            <Icon name="plus" :size="17" />
          </button>
        </div>
        <div class="group-row">
          <button
            :disabled="!s.grouping"
            class="group-item"
            data-group="all"
            :class="{ selected: s.group === 'all' }"
            @click="s.group = 'all'"
          >
            <Icon name="devices" :size="17" /><span>{{ s.t('All devices', '全部设备') }}</span
            ><small>{{ s.data.devices.length }}</small></button
          ><span class="group-action-slot" aria-hidden="true" />
        </div>
        <div class="group-row">
          <button
            :disabled="!s.grouping"
            class="group-item"
            data-group="none"
            :class="{ selected: s.group === 'none' }"
            @click="s.group = 'none'"
          >
            <Icon name="folder" :size="17" /><span>{{ s.t('Ungrouped', '未分组') }}</span
            ><small>{{ s.data.devices.filter((d) => !d.group).length }}</small></button
          ><span class="group-action-slot" aria-hidden="true" />
        </div>
        <div class="rail-divider" />
        <div v-for="g in s.data.groups" :key="g.id" class="group-row">
          <button
            :disabled="!s.grouping"
            class="group-item"
            :data-group="g.id"
            :title="g.name"
            :class="{ selected: s.group === g.id }"
            @click="s.group = g.id"
          >
            <Icon name="folder" :size="17" /><span>{{ g.name }}</span
            ><small>{{ s.data.devices.filter((d) => d.group === g.id).length }}</small></button
          ><button
            data-action="group-menu"
            class="icon-btn slim group-more"
            aria-haspopup="menu"
            :aria-expanded="menu?.group?.id === g.id"
            :aria-label="s.t('Group actions', '分组操作') + ' ' + g.name"
            @click="show($event, { group: g })"
          >
            <Icon name="more" :size="17" />
          </button>
        </div>
      </aside>
      <div class="table-panel">
        <p v-if="s.loadState.devices === 'error'" class="inline-note" role="status">
          {{ s.t('Device list could not be refreshed.', '无法刷新设备列表。') }}
        </p>
        <p v-if="s.capability.deviceGroups && s.loadState.groups === 'error'" class="inline-note">
          {{ s.tr('Group refresh unavailable') }}
        </p>
        <div class="table-toolbar">
          <label class="search-box"
            ><Icon name="search" :size="18" /><input
              id="device-search"
              v-model="s.search"
              :placeholder="s.t('Search devices', '搜索设备')"
              :aria-label="s.t('Search devices', '搜索设备')"
          /></label>
          <div class="toolbar-right">
            <button
              v-if="s.capability.deviceGroups"
              type="button"
              class="secondary desktop-group-picker"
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
              ><Icon name="down" :size="15" />
            </button>
            <StatusFilter :s="s" /><button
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
        <table class="device-table">
          <thead>
            <tr>
              <th>{{ s.t('Name', '设备名称') }}</th>
              <th>{{ s.t('Status', '状态') }}</th>
              <th>{{ s.t('Version', '版本') }}</th>
              <th>{{ s.t('Group', '分组') }}</th>
              <th class="actions-col">{{ s.t('Actions', '操作') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr class="device-card" v-for="d in s.rows" :key="d.id" :data-device="d.id">
              <td><DeviceName :d="d" /></td>
              <td><DeviceStatus :d="d" :t="s.t" /></td>
              <td><VersionInfo :d="d" :s="s" /></td>
              <td :data-empty="!d.group || undefined">
                <span class="muted">{{
                  s.data.groups.find((g) => g.id === d.group)?.name || '—'
                }}</span>
              </td>
              <td>
                <button
                  data-action="device-menu"
                  class="icon-btn"
                  aria-haspopup="menu"
                  :aria-expanded="menu?.device?.id === d.id"
                  :aria-label="s.t('Device actions', '设备操作') + ' ' + d.name"
                  @click="show($event, { device: d })"
                >
                  <Icon name="more" :size="20" />
                </button>
              </td>
            </tr>
          </tbody>
        </table>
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
      </div>
    </div>
    <Teleport to="body"
      ><div
        v-if="menu"
        class="desktop-popover"
        :style="{
          left: menu.x + 'px',
          top: menu.y + 'px',
          transform: menu.above ? 'translateY(-100%)' : ''
        }"
        role="menu"
        @click.stop
      >
        <template v-if="menu.device"
          ><button role="menuitem" data-action="rename" @click="choose('rename')">
            <Icon name="edit" :size="16" />{{ s.t('Rename', '重命名') }}</button
          ><button v-if="s.grouping" role="menuitem" data-action="move" @click="choose('move')">
            <Icon name="folder" :size="16" />{{ s.t('Move to group', '移动到分组') }}</button
          ><button
            v-if="
              menu.device.update &&
              menu.device.status === 'online' &&
              menu.device.progress !== 'updating'
            "
            role="menuitem"
            data-action="update"
            @click="choose('update')"
          >
            <Icon name="update" :size="16" />{{ s.t('Update', '更新') }}</button
          ><button
            v-if="menu.device.status === 'online'"
            role="menuitem"
            data-action="disconnect"
            @click="choose('disconnect')"
          >
            <Icon name="disconnect" :size="16" />{{ s.t('Disconnect', '断开连接') }}</button
          ><button
            role="menuitem"
            data-action="revoke"
            class="danger-text"
            @click="choose('revoke')"
          >
            <Icon name="unlink" :size="16" />{{ s.t('Unpair', '取消配对') }}
          </button></template
        ><template v-else
          ><button role="menuitem" data-action="rename-group" @click="choose('rename-group')">
            <Icon name="edit" :size="16" />{{ s.t('Rename group', '重命名分组') }}</button
          ><button
            role="menuitem"
            data-action="delete-group"
            class="danger-text"
            @click="choose('delete-group')"
          >
            <Icon name="trash" :size="16" />{{ s.t('Delete group', '删除分组') }}
          </button></template
        >
      </div></Teleport
    >
  </section>
</template>
