<script setup lang="ts">
import type { ConsoleState } from './state'
import Icon from './Icon.vue'
import DeviceName from './DeviceName.vue'
import VersionInfo from './VersionInfo.vue'
import DeviceStatus from './DeviceStatus.vue'
import Pager from './Pager.vue'
import DeviceStatusTabs from './DeviceStatusTabs.vue'
import DeviceGroupSelect from './DeviceGroupSelect.vue'
import { deviceTree, groupLabel } from '../device-groups'
import { computed, watch, ref, onMounted, onUnmounted, nextTick } from 'vue'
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
const drag = ref<{ kind: 'device' | 'group'; id: string } | null>(null)
function startDrag(e: DragEvent, kind: 'device' | 'group', id: string) {
  drag.value = { kind, id }
  if (e.dataTransfer) {
    e.dataTransfer.effectAllowed = 'move'
    e.dataTransfer.setData('text/plain', 'aic-folder-move')
  }
}
function dropFolder(e: DragEvent, target: string | null) {
  e.preventDefault()
  const item = drag.value
  drag.value = null
  if (!item || item.id === target) return
  void props.s.action(
    item.kind === 'group' ? 'move-group' : 'move',
    { id: item.id, group: target },
    'tree-move:' + item.id,
    props.s.t('Moved', '已移动')
  )
}
const menu = ref<{ device?: any; group?: any; x: number; y: number; above: boolean } | null>(null)
let trigger: HTMLElement | null = null
let anchor: DOMRect | null = null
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
  anchor = rect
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
    popup.querySelector<HTMLElement>('button')?.focus({ preventScroll: true })
  })
}
function closeMenu(restore = true) {
  if (menu.value) {
    menu.value = null
    if (restore) trigger?.focus({ preventScroll: true })
    trigger = null
    anchor = null
  }
}
function outside(e: MouseEvent) {
  if (menu.value && !(e.target as HTMLElement).closest('.desktop-popover')) closeMenu(false)
}
function dismissMenu() {
  closeMenu(false)
}
function dismissScrolledMenu() {
  if (!menu.value || !trigger || !anchor) return
  const rect = trigger.getBoundingClientRect()
  // Focus can scroll the trigger into view before opening, but the browser
  // may deliver that scroll event after the menu opens. Dismiss only when
  // the anchor actually moved, not for queued or internal menu scrolling.
  if (
    !trigger.isConnected ||
    Math.abs(rect.left - anchor.left) > 1 ||
    Math.abs(rect.top - anchor.top) > 1 ||
    Math.abs(rect.right - anchor.right) > 1 ||
    Math.abs(rect.bottom - anchor.bottom) > 1
  ) {
    closeMenu(false)
  }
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
function createChild() {
  const parent = menu.value?.group?.id
  closeMenu()
  if (parent) props.s.open('new-group', { parent })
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
  window.addEventListener('scroll', dismissScrolledMenu, true)
  window.addEventListener('resize', dismissMenu)
})
onUnmounted(() => {
  document.removeEventListener('click', outside)
  document.removeEventListener('keydown', key)
  window.removeEventListener('scroll', dismissScrolledMenu, true)
  window.removeEventListener('resize', dismissMenu)
})
</script>
<template>
  <section class="desktop-devices" data-console-view="devices">
    <header class="page-heading resource-title">
      <h1>{{ s.t('Devices', '设备') }}</h1>
      <button id="add-device" class="primary" @click="s.open('pair')">
        <Icon name="plus" />{{ s.t('Add device', '添加设备') }}
      </button>
    </header>
    <DeviceStatusTabs :s="s" />
    <div class="resource-list device-workspace no-groups">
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
            <DeviceGroupSelect :s="s" />
            <button
              v-if="treeMode"
              type="button"
              class="secondary"
              @click="s.open('new-group')"
              @dragover.prevent
              @drop="dropFolder($event, null)"
            >
              <Icon :name="drag ? 'folder' : 'plus'" :size="16" />{{
                drag ? s.t('Drop in root', '移到根目录') : s.t('New folder', '新建目录')
              }}
            </button>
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
        <table class="device-table">
          <thead>
            <tr>
              <th>{{ s.t('Name', '设备名称') }}</th>
              <th>{{ s.t('Status', '状态') }}</th>
              <th>{{ s.t('Version', '版本') }}</th>
              <th v-if="!treeMode">{{ s.t('Group', '分组') }}</th>
              <th class="actions-col">{{ s.t('Actions', '操作') }}</th>
            </tr>
          </thead>
          <tbody>
            <template
              v-for="row in treeMode
                ? treeRows
                : s.rows.map((device) => ({ kind: 'device' as const, device, depth: 0 }))"
              :key="row.kind === 'group' ? row.group.id : row.device.id"
            >
              <tr
                v-if="row.kind === 'group'"
                class="directory-row"
                :data-directory="row.group.id"
                draggable="true"
                @dragstart="startDrag($event, 'group', row.group.id)"
                @dragend="drag = null"
                @dragover.prevent
                @drop.stop="dropFolder($event, row.group.id)"
              >
                <td :colspan="treeMode ? 3 : 4">
                  <button
                    type="button"
                    :aria-expanded="!collapsed.has(row.group.id)"
                    class="directory-toggle"
                    :style="{ paddingInlineStart: Math.min(row.depth, 12) * 18 + 6 + 'px' }"
                    @click="toggleFolder(row.group.id)"
                  >
                    <span class="directory-chevron" :class="{ closed: collapsed.has(row.group.id) }"
                      >⌄</span
                    ><Icon name="folder" :size="18" /><span>{{ row.group.name }}</span
                    ><small>{{ row.count }}</small>
                  </button>
                </td>
                <td>
                  <button
                    data-action="group-menu"
                    class="icon-btn"
                    :aria-label="s.t('Group actions', '目录操作') + ' ' + row.group.name"
                    @click="show($event, { group: row.group })"
                  >
                    <Icon name="more" :size="20" />
                  </button>
                </td>
              </tr>
              <tr
                v-else
                class="device-card"
                :data-device="row.device.id"
                :draggable="treeMode"
                @dragstart="startDrag($event, 'device', row.device.id)"
                @dragend="drag = null"
              >
                <td
                  :style="{
                    paddingInlineStart: treeMode
                      ? Math.min(row.depth, 12) * 18 + 12 + 'px'
                      : undefined
                  }"
                >
                  <DeviceName :d="row.device" />
                </td>
                <td><DeviceStatus :d="row.device" :t="s.t" /></td>
                <td><VersionInfo :d="row.device" :s="s" /></td>
                <td v-if="!treeMode" :data-empty="!row.device.group || undefined">
                  <span class="muted">{{
                    (row.device.group && groupLabel(s.data.groups, row.device.group)) || '—'
                  }}</span>
                </td>
                <td>
                  <button
                    data-action="device-menu"
                    class="icon-btn"
                    aria-haspopup="menu"
                    :aria-expanded="menu?.device?.id === row.device.id"
                    :aria-label="s.t('Device actions', '设备操作') + ' ' + row.device.name"
                    @click="show($event, { device: row.device })"
                  >
                    <Icon name="more" :size="20" />
                  </button>
                </td>
              </tr>
            </template>
          </tbody>
        </table>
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
        <div
          v-else-if="!s.rows.length && !(treeMode && treeRows.length)"
          class="empty filter-empty"
        >
          <Icon name="devices" :size="35" />
          <h3>{{ s.t('No devices found', '没有匹配的设备') }}</h3>
          <button class="secondary" @click="clearFilters">
            {{ s.t('Clear filters', '清除筛选') }}
          </button>
        </div>
        <Pager v-if="!treeMode" :s="s" />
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
          ><button
            v-if="s.capability.deviceMemory"
            role="menuitem"
            data-action="memory"
            @click="choose('memory')"
          >
            <Icon name="folder" :size="16" />{{ s.t('Memory', '记忆') }}</button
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
          ><button
            v-if="s.treeEnabled"
            role="menuitem"
            data-action="create-child"
            @click="createChild"
          >
            <Icon name="plus" />{{ s.t('New subfolder', '新建子目录') }}</button
          ><button
            v-if="s.treeEnabled"
            role="menuitem"
            data-action="move-group"
            @click="choose('move-group')"
          >
            <Icon name="folder" />{{ s.t('Move folder', '移动目录') }}</button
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

<style scoped>
.directory-row td {
  padding-block: 6px;
}
.directory-toggle {
  min-height: 32px;
  display: flex;
  align-items: center;
  gap: 8px;
  background: transparent;
  border: 0;
  color: inherit;
  width: 100%;
  text-align: left;
  cursor: pointer;
}
.directory-toggle small {
  opacity: 0.65;
  font-variant-numeric: tabular-nums;
}
.directory-chevron {
  display: inline-block;
  transition: transform 0.15s;
  width: 12px;
  text-align: center;
}
.directory-chevron.closed {
  transform: rotate(-90deg);
}
.directory-row[draggable='true'],
.device-card[draggable='true'] {
  cursor: grab;
}
</style>
