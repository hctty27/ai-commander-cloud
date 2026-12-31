<script setup lang="ts">
import { computed, ref, onMounted, onUnmounted, nextTick } from 'vue'
import Icon from './Icon.vue'
import SelectMenu from './SelectMenu.vue'
import SpaceDetails from './SpaceDetails.vue'
import type { ConsoleState } from './state'
const props = defineProps<{ s: ConsoleState }>()
const spaceOptions = computed(() =>
  props.s.data.spaces.map((space) => ({
    value: space.id,
    label: space.name,
    meta: space.role === 'owner' ? props.s.t('Owner', '所有者') : props.s.t('Member', '成员')
  }))
)
const menu = ref<{ space: any; x: number; y: number; above: boolean } | null>(null)
let trigger: HTMLElement | null = null
function showMenu(e: MouseEvent, space: any) {
  e.stopPropagation()
  const rect = (e.currentTarget as HTMLElement).getBoundingClientRect()
  if (menu.value && menu.value.space.id === space.id) {
    closeMenu()
    return
  }
  trigger = e.currentTarget as HTMLElement
  menu.value = {
    space,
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
function choose(kind: string) {
  const m = menu.value
  if (!m) return
  closeMenu(false)
  props.s.open(kind, { space: m.space })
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
  <section id="shared-spaces-root" data-console-view="spaces">
    <header class="page-heading">
      <div>
        <h1>{{ s.tr('Shared spaces') }}</h1>
        <div class="heading-sub">
          {{ s.data.spaces.length }}
          {{ s.t(s.data.spaces.length === 1 ? 'space' : 'spaces', '个空间') }}
        </div>
      </div>
      <div class="heading-actions">
        <button
          class="icon-btn border refresh-button"
          :aria-label="s.tr('Refresh')"
          @click="s.refreshSpaces()"
        >
          <Icon name="refresh" :size="17" /></button
        ><button class="secondary" @click="s.open('join-space')">{{ s.t('Join', '加入') }}</button
        ><button class="primary" id="create-space" @click="s.open('create-space')">
          <Icon name="plus" :size="19" />{{ s.t('Create', '创建') }}
        </button>
      </div>
    </header>
    <p v-if="s.loadState.spaces === 'error'" class="inline-note" role="alert">
      {{ s.tr('Request failed. Please try again.') }}
      <button class="text-button" @click="s.refreshSpaces()">{{ s.tr('Try again') }}</button>
    </p>
    <div class="desktop-space-picker">
      <SelectMenu
        v-model="s.selectedSpace"
        :options="spaceOptions"
        icon="spaces"
        block
        align="start"
        :placeholder="s.t('No shared spaces', '没有共享空间')"
        :aria-label="s.t('Select space', '选择空间')"
      />
      <button
        v-if="s.space"
        type="button"
        class="icon-btn border space-picker-more"
        :aria-label="s.t('Space actions', '空间操作') + ' ' + s.space.name"
        @click="s.open('space-actions', { space: s.space })"
      >
        <Icon name="more" :size="17" />
      </button>
    </div>
    <div class="space-layout" :class="{ 'is-empty': !s.data.spaces.length }">
      <aside class="spaces-index">
        <div class="rail-title">
          <span>{{ s.t('Spaces', '空间') }}</span><span class="badge">{{
            s.data.spaces.length
          }}</span>
        </div>
        <div
          v-for="space in s.data.spaces"
          :key="space.id"
          class="space-row"
          :class="{ selected: s.selectedSpace === space.id }"
        >
          <button
            class="space-item shared-space-row"
            :data-space="space.id"
            :title="space.name"
            :class="{ selected: s.selectedSpace === space.id }"
            @click="s.selectedSpace = space.id"
          >
            <span class="space-symbol"><Icon name="spaces" :size="16" /></span
            ><span class="space-title"
              ><strong>{{ space.name }}</strong
              ><small>{{
                space.role === 'owner' ? s.t('Owner', '所有者') : s.t('Member', '成员')
              }}</small></span
            >
          </button>
          <button
            data-action="space-menu"
            class="icon-btn slim space-more"
            aria-haspopup="menu"
            :aria-expanded="menu?.space?.id === space.id"
            :aria-label="s.t('Space actions', '空间操作') + ' ' + space.name"
            @click="showMenu($event, space)"
          >
            <Icon name="more" :size="16" />
          </button>
        </div>
        <div v-if="!s.data.spaces.length" class="space-rail-empty">
          {{
            s.loadState.spaces === 'loading'
              ? s.tr('Loading…')
              : s.t('No shared spaces', '没有共享空间')
          }}
        </div>
      </aside>
      <SpaceDetails :s="s" />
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
        <template v-if="menu.space.role === 'owner'">
          <button role="menuitem" data-action="rename-space" @click="choose('rename-space')">
            <Icon name="edit" :size="16" />{{ s.t('Rename space', '重命名空间') }}</button
          ><button
            role="menuitem"
            data-action="delete-space"
            class="danger-text"
            @click="choose('delete-space')"
          >
            <Icon name="trash" :size="16" />{{ s.t('Delete space', '删除空间') }}
          </button>
        </template>
        <button
          v-else
          role="menuitem"
          data-action="leave-space"
          class="danger-text"
          @click="choose('leave-space')"
        >
          <Icon name="logout" :size="16" />{{ s.t('Leave space', '退出空间') }}
        </button>
      </div></Teleport
    >
  </section>
</template>
