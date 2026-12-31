<script setup lang="ts">
import {
  DropdownMenuRoot,
  DropdownMenuTrigger,
  DropdownMenuPortal,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator
} from 'reka-ui'
import { computed, ref } from 'vue'
import Icon from './Icon.vue'
import type { ConsoleState } from './state'
import type { Space } from './types'
const props = defineProps<{
  s: ConsoleState
  space: Space
  device?: Space['devices'][number]
  member?: Space['members'][number]
}>()
const trigger = ref<InstanceType<typeof DropdownMenuTrigger> | null>(null)
const t = (en: string, zh: string) => props.s.t(en, zh)
const label = computed(() =>
  props.device
    ? t('Sharing actions', '共享操作') + ' ' + props.device.name
    : props.member
      ? t('Member actions', '成员操作') + ' ' + props.member.email
      : t('Space actions', '空间操作') + ' ' + props.space.name
)
const entries = computed(() => {
  if (props.device)
    return props.device.state === 'pending'
      ? [
          {
            kind: 'cancel-share',
            label: t('Cancel request', '取消申请'),
            icon: 'close',
            danger: true
          }
        ]
      : [
          {
            kind: 'revoke-share',
            label: t('Revoke sharing', '撤销共享'),
            icon: 'unlink',
            danger: true
          }
        ]
  if (props.member)
    return [
      { kind: 'remove-member', label: t('Remove member', '移除成员'), icon: 'close', danger: true }
    ]
  if (props.space.role === 'owner')
    return [
      { kind: 'rename-space', label: t('Rename space', '重命名空间'), icon: 'edit', danger: false },
      { kind: 'delete-space', label: t('Delete space', '删除空间'), icon: 'trash', danger: true }
    ]
  return [
    { kind: 'leave-space', label: t('Leave space', '退出空间'), icon: 'logout', danger: true }
  ]
})
let pending: {
  kind: string
  target: {
    space: Space
    sharedDevice?: Space['devices'][number]
    member?: Space['members'][number]
  }
} | null = null
function select(kind: string) {
  // Capture the exact target when selecting, not the potentially refreshed row.
  pending = {
    kind,
    target: { space: props.space, sharedDevice: props.device, member: props.member }
  }
}
function afterClose(e: Event) {
  if (!pending) return
  e.preventDefault()
  const { kind, target } = pending
  pending = null
  ;(trigger.value?.$el as HTMLElement | undefined)?.focus({ preventScroll: true })
  props.s.open(kind, target)
}
</script>
<template>
  <DropdownMenuRoot :modal="false">
    <DropdownMenuTrigger
      ref="trigger"
      type="button"
      class="icon-btn border space-action-trigger"
      :class="{
        'space-row-action': device,
        'member-remove': member,
        'space-picker-more': !device && !member
      }"
      :aria-label="label"
      ><Icon name="more" :size="18"
    /></DropdownMenuTrigger>
    <DropdownMenuPortal>
      <DropdownMenuContent
        class="locale-menu space-actions-popover"
        align="end"
        :side-offset="6"
        :collision-padding="12"
        @close-auto-focus="afterClose"
      >
        <template v-for="(entry, index) in entries" :key="entry.kind">
          <DropdownMenuSeparator v-if="index > 0 && entry.danger" class="space-action-separator" />
          <DropdownMenuItem
            class="locale-option"
            :class="{ 'danger-text': entry.danger }"
            :data-action="entry.kind"
            @select="select(entry.kind)"
            ><Icon :name="entry.icon" />{{ entry.label }}</DropdownMenuItem
          >
        </template>
      </DropdownMenuContent>
    </DropdownMenuPortal>
  </DropdownMenuRoot>
</template>
