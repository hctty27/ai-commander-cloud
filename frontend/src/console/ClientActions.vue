<script setup lang="ts">
import {
  DropdownMenuRoot,
  DropdownMenuTrigger,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator
} from 'reka-ui'
import { ref } from 'vue'
import Icon from './Icon.vue'
import type { Client } from './types'
import type { ConsoleState } from './state'
const props = defineProps<{
  s: ConsoleState
  client: Client
  family?: Client['families'][number]
}>()
const trigger = ref<InstanceType<typeof DropdownMenuTrigger> | null>(null)
let pending: string | null = null
function select(kind: string) {
  pending = kind
}
function afterClose(e: Event) {
  if (!pending) return
  e.preventDefault()
  const kind = pending
  pending = null
  const button = trigger.value?.$el as HTMLElement | undefined
  button?.focus({ preventScroll: true })
  props.s.open(kind, { client: props.client, ...(props.family ? { family: props.family } : {}) })
}
</script>
<template>
  <DropdownMenuRoot :modal="false">
    <DropdownMenuTrigger
      ref="trigger"
      type="button"
      class="icon-btn border client-actions-trigger"
      :aria-label="s.t('Authorization actions', '授权操作')"
      ><Icon name="more"
    /></DropdownMenuTrigger>
    <DropdownMenuContent
      class="locale-menu client-actions-menu"
      align="end"
      :side-offset="6"
      :collision-padding="12"
      @close-auto-focus="afterClose"
    >
      <DropdownMenuItem
        v-if="family?.alias !== undefined"
        class="locale-option client-alias-edit"
        @select="select('client-alias')"
        ><Icon name="edit" />{{ s.t('Edit alias', '编辑别名') }}</DropdownMenuItem
      >
      <DropdownMenuItem v-if="family" class="locale-option client-extend" @select="select('extend')"
        ><Icon name="refresh" />{{ s.t('Extend', '延期') }}</DropdownMenuItem
      >
      <DropdownMenuSeparator v-if="family" class="client-action-separator" />
      <DropdownMenuItem
        class="locale-option client-revoke danger-text"
        @select="select('revoke-client')"
        ><Icon name="unlink" />{{
          client.familyCount > 1
            ? s.t('Revoke all client authorizations', '撤销该客户端全部授权')
            : s.t('Revoke authorization', '撤销授权')
        }}</DropdownMenuItem
      >
    </DropdownMenuContent>
  </DropdownMenuRoot>
</template>
