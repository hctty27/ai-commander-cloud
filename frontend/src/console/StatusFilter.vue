<script setup lang="ts">
import SelectMenu from './SelectMenu.vue'
import type { ConsoleState } from './state'
import { computed } from 'vue'
const props = defineProps<{ s: ConsoleState }>()
const options = computed(() => [
  { value: 'all', label: props.s.t('All statuses', '全部状态') },
  { value: 'online', label: props.s.t('Online', '在线') },
  { value: 'offline', label: props.s.t('Offline', '离线') }
])
function choose(value: string) {
  if (value === 'all' || value === 'online' || value === 'offline') props.s.status = value
}
</script>
<template>
  <SelectMenu
    id="device-status-filter"
    :model-value="s.status"
    :emphasized="s.status !== 'all'"
    :options="options"
    :aria-label="s.t('Status filter', '状态筛选')"
    menu-class="status-menu"
    @update:model-value="choose"
  />
</template>
