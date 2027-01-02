<script setup lang="ts">
import { computed } from 'vue'
import { groupLabel, groupPath } from '../device-groups'
import Icon from './Icon.vue'
import SelectMenu from './SelectMenu.vue'
import type { ConsoleState } from './state'
const props = defineProps<{ s: ConsoleState }>()
const options = computed(() => {
  if (!props.s.grouping) return []
  const counts = new Map<string, number>()
  for (const device of props.s.data.devices) {
    for (const id of props.s.treeEnabled && device.group
      ? groupPath(props.s.data.groups, device.group).map((g) => g.id)
      : [device.group || 'none'])
      counts.set(id, (counts.get(id) || 0) + 1)
  }
  return [
    {
      value: 'all',
      label: props.s.t('All groups', '全部分组'),
      meta: String(props.s.data.devices.length)
    },
    {
      value: 'none',
      label: props.s.t('Ungrouped', '未分组'),
      meta: String(counts.get('none') || 0)
    },
    ...props.s.data.groups.map((g) => ({
      value: g.id,
      label: groupLabel(props.s.data.groups, g.id),
      meta: String(counts.get(g.id) || 0)
    }))
  ]
})
</script>
<template>
  <div v-if="s.capability.deviceGroups" class="resource-group-filter">
    <SelectMenu
      id="device-group-filter"
      :model-value="s.group"
      :options="options"
      icon="folder"
      :emphasized="s.group !== 'all'"
      :placeholder="s.t('All groups', '全部分组')"
      :aria-label="s.t('Select group', '选择分组')"
      align="start"
      @update:model-value="s.group = $event"
    />
    <button
      type="button"
      class="secondary group-manage"
      :aria-label="s.t('Manage groups', '管理分组')"
      @click="s.open('groups')"
    >
      <Icon name="folder" :size="16" />
      <span>{{ s.t('Manage groups', '管理分组') }}</span>
    </button>
  </div>
</template>
