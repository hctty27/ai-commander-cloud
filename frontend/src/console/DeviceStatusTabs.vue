<script setup lang="ts">
import { computed } from 'vue'
import type { ConsoleState } from './state'
const props = defineProps<{ s: ConsoleState }>()
const options = computed(() => [
  {
    value: 'all' as const,
    label: props.s.t('All devices', '全部设备'),
    number: props.s.data.devices.length,
    id: 'summary-total'
  },
  {
    value: 'online' as const,
    label: props.s.t('Online', '在线'),
    number: props.s.online,
    id: 'summary-online'
  },
  {
    value: 'offline' as const,
    label: props.s.t('Offline', '离线'),
    number: props.s.data.devices.length - props.s.online,
    id: 'summary-offline'
  }
])
</script>
<template>
  <div
    class="resource-tabs device-status-tabs"
    role="group"
    :aria-label="s.t('Status filter', '状态筛选')"
    id="device-status-filter"
  >
    <button
      v-for="option in options"
      :key="option.value"
      :class="{ active: s.status === option.value }"
      :aria-pressed="s.status === option.value"
      :data-status="option.value"
      @click="s.status = option.value"
    >
      <span>{{ option.label }}</span>
      <span class="tab-count" :id="option.id">{{ option.number }}</span>
    </button>
  </div>
</template>
