<script setup lang="ts">
import type { Device, T } from './types'
import Icon from './Icon.vue'
defineProps<{ d: Device; t: T }>()
</script>
<template>
  <span v-if="d.progress === 'updating'" class="status blue update-indicator" data-phase="waiting"
    ><span class="spinner row-spinner" /> {{ t('Updating', '正在更新') }}</span
  ><span v-else class="status badge-status" :class="d.status"
    ><span class="dot" />{{
      d.status === 'online'
        ? t('Online', '在线')
        : d.reconnecting
          ? t('Offline · Reconnecting', '离线 · 重连中')
          : t('Offline', '离线')
    }}</span
  ><span
    v-if="d.progress === 'busy' || d.progress === 'unknown' || d.progress === 'rejected'"
    class="annotation warning update-indicator"
    :data-phase="d.progress"
    ><Icon name="info" :size="13" />{{
      d.progress === 'busy'
        ? t('Active tasks', '任务运行中')
        : d.progress === 'unknown'
          ? t('Result unconfirmed', '结果未确认')
          : t('Update declined', '更新被拒绝')
    }}</span
  >
</template>
