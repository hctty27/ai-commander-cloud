<script setup lang="ts">
import Icon from './Icon.vue'
import type { ConsoleState } from './state'
defineProps<{ s: ConsoleState }>()
</script>
<template>
  <div class="pager device-pagination">
    <small
      >{{ s.filtered.length ? (s.p - 1) * s.perPage + 1 : 0 }}–{{
        Math.min(s.p * s.perPage, s.filtered.length)
      }}
      / {{ s.filtered.length }} {{ s.t('devices', '台设备') }}</small
    >
    <div class="pager-buttons">
      <button
        class="icon-btn"
        :disabled="s.p <= 1"
        :aria-label="s.t('Previous page', '上一页')"
        @click="s.p--"
      >
        <Icon name="left" :size="17" /></button
      ><span>{{ s.p }} / {{ s.totalPages }}</span
      ><button
        class="icon-btn"
        :disabled="s.p >= s.totalPages"
        :aria-label="s.t('Next page', '下一页')"
        @click="s.p++"
      >
        <Icon name="chevron" :size="17" />
      </button>
    </div>
  </div>
</template>
