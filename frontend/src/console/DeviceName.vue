<script setup lang="ts">
import Icon from './Icon.vue'
import type { Device } from './types'
defineProps<{ d: Device }>()
</script>
<template>
  <div class="device-identity">
    <div
      class="os-icon"
      :class="d.platform"
      :role="d.platform === 'unknown' ? undefined : 'img'"
      :title="d.platform === 'linux' ? 'Linux' : d.platform === 'windows' ? 'Windows' : undefined"
      :aria-label="
        d.platform === 'linux' ? 'Linux' : d.platform === 'windows' ? 'Windows' : undefined
      "
    >
      <Icon :name="d.platform === 'unknown' ? 'devices' : d.platform" :size="23" />
    </div>
    <div class="identity-text">
      <strong class="row-name" :title="d.name">{{ d.name }}</strong><small
        v-if="d.platform !== 'unknown'"
        >{{ d.platform === 'linux' ? 'Linux' : d.platform === 'windows' ? 'Windows' : '' }}</small
      >
    </div>
  </div>
</template>
