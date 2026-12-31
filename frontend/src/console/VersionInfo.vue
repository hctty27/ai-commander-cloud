<script setup lang="ts">
import type { Device } from './types'
import type { ConsoleState } from './state'
import Icon from './Icon.vue'
defineProps<{ d: Device; s: ConsoleState }>()
</script>
<template>
  <div class="version-cell row-version">
    <span
      class="version version-label"
      :data-channel="d.versionLabel || ''"
      :aria-label="
        d.versionLabel
          ? s.tr('{version} · {channel}', { version: d.version, channel: s.tr(d.versionLabel) })
          : undefined
      "
      >{{ d.version === '—' ? s.tr('Version not reported') : d.version }}</span><span
      v-if="d.versionLabel && d.versionLabel !== 'Stable'"
      class="badge"
      >{{ s.tr(d.versionLabel) }}</span
    ><a
      v-if="d.manualHref"
      class="version-update text-button"
      :href="d.manualHref"
      target="_blank"
      rel="noreferrer"
      >{{ s.tr('Preview update available: {version}', { version: d.manualVersion }) }}</a
    ><small v-if="d.manualHref" class="version-status">{{ s.tr('Manual upgrade only') }}</small
    ><small v-else-if="d.manualVersion" class="version-status manual-update">{{
      s.tr(
        d.platform === 'windows'
          ? 'Use the tray to update once to {version}'
          : 'Use ai-commander update once to {version}',
        { version: d.manualVersion }
      )
    }}</small
    ><button
      v-if="d.update && d.status === 'online' && d.progress !== 'updating'"
      :disabled="s.busy.has('device:' + d.id)"
      class="mini-update device-update"
      :aria-label="s.tr('Update to {version}', { version: d.update })"
      @click="s.askDevice('update', d)"
    >
      <Icon name="update" :size="13" />{{ s.t('Update', '更新') }}</button
    ><span
      v-else-if="d.progress === 'success'"
      class="green update-indicator"
      data-phase="success"
      :aria-label="s.tr('Updated successfully')"
      ><Icon name="check" :size="15" /><span class="sr-only">{{
        s.tr('Updated successfully')
      }}</span></span
    ><small
      v-if="
        d.status === 'online' &&
        d.version !== '—' &&
        d.updateStatusAvailable === false &&
        !d.update &&
        !d.progress &&
        !d.manualVersion
      "
      class="version-status update-status-unknown"
      >{{ s.t('Update status unavailable', '更新状态未知') }}</small
    >
  </div>
</template>
