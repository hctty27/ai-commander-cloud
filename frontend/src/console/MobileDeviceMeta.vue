<script setup lang="ts">
import { computed } from 'vue'
import { groupLabel } from '../device-groups'
import type { Device } from './types'
import type { ConsoleState } from './state'
import Icon from './Icon.vue'
const props = defineProps<{ d: Device; s: ConsoleState; hideGroup?: boolean }>()
const group = computed(() => (props.d.group ? groupLabel(props.s.data.groups, props.d.group) : ''))
const connection = computed(() =>
  props.d.status === 'online'
    ? props.s.t('Online', '在线')
    : props.d.reconnecting
      ? props.s.t('Offline · Reconnecting', '离线 · 重连中')
      : props.s.t('Offline', '离线')
)
const warning = computed(() =>
  props.d.progress === 'busy'
    ? props.s.t('Active tasks', '任务运行中')
    : props.d.progress === 'unknown'
      ? props.s.t('Result unconfirmed', '结果未确认')
      : props.d.progress === 'rejected'
        ? props.s.t('Update declined', '更新被拒绝')
        : ''
)
const canUpdate = computed(
  () => props.d.update && props.d.status === 'online' && props.d.progress !== 'updating'
)
const version = computed(() =>
  props.d.version === '—' ? props.s.tr('Version not reported') : props.d.version
)
const unknown = computed(
  () =>
    props.d.status === 'online' &&
    props.d.version !== '—' &&
    props.d.updateStatusAvailable === false &&
    !props.d.update &&
    !props.d.progress &&
    !props.d.manualVersion
)
</script>
<template>
  <div class="mobile-row-meta mobile-device-meta row-version">
    <div class="mobile-device-facts">
      <div class="mobile-device-connection">
        <span class="status badge-status" :class="d.status" :title="connection"
          ><span class="dot" /><span>{{ connection }}</span></span
        >
        <span v-if="group && !hideGroup" class="mobile-row-group" :title="group">
          <Icon name="folder" :size="13" />
          <span class="mobile-group-name">{{ group }}</span>
        </span>
      </div>
      <div class="mobile-version-value">
        <span
          class="version version-label"
          :data-channel="d.versionLabel || ''"
          :title="version"
          :aria-label="
            d.versionLabel
              ? s.tr('{version} · {channel}', { version: d.version, channel: s.tr(d.versionLabel) })
              : undefined
          "
          >{{ version }}</span
        >
        <span v-if="d.versionLabel && d.versionLabel !== 'Stable'" class="badge">{{
          s.tr(d.versionLabel)
        }}</span>
      </div>
    </div>
    <div class="mobile-update-slot">
      <button
        v-if="canUpdate"
        :disabled="s.busy.has('device:' + d.id)"
        class="mini-update device-update mobile-update-action"
        :aria-label="
          s.tr('Update to {version}', { version: d.update }) + (warning ? ' · ' + warning : '')
        "
        @click="s.askDevice('update', d)"
      >
        <span class="mobile-update-text"
          ><Icon name="update" :size="14" /><span class="mobile-update-label">{{
            s.t('Update', '更新')
          }}</span></span
        >
        <span
          v-if="warning"
          class="mobile-update-warning warning update-indicator"
          :data-phase="d.progress"
          :title="warning"
          ><Icon name="info" :size="14" /><span class="sr-only">{{ warning }}</span></span
        >
      </button>
      <span
        v-else-if="d.progress === 'updating'"
        class="mobile-update-status update-indicator"
        :title="s.t('Updating', '正在更新')"
        data-phase="waiting"
        role="status"
      >
        <span class="spinner row-spinner" /><span class="sr-only">{{
          s.t('Updating', '正在更新')
        }}</span>
      </span>
      <span
        v-else-if="warning"
        class="mobile-update-warning warning update-indicator"
        :data-phase="d.progress"
        :title="warning"
        ><Icon name="info" :size="14" /><span class="sr-only">{{ warning }}</span></span
      >
      <span
        v-else-if="d.progress === 'success'"
        class="mobile-update-text green update-indicator"
        :title="s.tr('Updated successfully')"
        data-phase="success"
        role="status"
      >
        <Icon name="check" :size="14" /><span class="sr-only">{{
          s.tr('Updated successfully')
        }}</span>
      </span>
      <small
        v-else-if="unknown"
        class="version-status update-status-unknown"
        :title="s.t('Update status unavailable', '更新状态未知')"
        ><Icon name="info" :size="14" /><span class="sr-only">{{
          s.t('Update status unavailable', '更新状态未知')
        }}</span></small
      >
    </div>
    <div v-if="d.manualHref || d.manualVersion" class="mobile-manual-update">
      <a
        v-if="d.manualHref"
        class="version-update text-button"
        :href="d.manualHref"
        target="_blank"
        rel="noreferrer"
        >{{ s.tr('Preview update available: {version}', { version: d.manualVersion }) }}</a
      >
      <small v-if="d.manualHref" class="version-status">{{ s.tr('Manual upgrade only') }}</small>
      <small v-else class="version-status manual-update">{{
        s.tr(
          d.platform === 'windows'
            ? 'Use the tray to update once to {version}'
            : 'Use ai-commander update once to {version}',
          { version: d.manualVersion }
        )
      }}</small>
    </div>
  </div>
</template>
