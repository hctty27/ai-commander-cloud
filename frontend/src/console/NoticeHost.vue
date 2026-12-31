<script setup lang="ts">
import { nextTick, onUnmounted, ref, watch } from 'vue'
import type { ConsoleState } from './state'
import Icon from './Icon.vue'

const props = defineProps<{ s: ConsoleState }>()
const host = ref<HTMLElement | null>(null)
let frame = 0

// A native modal occupies the browser top layer. Move this single host into
// the active dialog and promote it with a manual popover, rather than trying
// to out-z-index a modal or render a second error box in its title area.
async function syncLayer() {
  await nextTick()
  cancelAnimationFrame(frame)
  frame = requestAnimationFrame(() => {
    const el = host.value
    if (!el || typeof el.showPopover !== 'function') return
    const open = el.matches(':popover-open')
    if (!props.s.notice && open) el.hidePopover()
    if (props.s.notice && !open && el.isConnected) el.showPopover()
  })
}
watch([() => props.s.dialog, () => props.s.notice], syncLayer, { flush: 'post', immediate: true })
onUnmounted(() => cancelAnimationFrame(frame))
</script>

<template>
  <Teleport to="#dialog-notice-anchor" :disabled="!s.dialog">
    <div
      ref="host"
      id="message"
      class="toast global-notice"
      popover="manual"
      :class="s.notice?.kind"
      :hidden="!s.notice"
      :role="s.notice?.kind === 'error' ? 'alert' : 'status'"
      :aria-live="s.notice?.kind === 'error' ? 'assertive' : 'polite'"
      aria-atomic="true"
    >
      <template v-if="s.notice">
        <Icon :name="s.notice.kind === 'error' ? 'info' : 'check'" :size="18" />
        <span class="global-notice-text">{{ s.notice.text }}</span>
        <button
          class="icon-btn"
          type="button"
          :aria-label="s.t('Dismiss', '关闭提示')"
          @click.stop="s.dismissNotice()"
        >
          <Icon name="close" :size="15" />
        </button>
      </template>
    </div>
  </Teleport>
</template>
