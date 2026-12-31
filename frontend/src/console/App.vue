<script setup lang="ts">
import { ref, onMounted, onUnmounted } from 'vue'
import { useConsole } from './state'
import DesktopShell from './DesktopShell.vue'
import MobileShell from './MobileShell.vue'
import Dialogs from './Dialogs.vue'
import AuthView from './AuthView.vue'
import Icon from './Icon.vue'
const s = useConsole(),
  media = matchMedia('(max-width: 767px)'),
  mobile = ref(media.matches)
function resize() {
  mobile.value = media.matches
}
onMounted(() => media.addEventListener('change', resize))
onUnmounted(() => media.removeEventListener('change', resize))
</script>
<template>
  <div v-if="!s.ready" id="session-loading" class="loading-screen" role="status">
    <span class="spinner" />{{ s.tr('Checking sign-in status…') }}
  </div>
  <AuthView v-else-if="!s.signedIn" :s="s" />
  <div v-else id="app"><MobileShell v-if="mobile" :s="s" /><DesktopShell v-else :s="s" /></div>
  <Dialogs :s="s" /><Transition
    ><div
      v-show="s.notice && !s.dialog"
      id="message"
      class="toast"
      :class="s.notice?.kind"
      role="status"
      aria-live="polite"
      aria-atomic="true"
    >
      <Icon :name="s.notice?.kind === 'error' ? 'info' : 'check'" :size="18" />{{
        s.notice?.text || ''
      }}<button class="icon-btn" :aria-label="s.t('Dismiss', '关闭提示')" @click="s.notice = null">
        <Icon name="close" :size="15" />
      </button></div
  ></Transition>
</template>
