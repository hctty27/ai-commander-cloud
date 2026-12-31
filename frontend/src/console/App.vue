<script setup lang="ts">
import { ref, onMounted, onUnmounted } from 'vue'
import { useConsole } from './state'
import DesktopShell from './DesktopShell.vue'
import MobileShell from './MobileShell.vue'
import Dialogs from './Dialogs.vue'
import AuthView from './AuthView.vue'
import NoticeHost from './NoticeHost.vue'
const s = useConsole(),
  media = matchMedia(
    '(max-width: 767px), (pointer: coarse) and (orientation: landscape) and (max-width: 1100px) and (max-height: 500px)'
  ),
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
  <Dialogs :s="s" />
  <NoticeHost :s="s" />
</template>
