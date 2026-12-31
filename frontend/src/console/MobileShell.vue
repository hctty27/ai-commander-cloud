<script setup lang="ts">
import Icon from './Icon.vue'
import ThemeMenu from '../ThemeMenu.vue'
import LanguageMenu from '../LanguageMenu.vue'
import MobileDevices from './MobileDevices.vue'
import Spaces from './MobileSpaces.vue'
import Clients from './MobileClients.vue'
import Usage from './Usage.vue'
import Account from './Account.vue'
import { onMounted, onUnmounted, ref, watch } from 'vue'
import type { ConsoleState } from './state'
const props = defineProps<{ s: ConsoleState }>()
const content = ref<HTMLElement | null>(null)
function resetScroll() {
  if (content.value) content.value.scrollTop = 0
}
function navigate(id: Parameters<ConsoleState['go']>[0]) {
  resetScroll()
  props.s.go(id)
}
watch(() => props.s.page, resetScroll, { flush: 'post' })

// Dynamic viewport units follow the browser's own toolbar. iOS and Android
// may shrink only the visual viewport when a software keyboard opens; in
// that case use its actual unzoomed height without scrolling the document,
// disabling pinch zoom, or trying to control any browser chrome.
const visual = window.visualViewport
const viewportVariable = '--aic-mobile-visible-height'
function preventPageGesture(event: Event) {
  // Safari's nonstandard gesture events can supplement touch-action. Cancel
  // only browser page gestures while this mobile app is mounted, leaving
  // scrolling, normal taps, text selection and OS assistive zoom untouched.
  if (event.cancelable) event.preventDefault()
}
function syncViewport() {
  const height = visual?.height
  if (height && visual && Math.abs(visual.scale - 1) < 0.01 && height < window.innerHeight - 80) {
    document.documentElement.style.setProperty(viewportVariable, Math.floor(height) + 'px')
  } else {
    document.documentElement.style.removeProperty(viewportVariable)
  }
}
onMounted(() => {
  syncViewport()
  visual?.addEventListener('resize', syncViewport)
  window.addEventListener('resize', syncViewport)
  window.addEventListener('gesturestart', preventPageGesture, { passive: false })
  window.addEventListener('gesturechange', preventPageGesture, { passive: false })
})
onUnmounted(() => {
  visual?.removeEventListener('resize', syncViewport)
  window.removeEventListener('resize', syncViewport)
  window.removeEventListener('gesturestart', preventPageGesture)
  window.removeEventListener('gesturechange', preventPageGesture)
  document.documentElement.style.removeProperty(viewportVariable)
})
</script>
<template>
  <div class="mobile-shell">
    <header class="mobile-brand">
      <div class="brand">
        <span class="brand-icon"><Icon name="logo" :size="20" /></span><span>AI Commander</span>
      </div>
      <span class="mobile-brand-spacer" /><ThemeMenu
        :locale="s.locale"
        :mode="s.theme"
        @change="s.theme = $event"
      /><LanguageMenu :locale="s.locale" @change="s.locale = $event" /><button
        v-if="!s.accountIdentity"
        id="signout"
        class="icon-btn"
        :aria-label="s.tr('Sign out')"
        @click="s.open('signout')"
      >
        <Icon name="logout" />
      </button>
    </header>
    <main ref="content" class="mobile-content">
      <MobileDevices v-if="s.page === 'devices'" :s="s" /><Spaces
        v-else-if="s.page === 'spaces'"
        :s="s"
      /><Clients v-else-if="s.page === 'clients'" :s="s" /><Usage
        v-else-if="s.page === 'usage'"
        :s="s"
      /><Account v-else :s="s" />
    </main>
    <nav
      class="bottom-nav"
      :style="{ '--nav-count': s.availableNav.length }"
      :aria-label="s.t('Main navigation', '主导航')"
    >
      <button
        v-for="[id, en, zh] in s.availableNav"
        :key="id"
        :data-console-nav="id"
        :class="{ active: s.page === id }"
        :aria-current="s.page === id ? 'page' : undefined"
        @click="navigate(id)"
      >
        <Icon :name="id" :size="20" /><span>{{
          s.t(
            id === 'spaces' ? 'Spaces' : en,
            id === 'spaces' ? '共享' : id === 'clients' ? '客户端' : zh
          )
        }}</span>
      </button>
    </nav>
  </div>
</template>
