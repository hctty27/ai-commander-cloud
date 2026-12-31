<script setup lang="ts">
import Icon from './Icon.vue'
import ThemeMenu from '../ThemeMenu.vue'
import LanguageMenu from '../LanguageMenu.vue'
import MobileDevices from './MobileDevices.vue'
import Spaces from './MobileSpaces.vue'
import Clients from './MobileClients.vue'
import Usage from './Usage.vue'
import Account from './Account.vue'
import { nav, type ConsoleState } from './state'
defineProps<{ s: ConsoleState }>()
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
    <main class="mobile-content">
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
        @click="s.go(id)"
      >
        <Icon :name="id" :size="22" /><span>{{
          s.t(
            id === 'spaces' ? 'Spaces' : id === 'clients' ? 'AI' : en,
            id === 'spaces' ? '共享' : id === 'clients' ? '客户端' : zh
          )
        }}</span>
      </button>
    </nav>
  </div>
</template>
