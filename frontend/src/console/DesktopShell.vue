<script setup lang="ts">
import Icon from './Icon.vue'
import ThemeMenu from '../ThemeMenu.vue'
import LanguageMenu from '../LanguageMenu.vue'
import DesktopDevices from './DesktopDevices.vue'
import Spaces from './DesktopSpaces.vue'
import Clients from './DesktopClients.vue'
import Usage from './Usage.vue'
import Account from './Account.vue'
import type { ConsoleState } from './state'
defineProps<{ s: ConsoleState }>()
</script>
<template>
  <div class="desktop-shell resource-shell">
    <header class="resource-masthead">
      <div class="brand">
        <span class="brand-icon"><Icon name="logo" :size="24" /></span>
        <span>AI Commander</span>
      </div>
      <div class="masthead-actions">
        <ThemeMenu :locale="s.locale" :mode="s.theme" @change="s.theme = $event" />
        <LanguageMenu :locale="s.locale" @change="s.locale = $event" />
        <span class="masthead-divider" aria-hidden="true" />
        <button
          id="signout"
          class="icon-btn"
          :aria-label="s.tr('Sign out')"
          @click="s.open('signout')"
        >
          <Icon name="logout" />
        </button>
      </div>
    </header>
    <aside class="sidebar">
      <div class="workspace-context">
        <span class="workspace-avatar"><Icon name="account" :size="18" /></span>
        <span class="workspace-title">
          <strong>{{ s.t('Personal account', '个人账户') }}</strong>
          <small>{{
            s.accountIdentity?.provider === 'google'
              ? 'Google'
              : s.accountIdentity?.provider === 'email'
                ? s.t('Email account', '邮箱账户')
                : s.t('Signed in', '已登录')
          }}</small>
        </span>
      </div>
      <div class="nav-label">{{ s.t('Manage', '管理') }}</div>
      <nav :aria-label="s.t('Main navigation', '主导航')">
        <button
          v-for="[id, en, zh] in s.availableNav"
          :key="id"
          :data-console-nav="id"
          :class="{ active: s.page === id }"
          :aria-current="s.page === id ? 'page' : undefined"
          @click="s.go(id)"
        >
          <Icon :name="id" :size="19" /><span>{{ s.t(en, zh) }}</span>
        </button>
      </nav>
    </aside>
    <div class="desktop-main">
      <main class="desktop-content">
        <DesktopDevices v-if="s.page === 'devices'" :s="s" />
        <Spaces v-else-if="s.page === 'spaces'" :s="s" />
        <Clients v-else-if="s.page === 'clients'" :s="s" />
        <Usage v-else-if="s.page === 'usage'" :s="s" />
        <Account v-else :s="s" />
      </main>
    </div>
  </div>
</template>
