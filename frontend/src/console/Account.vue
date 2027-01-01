<script setup lang="ts">
import { computed } from 'vue'
import Icon from './Icon.vue'
import SelectMenu from './SelectMenu.vue'
import AccountPanel from '../AccountPanel.vue'
import MemorySettings from './MemorySettings.vue'
import MembershipCard from './MembershipCard.vue'
import type { ConsoleState } from './state'
const props = defineProps<{ s: ConsoleState }>()
const themeOptions = computed(() => [
  { value: 'system', label: props.s.t('System', '跟随系统') },
  { value: 'light', label: props.s.t('Light', '浅色') },
  { value: 'dark', label: props.s.t('Dark', '深色') }
])
const localeOptions = [
  { value: 'en', label: 'English' },
  { value: 'zh-CN', label: '简体中文' }
]
function setTheme(value: string) {
  if (value === 'system' || value === 'light' || value === 'dark') props.s.theme = value
}
function setLocale(value: string) {
  if (value === 'en' || value === 'zh-CN') props.s.locale = value
}
</script>
<template>
  <section data-console-view="account">
    <header class="page-heading">
      <h1>{{ s.tr('Account') }}</h1>
    </header>
    <div v-if="s.accountIdentity" class="panel account-card" id="account-root">
      <AccountPanel
        :locale="s.locale"
        :identity="s.accountIdentity"
        :link="s.session.googleLink"
        :report="(key) => s.report(key, true)"
        :clear-report="s.clearReport"
      />
    </div>
    <div class="panel account-card mobile-settings">
      <header class="panel-heading">
        <h3>{{ s.t('Preferences', '偏好设置') }}</h3>
      </header>
      <div class="compact-row">
        <span class="setting-symbol"><Icon name="sun" /></span>
        <div class="row-grow">
          <strong>{{ s.t('Appearance', '外观') }}</strong>
        </div>
        <SelectMenu
          :model-value="s.theme"
          :options="themeOptions"
          :aria-label="s.t('Appearance', '外观')"
          @update:model-value="setTheme"
        />
      </div>
      <div class="compact-row">
        <span class="setting-symbol"><Icon name="globe" /></span>
        <div class="row-grow">
          <strong>{{ s.t('Language', '语言') }}</strong>
        </div>
        <SelectMenu
          :model-value="s.locale"
          :options="localeOptions"
          :aria-label="s.t('Language', '语言')"
          @update:model-value="setLocale"
        />
      </div>
    </div>
    <MembershipCard v-if="s.capability.monthlyUsage" :s="s" />
    <MemorySettings v-if="s.capability.deviceMemory" :s="s" />
    <button class="secondary signout" @click="s.open('signout')">
      <Icon name="logout" />{{ s.tr('Sign out') }}
    </button>
  </section>
</template>
