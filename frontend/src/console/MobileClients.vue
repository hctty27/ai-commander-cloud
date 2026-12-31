<script setup lang="ts">
import Icon from './Icon.vue'
import ClientPanels from './ClientPanels.vue'
import type { ConsoleState } from './state'
defineProps<{ s: ConsoleState }>()
</script>
<template>
  <section data-console-view="clients">
    <header class="mobile-page-head">
      <div>
        <h1>{{ s.t('Clients', '客户端') }}</h1>
        <div
          v-if="s.capability.authorizedClients && s.clientTab === 'authorized'"
          class="heading-sub"
        >
          {{ s.t('Authorized clients', '已授权客户端') }}
        </div>
      </div>
      <button
        v-if="s.capability.authorizedClients && s.clientTab === 'authorized'"
        id="reload-clients"
        class="icon-btn border"
        :aria-label="s.tr('Refresh')"
        @click="s.refreshClients()"
      >
        <Icon name="refresh" />
      </button>
    </header>
    <div
      v-if="s.capability.authorizedClients"
      class="client-tabs"
      role="group"
      :aria-label="s.t('Clients', '客户端')"
    >
      <div class="segmented">
        <button
          :class="{ active: s.clientTab === 'authorized' }"
          :aria-pressed="s.clientTab === 'authorized'"
          data-client-tab="authorized"
          @click="s.clientTab = 'authorized'"
        >
          {{ s.t('Authorized', '已授权') }}
        </button>
        <button
          :class="{ active: s.clientTab === 'connect' }"
          :aria-pressed="s.clientTab === 'connect'"
          data-client-tab="connect"
          @click="s.clientTab = 'connect'"
        >
          {{ s.t('Connect', '接入') }}
        </button>
      </div>
    </div>
    <ClientPanels :s="s" />
  </section>
</template>
