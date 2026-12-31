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
        <p v-if="s.capability.authorizedClients">{{ s.t('Authorized clients', '已授权客户端') }}</p>
      </div>
      <button
        class="primary square"
        :aria-label="s.t('Connect', '接入')"
        data-client-tab="connect"
        @click="s.clientTab = 'connect'"
      >
        <Icon name="plus" :size="23" />
      </button>
    </header>
    <div v-if="s.capability.authorizedClients" class="mobile-client-tabs">
      <div class="segmented">
        <button
          :class="{ active: s.clientTab === 'authorized' }"
          data-client-tab="authorized"
          @click="s.clientTab = 'authorized'"
        >
          {{ s.t('Authorized', '已授权') }}</button><button
          :class="{ active: s.clientTab === 'connect' }"
          @click="s.clientTab = 'connect'"
        >
          {{ s.t('Connect', '接入') }}
        </button>
      </div>
      <button
        id="reload-clients"
        class="icon-btn border"
        :aria-label="s.tr('Refresh')"
        @click="s.refreshClients()"
      >
        <Icon name="refresh" />
      </button>
    </div>
    <ClientPanels :s="s" />
  </section>
</template>
