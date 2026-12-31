<script setup lang="ts">
import Icon from './Icon.vue'
import ClientPanels from './ClientPanels.vue'
import type { ConsoleState } from './state'
defineProps<{ s: ConsoleState }>()
</script>
<template>
  <section data-console-view="clients">
    <header class="page-heading">
      <div>
        <h1>{{ s.t('Clients', '客户端') }}</h1>
        <div v-if="s.capability.authorizedClients" class="heading-sub">
          {{ s.t('Authorized clients', '已授权客户端') }}
        </div>
      </div>
      <div class="heading-actions">
        <button
          v-if="s.capability.authorizedClients"
          id="reload-clients"
          class="icon-btn border"
          :aria-label="s.tr('Refresh')"
          @click="s.refreshClients()"
        >
          <Icon name="refresh" /></button
        ><button class="primary" data-client-tab="connect" @click="s.clientTab = 'connect'">
          <Icon name="plus" />{{ s.t('Connect', '接入') }}
        </button>
      </div>
    </header>
    <div v-if="s.capability.authorizedClients" class="segmented">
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
    <ClientPanels :s="s" />
  </section>
</template>
