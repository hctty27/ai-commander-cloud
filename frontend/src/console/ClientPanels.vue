<script setup lang="ts">
import Icon from './Icon.vue'
import ClientBrand from './ClientBrand.vue'
import ClientActions from './ClientActions.vue'
import ConnectorPanel from '../ConnectorPanel.vue'
import type { ConsoleState } from './state'
const props = defineProps<{ s: ConsoleState }>()
function expiry(date: string) {
  return new Intl.DateTimeFormat(props.s.locale, {
    dateStyle: 'medium',
    timeStyle: 'short'
  }).format(new Date(date))
}
const name = (x: string) => x || props.s.tr('Unnamed client')
const local = ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname)
</script>
<template>
  <div
    v-if="s.capability.authorizedClients && s.clientTab === 'authorized'"
    id="authorized-clients"
  >
    <div v-if="s.loadState.clients === 'loading'" class="panel empty client-state">
      {{ s.tr('Loading authorized clients…') }}
    </div>
    <div v-else-if="s.loadState.clients === 'error'" class="panel empty client-state">
      <p>{{ s.tr('Could not load authorized clients') }}</p>
      <button class="secondary" @click="s.refreshClients()">{{ s.tr('Try again') }}</button>
    </div>
    <div v-else id="authorized-client-rows" class="clients-list resource-client-list">
      <div v-if="s.data.clients.length" class="client-column-head" aria-hidden="true">
        <span>{{ s.t('Client', '客户端') }}</span>
        <span>{{ s.t('Expires', '到期时间') }}</span>
        <span>{{ s.t('Status', '状态') }}</span><span>{{ s.t('Actions', '操作') }}</span>
      </div>
      <div v-for="c in s.data.clients" :key="c.id" class="client-instance-group">
        <div v-for="f in c.families" :key="f.id" class="client-row client-grant client-instance">
          <div class="client-identity">
            <ClientBrand :name="c.name" />
            <div class="client-identity-text">
              <strong
                class="client-family-name"
                :data-client-alias="f.alias !== undefined ? '' : undefined"
                >{{ name(f.alias || c.name) }}</strong
              >
              <span v-if="f.alias" class="client-name">{{ name(c.name) }}</span>
              <span v-else class="client-name sr-only">{{ name(c.name) }}</span>
              <small v-if="c.familyCount > 1" class="client-instance-count"
                >{{ c.familyCount }} {{ s.t('authorizations', '项授权') }}</small
              >
            </div>
          </div>
          <span class="client-expiry"
            ><small>{{ s.t('Expires', '到期') }}</small
            >{{ expiry(f.expires) }}</span
          >
          <span class="client-status"
            ><span class="client-status-dot" />{{ s.t('Authorized', '已授权') }}</span
          >
          <ClientActions :s="s" :client="c" :family="f" />
        </div>
        <div v-if="!c.families.length" class="client-row client-instance">
          <div class="client-identity">
            <ClientBrand :name="c.name" /><strong class="client-name">{{ name(c.name) }}</strong>
          </div>
          <span class="client-expiry">{{ s.tr('Authorization expiry unknown') }}</span>
          <span class="client-status"
            ><span class="client-status-dot" />{{ s.t('Authorized', '已授权') }}</span
          >
          <ClientActions :s="s" :client="c" />
        </div>
        <div v-if="c.previous || c.next" class="pager family-page-nav">
          <small>{{ s.t('Authorization sessions', '授权会话') }}</small>
          <div class="pager-buttons">
            <button
              class="icon-btn"
              :disabled="!c.previous || s.busy.has('family-page:' + c.id)"
              :aria-label="s.tr('Previous page')"
              @click="s.pageFamily(c, 'previous')"
            >
              <Icon name="left" /></button
            ><button
              class="icon-btn"
              :disabled="!c.next || s.busy.has('family-page:' + c.id)"
              :aria-label="s.tr('Next page')"
              @click="s.pageFamily(c, 'next')"
            >
              <Icon name="chevron" />
            </button>
          </div>
        </div>
      </div>
      <div v-if="!s.data.clients.length" class="empty panel client-state">
        <Icon name="clients" :size="34" />
        <h3>{{ s.tr('No authorized clients yet.') }}</h3>
        <button class="primary" @click="s.clientTab = 'connect'">
          {{ s.t('Connect a client', '接入客户端') }}
        </button>
      </div>
    </div>
    <div
      v-if="s.clientNavigation.previous || s.clientNavigation.next"
      class="pager client-page-nav"
    >
      <small>{{ s.t('Authorized clients', '已授权客户端') }}</small>
      <div class="pager-buttons">
        <button
          class="icon-btn"
          :disabled="!s.clientNavigation.previous"
          :aria-label="s.tr('Previous page')"
          @click="s.pageClient('previous')"
        >
          <Icon name="left" /></button
        ><button
          class="icon-btn"
          :disabled="!s.clientNavigation.next"
          :aria-label="s.tr('Next page')"
          @click="s.pageClient('next')"
        >
          <Icon name="chevron" />
        </button>
      </div>
    </div>
  </div>
  <div v-else id="connector-panel" class="panel guide-content">
    <ConnectorPanel
      :locale="s.locale"
      :endpoint="s.endpoint"
      :local="local"
      :translate="s.tr"
      :copy="s.copy"
    />
  </div>
</template>
