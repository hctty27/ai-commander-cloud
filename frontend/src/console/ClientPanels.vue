<script setup lang="ts">
import Icon from './Icon.vue'
import ConnectorPanel from '../ConnectorPanel.vue'
import type { ConsoleState } from './state'
const props = defineProps<{ s: ConsoleState }>()
function expiry(date: string) {
  return new Intl.DateTimeFormat(props.s.locale, {
    dateStyle: 'medium',
    timeStyle: 'short'
  }).format(new Date(date))
}
const colors: Record<string, string> = {
  ChatGPT: '#124f40',
  Claude: '#a34c2f',
  Gemini: '#3d6ee3',
  'Claude Code': '#a34c2f',
  Codex: '#4857a7',
  OpenCode: '#444',
  Antigravity: '#466cd9',
  WorkBuddy: '#365a9c'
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
        <span>{{ s.t('Client / authorization', '客户端 / 授权会话') }}</span>
        <span>{{ s.t('Expires', '到期时间') }}</span>
        <span>{{ s.t('Actions', '操作') }}</span>
      </div>
      <div v-for="c in s.data.clients" :key="c.id" class="panel client-panel client-row">
        <div class="client-main">
          <span
            class="client-logo"
            :style="{ background: colors[name(c.name)] || '#667085' }"
            aria-hidden="true"
            >{{ name(c.name).slice(0, 1) }}</span
          >
          <div class="row-grow">
            <h3 class="client-name">{{ name(c.name) }}</h3>
            <small
              >{{ s.t('Authorized', '已授权') }} · {{ c.familyCount }}
              {{ s.t(c.familyCount === 1 ? 'session' : 'sessions', '个授权会话') }}</small
            >
          </div>
          <button
            class="secondary ghost-danger client-revoke"
            @click="s.open('revoke-client', { client: c })"
          >
            {{ s.t('Revoke all', '撤销全部') }}
          </button>
        </div>
        <div v-for="f in c.families" :key="f.id" class="client-family client-grant">
          <div class="row-grow client-session-label">
            <strong v-if="f.alias !== undefined" class="client-family-name" data-client-alias>{{
              name(f.alias || c.name)
            }}</strong>
            <strong v-else>{{ s.t('Authorization session', '授权会话') }}</strong>
            <small v-if="f.alias">{{ name(c.name) }}</small>
          </div>
          <span class="client-expiry">{{ expiry(f.expires) }}</span>
          <div class="grant-actions">
            <button
              v-if="f.alias !== undefined"
              class="text-button client-alias-edit"
              @click="s.open('client-alias', { client: c, family: f })"
              :aria-label="s.t('Edit client alias', '编辑客户端别名')"
            >
              <Icon name="edit" :size="14" />{{ s.t('Edit alias', '编辑别名') }}
            </button>
            <button
              class="text-button client-extend"
              @click="s.open('extend', { client: c, family: f })"
            >
              {{ s.t('Extend', '延期') }}<Icon name="chevron" :size="14" />
            </button>
          </div>
        </div>
        <p v-if="!c.families.length" class="compact-empty">
          {{ s.tr('Authorization expiry unknown') }}
        </p>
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
