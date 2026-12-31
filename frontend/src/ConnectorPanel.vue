<script setup lang="ts">
import Icon from './console/Icon.vue'
import ClientBrand from './console/ClientBrand.vue'
import { computed, ref, watch } from 'vue'
import { useCopyFeedback } from './copy-feedback'
import { clients, guide, setupPrompt, type ClientKind } from './client-guides'
const props = defineProps<{
  locale: string
  endpoint: string
  local: boolean
  translate: (key: string) => string
  copy: (value: string, kind: 'url' | 'prompt' | 'command') => Promise<boolean>
}>()
const t = (key: string) => {
  void props.locale
  return props.translate(key)
}
const selected = ref<ClientKind>('chatgpt')
const groups = [
  { label: 'Manual setup', clients: clients.filter((c) => c.manual) },
  { label: 'AI-assisted setup', clients: clients.filter((c) => !c.manual) }
]
const current = computed(() => guide(selected.value, props.endpoint, props.locale === 'zh-CN'))
const prompt = computed(() => setupPrompt(selected.value, props.endpoint, props.locale === 'zh-CN'))
const manualPrompt = ref(false)
const { copied, copyValue, resetCopy } = useCopyFeedback((value) => props.copy(value, 'url'))
const promptCopy = useCopyFeedback(async (value) => {
  const ok = await props.copy(value, 'prompt')
  if (value === prompt.value) manualPrompt.value = !ok
  return ok
})
const commandCopy = useCopyFeedback((value) => props.copy(value, 'command'))
watch(() => props.endpoint, resetCopy)
watch([selected, () => props.endpoint, () => props.locale], () => {
  manualPrompt.value = false
  promptCopy.resetCopy()
  commandCopy.resetCopy()
})
</script>
<template>
  <div class="connector-workbench">
    <label class="mobile-client-picker" for="mobile-client-choice">
      <span>{{ t('Select AI client') }}</span>
      <select id="mobile-client-choice" v-model="selected">
        <optgroup v-for="group in groups" :key="group.label" :label="t(group.label)">
          <option v-for="client in group.clients" :key="client.id" :value="client.id">
            {{ client.id === 'other' ? t('Other') : client.name }}
          </option>
        </optgroup>
      </select>
    </label>
    <div class="client-groups" :aria-label="t('Select AI client')">
      <div
        v-for="group in groups"
        :key="group.label"
        class="client-group"
        role="group"
        :aria-label="t(group.label)"
      >
        <h3>{{ t(group.label) }}</h3>
        <div class="client-picker">
          <button
            v-for="client in group.clients"
            :key="client.id"
            type="button"
            class="client-choice"
            :data-client-guide="client.id"
            :aria-pressed="selected === client.id"
            @click="selected = client.id"
          >
            <ClientBrand :name="client.name" />
            <span>{{ client.id === 'other' ? t('Other') : client.name }}</span>
          </button>
        </div>
      </div>
    </div>
    <section class="client-guide-panel" :aria-label="t('Connection guide')">
      <header class="selected-client-heading">
        <ClientBrand :name="clients.find((c) => c.id === selected)?.name || 'Other'" />
        <h2>
          {{ selected === 'other' ? t('Other') : clients.find((c) => c.id === selected)?.name }}
        </h2>
      </header>
      <template v-if="current.ai">
        <div class="client-guide-top">
          <div>
            <strong>{{ t('Set up with your AI') }}</strong>
            <p>
              {{ t('Copy the setup prompt into your AI client. Sign in yourself when asked.') }}
            </p>
          </div>
          <button
            id="copy-client-prompt"
            type="button"
            class="primary"
            :disabled="!endpoint"
            @click="promptCopy.copyValue(prompt)"
          >
            <Icon :name="promptCopy.copied.value ? 'check' : 'copy'" :size="16" />
            <span aria-live="polite">{{
              t(promptCopy.copied.value ? 'Copied' : 'Copy setup prompt')
            }}</span>
          </button>
        </div>
        <textarea
          v-if="manualPrompt"
          id="manual-client-prompt"
          :aria-label="t('Setup prompt')"
          :value="prompt"
          readonly
          rows="4"
          @focus="($event.target as HTMLTextAreaElement).select()"
        ></textarea>
        <div v-if="current.command" class="guide-command">
          <span class="guide-command-label">{{ t('Manual setup') }}</span>
          <div class="guide-command-box connector-copy-field">
            <pre>{{ current.command }}</pre>
            <button
              id="copy-client-command"
              type="button"
              class="quiet"
              :disabled="!endpoint"
              @click="commandCopy.copyValue(current.command)"
            >
              <Icon :name="commandCopy.copied.value ? 'check' : 'copy'" :size="16" />
              <span aria-live="polite">{{
                t(commandCopy.copied.value ? 'Copied' : 'Copy command')
              }}</span>
            </button>
          </div>
        </div>
      </template>
      <div v-else class="client-guide-top">
        <strong>{{ t('Manual setup') }}</strong>
        <a
          v-if="current.open"
          class="button primary"
          :href="current.open"
          target="_blank"
          rel="noopener noreferrer"
          >{{ t(current.openLabel || 'Official client documentation') }}
          <Icon name="external" :size="15"
        /></a>
      </div>
      <ol class="guide-steps">
        <li v-for="step in current.steps" :key="step">{{ step }}</li>
      </ol>
      <a :href="current.docs" target="_blank" rel="noopener noreferrer" class="client-guide-docs"
        >{{ t('Official client documentation') }} <Icon name="external" :size="15"
      /></a>
      <label for="endpoint">{{ t('MCP server URL') }}</label>
      <div class="endpoint-field connector-copy-field">
        <textarea
          id="endpoint"
          rows="2"
          spellcheck="false"
          :value="endpoint"
          :aria-describedby="local ? 'endpoint-notice' : undefined"
          readonly
          @focus="($event.target as HTMLTextAreaElement).select()"
        ></textarea>
        <button id="copy-endpoint" type="button" class="quiet" @click="copyValue(endpoint)">
          <Icon :name="copied ? 'check' : 'copy'" :size="16" />
          <span aria-live="polite">{{ t(copied ? 'Copied' : 'Copy') }}</span>
        </button>
      </div>
      <p v-if="local" class="subtle" id="endpoint-notice">
        {{ t('This preview uses a loopback address. Public deployment is not enabled.') }}
      </p>
    </section>
  </div>
</template>
