<script setup lang="ts">
import Icon from './Icon.vue'
import EmailAuthPanel from '../EmailAuthPanel.vue'
import LanguageMenu from '../LanguageMenu.vue'
import ThemeMenu from '../ThemeMenu.vue'
import type { ConsoleState } from './state'
import { ref } from 'vue'
const props = defineProps<{ s: ConsoleState }>()
const credential = ref(''),
  show = ref(false),
  invalid = ref(false),
  field = ref<HTMLInputElement | null>(null)
async function submit() {
  if (!credential.value.trim()) {
    invalid.value = true
    props.s.report('Enter your credential', true)
    field.value?.focus()
    return
  }
  const raw = credential.value
  credential.value = ''
  show.value = false
  await props.s.session.localLogin(raw, props.s.report)
}
function onCredentialInput() {
  invalid.value = false
  props.s.clearReport('Enter your credential')
}
</script>
<template>
  <div id="signin" class="auth-page">
    <div class="auth-preferences">
      <ThemeMenu :locale="s.locale" :mode="s.theme" @change="s.theme = $event" /><LanguageMenu
        :locale="s.locale"
        @change="s.locale = $event"
      />
    </div>
    <div
      class="auth-card"
      :class="{ 'auth-card--welcome': s.capability.enabled && s.session.authView === 'login' }"
    >
      <div class="auth-header">
        <div class="auth-brand">
          <span class="brand-icon"><Icon name="logo" :size="20" /></span>
          <span>AI Commander</span>
        </div>
        <template v-if="s.capability.enabled && s.session.authView === 'login'">
          <h1>{{ s.t('Welcome back', '欢迎回来') }}</h1>
          <p class="auth-subtitle">
            {{
              s.t('Connect and manage your devices and clients.', '连接并管理你的设备与客户端。')
            }}
          </p>
        </template>
      </div>
      <template v-if="s.session.mode === 'loading'"
        ><p class="auth-loading-error" role="alert">
          {{ s.tr('Could not check sign-in status') }}
        </p></template
      ><template v-else-if="s.session.mode === 'local'"
        ><div id="local-auth">
          <h1>{{ s.tr('Sign in') }}</h1>
          <p class="muted">
            {{ s.tr('Local development preview. Google and email OAuth are not enabled.') }}
          </p>
          <form id="signin-form" novalidate @submit.prevent="submit">
            <label for="credential"
              >{{ s.tr('Local test owner credential') }}
              <div class="password-field">
                <input
                  id="credential"
                  ref="field"
                  required
                  v-model="credential"
                  :type="show ? 'text' : 'password'"
                  autocomplete="off"
                  :aria-invalid="invalid"
                  :aria-describedby="invalid ? 'credential-error' : undefined"
                  :placeholder="s.tr('Enter your credential')"
                  @input="onCredentialInput"
                /><button
                  id="reveal"
                  type="button"
                  class="text-button"
                  :aria-label="s.tr('Show credential')"
                  :aria-pressed="show"
                  @click="show = !show"
                >
                  {{ show ? s.t('Hide', '隐藏') : s.t('Show', '显示') }}
                </button>
              </div></label
            >
            <p v-if="invalid" id="credential-error" class="field-error">
              {{ s.tr('Enter your credential') }}
            </p>
            <button class="primary full" :disabled="s.session.busy" type="submit">
              {{ s.tr('Continue') }}
            </button>
          </form>
          <p class="muted demo-warning">
            {{
              s.tr('The credential remains in this page’s memory and is not saved in the browser.')
            }}
          </p>
        </div></template
      ><template v-else
        ><div v-if="!s.capability.enabled" class="auth-intro">
          <h1>{{ s.tr('Sign in') }}</h1>
          <p class="muted">{{ s.tr('Sign in with the verified owner account.') }}</p>
        </div>
        <div
          v-if="!s.capability.enabled || s.session.authView === 'login'"
          id="oidc-auth"
          class="auth-google"
        >
          <a id="oidc-link" class="secondary google-button" :href="s.session.googleHref()"
            ><span class="google-g" aria-hidden="true">G</span
            >{{
              s.tr(s.session.mock ? 'Sign in with test identity provider' : 'Sign in with Google')
            }}</a
          >
          <div v-if="s.capability.enabled" class="separator">
            <span>{{ s.t('or', '或') }}</span>
          </div>
        </div>
        <div v-if="s.capability.enabled" id="email-auth-root">
          <EmailAuthPanel
            :locale="s.locale"
            :entry="s.session.flowEntry()"
            :revision="s.session.epoch"
            :submit="s.session.emailSubmit"
            :report="(key) => s.report(key, true)"
            :clear-report="s.clearReport"
            :authenticated="s.init"
            :allow-registration="s.capability.registration"
            :allow-reset="s.capability.registration"
            :on-view-change="s.changeAuthView"
          /></div></template
      ><button v-if="s.session.retry" id="retry" class="secondary full" @click="s.init()">
        {{ s.tr('Try again') }}
      </button>
    </div>
  </div>
</template>
