<script setup lang="ts">
import { onMounted, ref } from 'vue'
import type { ConsoleState } from './state'
import { StaleSession } from './session'
const { s } = defineProps<{ s: ConsoleState }>()
const state = ref<{ enabled: boolean; entitled: boolean; revision: number } | null>(null)
const busy = ref(false)
const missing = ref(false)
const collections = ref<{ id: string; title: string }[]>([])
const expanded = ref(false),
  after = ref<string | null>(null)
async function showCollections(more = false) {
  if (!more && expanded.value) {
    expanded.value = false
    return
  }
  try {
    const data = await s.session.request(
      '/account/device-memory/collections' +
        (more && after.value ? '?after=' + encodeURIComponent(after.value) : '')
    )
    if (
      !Array.isArray(data?.collections) ||
      !data.collections.every((e: any) => typeof e.id === 'string' && typeof e.title === 'string')
    )
      throw new Error('invalid collections')
    collections.value = more ? [...collections.value, ...data.collections] : data.collections
    after.value = typeof data.next === 'string' ? data.next : null
    expanded.value = true
  } catch (e) {
    if (!(e instanceof StaleSession))
      s.toast(s.t('Could not load saved memory', '无法加载已保存的记忆'), 'error')
  }
}
async function refresh() {
  try {
    const data = await s.session.request('/account/device-memory')
    if (
      typeof data?.enabled !== 'boolean' ||
      typeof data?.entitled !== 'boolean' ||
      !Number.isSafeInteger(data?.revision)
    )
      throw new Error('invalid settings')
    state.value = data
    missing.value = false
  } catch (e) {
    if (!(e instanceof StaleSession)) missing.value = true
  }
}
async function toggle() {
  if (!state.value || busy.value || !state.value.entitled) return
  busy.value = true
  try {
    await s.session.request('/account/device-memory', 'POST', {
      revision: state.value.revision,
      enabled: !state.value.enabled
    })
    await refresh()
    s.toast(s.t('Memory setting saved', '记忆设置已保存'))
  } catch (e) {
    if (!(e instanceof StaleSession)) {
      s.toast(
        s.t(
          'Memory setting changed or unavailable. Refresh and try again.',
          '记忆设置已变化或暂不可用，请刷新重试。'
        ),
        'error'
      )
      await refresh()
    }
  } finally {
    busy.value = false
  }
}
onMounted(refresh)
</script>
<template>
  <div class="panel account-card device-memory-settings">
    <header class="panel-heading">
      <h3>{{ s.t('Device memory', '设备记忆') }}</h3>
    </header>
    <div class="compact-row">
      <div class="row-grow">
        <strong>{{ s.t('Enable device memory', '启用设备记忆') }}</strong>
        <small class="muted">{{
          s.t(
            'Private memory across your devices and connected AI clients. Turning it off retains your data.',
            '所有已授权设备和 AI 客户端共用个人设备记忆；关闭后保留已有数据。'
          )
        }}</small>
        <small v-if="state && !state.entitled" class="muted">{{
          s.t(
            'Device memory requires Pro. Your existing notes remain available to manage.',
            '设备记忆为 Pro 权益，已有记忆仍可管理。'
          )
        }}</small>
      </div>
      <button
        v-if="state"
        type="button"
        class="secondary memory-switch"
        role="switch"
        :aria-label="s.t('Enable device memory', '启用设备记忆')"
        :aria-checked="state.enabled && state.entitled"
        :disabled="busy || !state.entitled"
        @click="toggle"
      >
        {{
          busy
            ? s.t('Saving…', '保存中…')
            : state.enabled && state.entitled
              ? s.t('On', '已开启')
              : s.t('Off', '已关闭')
        }}
      </button>
      <button v-else-if="missing" class="secondary" @click="refresh">
        {{ s.t('Retry', '重试') }}
      </button>
      <span v-else class="spinner" />
    </div>
    <div class="compact-row">
      <button class="secondary" @click="showCollections()">
        {{ s.t('Manage saved memory', '管理已保存的记忆') }}
      </button>
    </div>
    <template v-if="expanded">
      <p v-if="!collections.length" class="muted">
        {{ s.t('No saved memory', '暂无已保存的记忆') }}
      </p>
      <button
        v-for="entry in collections"
        :key="entry.id"
        class="secondary"
        @click="
          s.open('memory', {
            device: {
              id: entry.id,
              name: s.data.devices.find((d) => d.id === entry.id)?.name || entry.title
            }
          })
        "
      >
        {{ s.data.devices.find((d) => d.id === entry.id)?.name || entry.title }}
      </button>
      <button v-if="after" class="secondary" @click="showCollections(true)">
        {{ s.t('More', '更多') }}
      </button>
    </template>
  </div>
</template>
<style scoped>
.device-memory-settings .row-grow small {
  display: block;
  margin-top: 4px;
  line-height: 1.45;
  overflow-wrap: anywhere;
}
.memory-switch[aria-checked='true'] {
  color: var(--accent);
}
</style>
