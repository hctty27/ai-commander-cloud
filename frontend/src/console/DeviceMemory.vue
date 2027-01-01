<script setup lang="ts">
import { onMounted, onUnmounted, ref, computed } from 'vue'
import type { ConsoleState } from './state'
import { StaleSession } from './session'
const props = defineProps<{ s: ConsoleState; device: { id: string; name: string } }>()
const s = props.s
type Entry = {
  id: string
  title: string
  content: string
  check_state: string
  probe_path?: string | null
  checked: number | null
  updated: number
}
type View = {
  settings: { enabled: boolean; entitled: boolean; revision: number }
  revision: number
  summary: string
  entries: Entry[]
  next_offset: number | null
}
const view = ref<View | null>(null),
  query = ref(''),
  busy = ref(false),
  loading = ref(true)
const editor = ref<{ id?: string; title: string; content: string; probe_path?: string } | null>(
  null
)
const deleting = ref<string | null>(null),
  offset = ref(0)
const showError = () =>
  s.toast(
    s.t(
      'Memory request failed or changed. Refresh and try again.',
      '记忆请求失败或已变化，请刷新重试。'
    ),
    'error'
  )
let generation = 0
const path = computed(() => '/device-memory/' + encodeURIComponent(props.device.id))
function endpoint(search: string, start: number) {
  return path.value + '?query=' + encodeURIComponent(search) + '&offset=' + start
}
function isView(v: any): v is View {
  return (
    !!v &&
    Number.isSafeInteger(v.revision) &&
    Number.isSafeInteger(v.settings?.revision) &&
    typeof v.settings?.enabled === 'boolean' &&
    typeof v.settings?.entitled === 'boolean' &&
    typeof v.summary === 'string' &&
    Array.isArray(v.entries) &&
    v.entries.every(
      (e: any) =>
        typeof e.id === 'string' &&
        typeof e.title === 'string' &&
        typeof e.content === 'string' &&
        typeof e.check_state === 'string' &&
        Number.isFinite(e.updated)
    ) &&
    (v.next_offset === null || Number.isSafeInteger(v.next_offset))
  )
}
async function reload(start = 0) {
  const op = ++generation
  loading.value = true
  try {
    const v = await s.session.request(endpoint(query.value, start))
    if (op !== generation) return
    if (!isView(v)) throw new Error('invalid memory view')
    offset.value = start
    view.value = v
  } catch (e) {
    if (op === generation && !(e instanceof StaleSession)) showError()
  } finally {
    if (op === generation) loading.value = false
  }
}
function begin(entry?: Entry) {
  if (!entry && !view.value?.settings.entitled) return
  editor.value = entry
    ? {
        id: entry.id,
        title: entry.title,
        content: entry.content,
        probe_path: entry.probe_path || ''
      }
    : { title: '', content: '', probe_path: '' }
  deleting.value = null
}
async function save() {
  if (!view.value || !editor.value || busy.value) return
  busy.value = true
  try {
    await s.session.request(path.value, 'POST', {
      settings_revision: view.value.settings.revision,
      revision: view.value.revision,
      entries: [{ ...editor.value, probe_path: editor.value.probe_path?.trim() || null }]
    })
    editor.value = null
    await reload()
    s.toast(s.t('Memory saved', '记忆已保存'))
  } catch (e) {
    if (!(e instanceof StaleSession)) showError()
  } finally {
    busy.value = false
  }
}
async function remove(id: string) {
  if (!view.value || busy.value) return
  if (deleting.value !== id) {
    deleting.value = id
    return
  }
  busy.value = true
  try {
    await s.session.request(path.value + '/delete', 'POST', {
      settings_revision: view.value.settings.revision,
      revision: view.value.revision,
      ...(id === 'clear' ? { clear: true } : { id })
    })
    deleting.value = null
    await reload()
    s.toast(s.t('Memory deleted', '记忆已删除'))
  } catch (e) {
    if (!(e instanceof StaleSession)) showError()
  } finally {
    busy.value = false
  }
}
async function verify() {
  if (!view.value || busy.value) return
  busy.value = true
  try {
    await s.session.request(path.value + '/verify', 'POST', {
      settings_revision: view.value.settings.revision
    })
    s.toast(
      s.t(
        'Metadata check queued. Requires an online supported Agent and current AI authorization.',
        '已申请核实。设备需在线、支持检查且 AI 授权有效。'
      )
    )
    await reload()
  } catch (e) {
    if (!(e instanceof StaleSession)) showError()
  } finally {
    busy.value = false
  }
}
async function exportData() {
  if (!view.value || busy.value) return
  busy.value = true
  const initial = view.value.revision
  const epoch = s.session.epoch
  let page = 0
  const all: Entry[] = []
  try {
    for (;;) {
      const v = await s.session.request(endpoint('', page))
      if (!isView(v) || v.revision !== initial || s.session.epoch !== epoch)
        throw new Error('memory changed')
      all.push(...v.entries)
      if (v.next_offset === null) break
      if (v.next_offset <= page) throw new Error('invalid page')
      page = v.next_offset
    }
    const href = URL.createObjectURL(
      new Blob([JSON.stringify({ device_id: props.device.id, entries: all }, null, 2)], {
        type: 'application/json'
      })
    )
    const a = document.createElement('a')
    a.href = href
    a.download = 'device-memory-' + props.device.id + '.json'
    a.click()
    setTimeout(() => URL.revokeObjectURL(href), 1000)
  } catch (e) {
    if (!(e instanceof StaleSession)) showError()
  } finally {
    busy.value = false
  }
}
function stateLabel(e: Entry) {
  return e.check_state === 'verified'
    ? s.t('Object metadata checked', '对象已核实')
    : e.check_state === 'changed'
      ? s.t('Object changed', '对象已变化')
      : e.check_state === 'unknown'
        ? s.t('Unknown', '无法核实')
        : s.t('Note / not verified', '记忆 / 未核实')
}
onMounted(() => void reload())
onUnmounted(() => generation++)
</script>
<template>
  <section class="device-memory-panel" :aria-label="s.t('Private device memory', '个人设备记忆')">
    <p class="muted">
      {{ device.name }} ·
      {{
        s.t(
          'Only your account can see these notes. Memory is not live evidence.',
          '仅当前账号可见。记忆不等于当前真实状态。'
        )
      }}
    </p>
    <div v-if="loading && !view" class="empty"><span class="spinner" /></div>
    <button v-else-if="!view" class="secondary" @click="reload()">
      {{ s.t('Retry', '重试') }}
    </button>
    <template v-if="view">
      <p v-if="!view.settings.enabled || !view.settings.entitled" class="inline-note">
        {{
          s.t(
            'AI memory is off. Saved notes can still be managed here.',
            'AI 记忆已关闭，仍可管理已保存的记忆。'
          )
        }}
      </p>
      <p v-else class="inline-note">
        {{
          s.t(
            'AI memory is on. Automatic observations use verified directory metadata only.',
            'AI 记忆已开启，自动记录仅限经过验证的目录信息。'
          )
        }}
      </p>
      <h3>{{ s.t('Brief', '简述') }}</h3>
      <pre v-if="view.summary" class="memory-summary">{{ view.summary }}</pre>
      <p v-else class="muted">{{ s.t('No memory yet', '暂无记忆') }}</p>
      <div class="memory-toolbar">
        <input
          v-model="query"
          :aria-label="s.t('Search memory', '搜索记忆')"
          :placeholder="s.t('Search memory', '搜索记忆')"
          @keyup.enter="reload()"
        />
        <button class="secondary" :disabled="loading || busy" @click="reload()">
          {{ s.t('Search', '搜索') }}
        </button>
        <button
          v-if="view.settings.entitled"
          class="secondary"
          :disabled="loading || busy"
          @click="begin()"
        >
          {{ s.t('Add', '添加') }}
        </button>
      </div>
      <form v-if="editor" @submit.prevent="save" class="memory-editor">
        <label
          >{{ s.t('Title', '标题') }}<input v-model="editor.title" required maxlength="512"
        /></label>
        <label
          >{{ s.t('Note', '记忆内容') }}<textarea v-model="editor.content" required rows="5" />
        </label>
        <label
          >{{ s.t('Check local path (optional)', '核实本地路径（可选）')
          }}<input
            v-model="editor.probe_path"
            :placeholder="s.t('Absolute file or directory', '文件或目录绝对路径')"
        /></label>
        <p class="muted">
          {{
            s.t(
              'Do not store passwords, private keys or access tokens.',
              '不要保存密码、私钥或访问令牌。'
            )
          }}
        </p>
        <div class="memory-toolbar">
          <button type="submit" class="primary" :disabled="busy">{{ s.t('Save', '保存') }}</button>
          <button type="button" class="secondary" :disabled="busy" @click="editor = null">
            {{ s.t('Cancel', '取消') }}
          </button>
        </div>
      </form>
      <article v-for="e in view.entries" :key="e.id" class="memory-note">
        <strong>{{ e.title }}</strong>
        <small class="muted"
          >{{ stateLabel(e) }} · {{ new Date(e.updated * 1000).toLocaleString(s.locale) }}</small
        >
        <p>{{ e.content }}</p>
        <small v-if="e.probe_path" class="muted"
          >{{ e.probe_path }} ·
          {{
            e.checked
              ? new Date(e.checked * 1000).toLocaleString(s.locale)
              : s.t('Not checked yet', '尚未核实')
          }}</small
        >
        <div class="memory-toolbar">
          <button class="secondary" :disabled="busy" @click="begin(e)">
            {{ s.t('Edit', '编辑') }}
          </button>
          <button class="secondary danger-text" :disabled="busy" @click="remove(e.id)">
            {{ deleting === e.id ? s.t('Confirm delete', '确认删除') : s.t('Delete', '删除') }}
          </button>
        </div>
      </article>
      <div class="memory-toolbar">
        <button class="secondary" :disabled="busy || loading" @click="reload()">
          {{ s.t('Refresh list', '刷新列表') }}
        </button>
        <button
          v-if="view.next_offset !== null"
          class="secondary"
          :disabled="busy || loading"
          @click="reload(view.next_offset!)"
        >
          {{ s.t('Next', '下一页') }}
        </button>
        <button v-if="offset !== 0" class="secondary" :disabled="busy || loading" @click="reload()">
          {{ s.t('First page', '首页') }}
        </button>
        <button
          v-if="view.settings.enabled && view.settings.entitled"
          class="secondary"
          :disabled="busy || loading"
          @click="verify"
        >
          {{ s.t('Verify objects', '核实记忆') }}
        </button>
        <button class="secondary" :disabled="busy || loading" @click="exportData">
          {{ s.t('Export', '导出') }}
        </button>
        <button
          class="secondary danger-text"
          :disabled="busy || loading || view.revision === 0"
          @click="remove('clear')"
        >
          {{
            deleting === 'clear' ? s.t('Confirm clear all', '确认清空') : s.t('Clear all', '清空')
          }}
        </button>
      </div>
    </template>
  </section>
</template>
<style scoped>
.device-memory-panel {
  display: grid;
  gap: 12px;
  min-width: 0;
}
.memory-summary,
.memory-note p {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  margin: 0;
}
.memory-summary {
  font: inherit;
  line-height: 1.5;
}
.memory-toolbar {
  display: flex;
  gap: 8px;
  align-items: center;
  flex-wrap: wrap;
  min-width: 0;
}
.memory-toolbar input {
  flex: 1;
  min-width: 100px;
}
.memory-editor {
  display: grid;
  gap: 8px;
}
.memory-editor label {
  display: grid;
  gap: 6px;
}
.memory-editor input,
.memory-editor textarea {
  width: 100%;
  min-width: 0;
  font: inherit;
}
.memory-note {
  display: grid;
  gap: 6px;
  padding: 12px 0;
  border-top: 1px solid var(--border);
  min-width: 0;
}
</style>
