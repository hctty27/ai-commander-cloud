<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import type { ConsoleState } from './state'
import { groupPath, deviceTree } from '../device-groups'
const props = defineProps<{ s: ConsoleState }>()
const target = ref(''),
  loading = ref(false),
  saving = ref(false),
  error = ref('')
const draft = ref<any>(null),
  effective = ref<any>(null),
  pool = ref<any>(null)
const selected = ref<string[]>([]),
  dynamic = ref<string[]>([]),
  excluded = ref<string[]>([])
const collapsed = ref(new Set<string>())
const own = computed(() => props.s.capability.dynamicScopeOwner as string)
const targetId = computed(() => target.value || own.value)
const base = computed(() => '/shared-spaces/' + encodeURIComponent(props.s.space?.id || ''))
const poolIds = computed(
  () =>
    new Set<string>([
      ...(pool.value?.effective_device_ids || []),
      ...(pool.value?.pending_device_ids || [])
    ])
)
const allowedGroups = computed(
  () =>
    new Set<string>(
      props.s.data.groups
        .filter(
          (g) =>
            targetId.value === own.value ||
            props.s.data.devices.some(
              (d) =>
                poolIds.value.has(d.id) &&
                !!d.group &&
                groupPath(props.s.data.groups, d.group).some((p) => p.id === g.id)
            ) ||
            groupPath(props.s.data.groups, g.id).some((p) =>
              (pool.value?.rule?.dynamic_directory_ids || []).includes(p.id)
            ) ||
            (pool.value?.rule?.dynamic_directory_ids || []).some((id: string) =>
              groupPath(props.s.data.groups, id).some((p) => p.id === g.id)
            )
        )
        .map((g) => g.id)
    )
)
const rows = computed(() =>
  deviceTree(
    props.s.data.groups.filter((g) => allowedGroups.value.has(g.id)),
    props.s.data.devices.filter((d) => targetId.value === own.value || poolIds.value.has(d.id)),
    collapsed.value,
    false
  )
)
function toggle(a: string[], id: string) {
  return a.includes(id) ? a.filter((v) => v !== id) : [...a, id]
}
function collapse(id: string) {
  const next = new Set(collapsed.value)
  next.has(id) ? next.delete(id) : next.add(id)
  collapsed.value = next
}
function descendants(id: string) {
  return props.s.data.devices
    .filter(
      (d) =>
        !!d.group &&
        groupPath(props.s.data.groups, d.group).some((g) => g.id === id) &&
        (targetId.value === own.value || poolIds.value.has(d.id))
    )
    .map((d) => d.id)
}
function snapshot(id: string) {
  selected.value = [...new Set([...selected.value, ...descendants(id)])]
}
function inherited(id: string, group: string | null) {
  return (
    !!group &&
    groupPath(props.s.data.groups, group).some((g) => dynamic.value.includes(g.id)) &&
    !excluded.value.includes(id)
  )
}
function toggleDevice(id: string, group: string | null) {
  if (excluded.value.includes(id)) {
    excluded.value = excluded.value.filter((v) => v !== id)
    if (!inherited(id, group)) selected.value = [...new Set([...selected.value, id])]
  } else if (inherited(id, group)) {
    excluded.value = [...excluded.value, id]
    selected.value = selected.value.filter((v) => v !== id)
  } else selected.value = toggle(selected.value, id)
}
let revision = 0
async function load() {
  const seq = ++revision
  loading.value = true
  error.value = ''
  draft.value = null
  effective.value = null
  try {
    const [d, e, p] = await Promise.all([
      props.s.session.request(base.value + '/scope-drafts/' + targetId.value),
      props.s.session.request(base.value + '/scope-effective/' + targetId.value),
      props.s.session.request(base.value + '/scope-effective/' + own.value)
    ])
    if (seq !== revision) return
    draft.value = d.draft
    effective.value = e
    pool.value = p
    selected.value = [...d.draft.rule.snapshot_device_ids]
    dynamic.value = [...d.draft.rule.dynamic_directory_ids]
    excluded.value = [...d.draft.rule.excluded_device_ids]
  } catch {
    if (seq === revision) error.value = props.s.t('Could not load scope.', '无法加载范围。')
  } finally {
    if (seq === revision) loading.value = false
  }
}
async function save() {
  if (!draft.value || !effective.value || saving.value) return
  saving.value = true
  error.value = ''
  const seq = revision
  try {
    const d = draft.value
    const result = await props.s.session.request(
      base.value + '/scope-drafts/' + targetId.value,
      'POST',
      {
        target_epoch: d.target_epoch,
        revision: d.revision,
        rule: {
          snapshot_device_ids: selected.value,
          dynamic_directory_ids: dynamic.value,
          excluded_device_ids: excluded.value
        }
      }
    )
    if (seq !== revision) return
    await props.s.session.request(base.value + '/scope-effective/' + targetId.value, 'POST', {
      target_epoch: d.target_epoch,
      draft_revision: result.revision,
      applied_revision: effective.value.applied_revision
    })
    await load()
    await props.s.refreshSpaceDetails()
  } catch {
    if (seq === revision) {
      await load()
      error.value = props.s.t(
        'Scope changed or could not be applied. Refresh and try again.',
        '范围已变化或未能应用，请刷新后重试。'
      )
    }
  } finally {
    saving.value = false
  }
}
watch(
  targetId,
  () => {
    void load()
  },
  { immediate: true }
)
</script>
<template>
  <section class="space-section dynamic-scope-editor" data-dynamic-scope-editor>
    <header class="panel-heading">
      <h3>{{ s.t('Sharing scope', '共享范围') }}</h3>
    </header>
    <div class="scope-editor-controls">
      <label
        >{{ s.t('Apply to', '应用对象')
        }}<select v-model="target" :disabled="saving">
          <option value="">{{ s.t('Space device pool', '空间设备池') }}</option>
          <option v-for="m in s.space?.members || []" :key="m.id" :value="m.id">
            {{ m.email }}
          </option>
        </select></label
      ><button class="secondary" :disabled="loading || saving" @click="load">
        {{ s.t('Refresh', '刷新') }}
      </button>
    </div>
    <p class="inline-note">
      {{
        s.t(
          'Dynamic directories include future devices only after their existing local sharing consent is confirmed. Exclusions override selections.',
          '动态目录包含未来新增设备，但必须先通过现有本机共享确认；排除项优先。'
        )
      }}
    </p>
    <p v-if="error" role="alert" class="inline-note">{{ error }}</p>
    <div v-if="loading" class="scope-status" role="status">{{ s.t('Loading…', '加载中…') }}</div>
    <template v-else-if="draft && effective">
      <div class="scope-status">
        <span>{{ s.t('Effective', '已生效') }} {{ effective.effective_device_ids.length }}</span
        ><span
          >{{ s.t('Pending consent', '等待本机确认') }}
          {{ effective.pending_device_ids.length }}</span
        >
      </div>
      <div class="scope-editor-tree">
        <div
          v-for="r in rows"
          :key="r.kind === 'group' ? 'g' + r.group.id : r.device.id"
          class="scope-editor-row"
          :style="{ paddingInlineStart: `${Math.min(r.depth, 8) * 12 + 4}px` }"
        >
          <template v-if="r.kind === 'group'"
            ><button
              class="scope-expand"
              @click="collapse(r.group.id)"
              :aria-expanded="!collapsed.has(r.group.id)"
            >
              {{ collapsed.has(r.group.id) ? '›' : '⌄' }}</button
            ><strong>{{ r.group.name }}</strong
            ><button class="scope-choice" @click="snapshot(r.group.id)">
              {{ s.t('Current only', '选当前') }}</button
            ><label class="scope-dynamic"
              ><input
                type="checkbox"
                :checked="dynamic.includes(r.group.id)"
                @change="dynamic = toggle(dynamic, r.group.id)"
              />{{ s.t('Future', '含未来') }}</label
            ></template
          >
          <template v-else
            ><span class="scope-indent" /><label class="scope-device"
              ><input
                type="checkbox"
                :checked="
                  !excluded.includes(r.device.id) &&
                  (selected.includes(r.device.id) || inherited(r.device.id, r.device.group))
                "
                @change="toggleDevice(r.device.id, r.device.group)"
              /><span>{{ r.device.name }}</span></label
            ><small v-if="effective.effective_device_ids.includes(r.device.id)">{{
              s.t('Effective', '已生效')
            }}</small
            ><small v-else-if="effective.pending_device_ids.includes(r.device.id)">{{
              s.t('Pending', '待确认')
            }}</small
            ><label class="scope-exclude"
              ><input
                type="checkbox"
                :checked="excluded.includes(r.device.id)"
                @change="excluded = toggle(excluded, r.device.id)"
              />{{ s.t('Exclude', '排除') }}</label
            ></template
          >
        </div>
      </div>
      <button data-scope-publish class="primary" :disabled="saving || loading" @click="save">
        {{ saving ? s.t('Applying…', '正在应用…') : s.t('Apply scope', '应用范围') }}
      </button>
    </template>
  </section>
</template>
<style scoped>
.dynamic-scope-editor {
  display: grid;
  gap: 8px;
}
.dynamic-scope-editor .panel-heading {
  margin-bottom: 0;
}
.dynamic-scope-editor .inline-note {
  background: transparent;
  border: 0;
  padding: 0;
  margin: 0;
  color: var(--muted);
  font-size: 12px;
}
.scope-editor-controls {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 8px;
  max-width: 560px;
}
.scope-editor-controls label {
  display: grid;
  gap: 5px;
  min-width: 0;
  flex: 1;
  font-size: 12px;
}
.scope-editor-controls select {
  min-height: 34px;
  max-width: 100%;
  border-radius: 8px;
  background: transparent;
  color: inherit;
  padding: 5px 9px;
}
.scope-status {
  display: flex;
  gap: 14px;
  font-size: 12px;
  opacity: 0.8;
}
.scope-editor-tree {
  display: grid;
  gap: 2px;
  overflow: auto;
  max-height: 430px;
}
.scope-editor-row {
  display: flex;
  align-items: center;
  gap: 8px;
  min-height: 36px;
  padding-block: 0;
  transition: background-color 140ms ease;
  border-bottom: 1px solid color-mix(in srgb, currentColor 9%, transparent);
}
.scope-editor-row strong,
.scope-device {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  font-size: 13px;
}
.scope-expand,
.scope-choice {
  border: 0;
  color: inherit;
  background: transparent;
  padding: 6px;
  font: inherit;
}
.scope-expand,
.scope-indent {
  width: 20px;
  flex: none;
}
.scope-choice,
.scope-dynamic,
.scope-exclude,
.scope-editor-row small {
  font-size: 11px;
  white-space: nowrap;
}
.scope-device,
.scope-dynamic,
.scope-exclude {
  display: flex;
  align-items: center;
  gap: 4px;
}
.scope-device span {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.scope-editor-row input {
  accent-color: #3276d8;
}
.dynamic-scope-editor > .primary {
  justify-self: end;
  min-height: 34px;
}
@media (max-width: 600px) {
  .dynamic-scope-editor {
    gap: 8px;
    padding-bottom: 12px;
  }
  .scope-editor-controls,
  .scope-status,
  .dynamic-scope-editor .inline-note {
    margin-inline: 12px;
  }
  .dynamic-scope-editor > .primary {
    margin-inline-end: 12px;
  }
  .scope-editor-row {
    gap: 4px;
    min-height: 44px;
    padding-inline-end: 12px;
  }
  .scope-editor-row button {
    min-height: 40px;
    padding-block: 0;
  }
  .scope-editor-row label {
    margin: 0;
    padding: 0;
    min-height: 0;
  }

  .scope-editor-row small {
    display: none;
  }
  .scope-choice {
    padding: 4px;
  }
  .scope-editor-controls select {
    font-size: 13px;
  }
}
@media (hover: hover) {
  .scope-editor-row:hover {
    background-color: color-mix(in srgb, currentColor 3%, transparent);
  }
}
@media (prefers-reduced-motion: reduce) {
  .scope-editor-row {
    transition: none;
  }
}
</style>
