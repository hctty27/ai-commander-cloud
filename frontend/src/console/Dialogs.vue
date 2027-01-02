<script setup lang="ts">
import Icon from './Icon.vue'
import { groupLabel, groupPath } from '../device-groups'
import SelectMenu from './SelectMenu.vue'
import DeviceMemory from './DeviceMemory.vue'
import { UiError, StaleSession } from './session'
import { FULL_ROOT, FULL_ACCOUNT, type Verified } from '../pairing-contract'
import type { ConsoleState } from './state'
import { ref, watch, nextTick, computed, onUnmounted } from 'vue'
const props = defineProps<{ s: ConsoleState }>()
const el = ref<HTMLDialogElement | null>(null),
  form = ref(''),
  choice = ref(''),
  error = ref(''),
  os = ref<'linux' | 'windows'>('linux'),
  step = ref(1),
  verified = ref<Verified | null>(null),
  pending = ref(false),
  invitation = ref(''),
  days = ref('7'),
  sendEmail = ref(false),
  mailRequested = ref(false),
  mailSent = ref(false),
  copiedCommand = ref(false),
  copiedInvite = ref(false),
  pairCode = ref<HTMLInputElement | null>(null),
  pairInvalid = ref(false),
  simpleInvalid = ref(false),
  choiceInvalid = ref(false)
let previousFocus: HTMLElement | null = null
let copyTimer = 0
const clearCopy = () => {
  window.clearTimeout(copyTimer)
  copiedCommand.value = false
  copiedInvite.value = false
}
onUnmounted(clearCopy)
const s = props.s
const t = s.t
const d = computed(() => s.dialog || {})
const title = computed(
  () =>
    ({
      pair: t('Add device', '添加设备'),
      'device-actions': d.value.device?.name,
      rename: t('Rename device', '重命名设备'),
      memory: t('Device memory', '设备记忆'),
      update: t('Update device', '更新设备'),
      disconnect: t('Disconnect device', '断开设备'),
      revoke: t('Unpair device', '取消配对'),
      move: t('Move to group', '移动到分组'),
      'move-group': t('Move folder', '移动目录'),
      groups: t('Groups', '分组'),
      'new-group': t('New group', '新建分组'),
      'group-actions': d.value.group?.name,
      'space-actions': d.value.space?.name,
      'rename-group': t('Rename group', '重命名分组'),
      'delete-group': t('Delete group', '删除分组'),
      'create-space': t('Create shared space', '创建共享空间'),
      'rename-space': t('Rename shared space', '重命名共享空间'),
      'delete-space': t('Delete shared space', '删除共享空间'),
      'join-space': t('Join shared space', '加入共享空间'),
      invite: t('Invite member', '邀请成员'),
      'share-device': t('Share a device', '共享设备'),
      'cancel-share': t('Cancel request', '取消申请'),
      'revoke-share': t('Revoke sharing', '撤销共享'),
      'remove-member': t('Remove member', '移除成员'),
      'leave-space': t('Leave space', '退出空间'),
      'revoke-client': t('Revoke authorization', '撤销授权'),
      'client-alias': t('Edit client alias', '编辑客户端别名'),
      extend: t('Extend authorization', '延长授权'),
      signout: t('Sign out', '退出登录'),
      'link-google': t('Link Google account', '关联 Google 账户'),
      'change-password': t('Reset password', '重置密码'),
      consent: t('Authorize client', '授权客户端'),
      auth: t('Account', '账户')
    })[d.value.kind] || ''
)
watch(
  () => s.dialog,
  async (v, old) => {
    clearCopy()
    if (v && !old) previousFocus = document.activeElement as HTMLElement
    form.value =
      v?.kind === 'client-alias'
        ? (v?.family?.alias ?? '')
        : v?.kind === 'rename-space'
          ? (v?.space?.name ?? '')
          : (v?.device?.alias ?? v?.device?.name ?? v?.group?.name ?? '')
    choice.value =
      v?.kind === 'new-group'
        ? v?.parent || ''
        : v?.kind === 'move-group'
          ? v?.group?.parent_id || ''
          : v?.device?.group || ''
    clearFieldError()
    step.value = 1
    verified.value = null
    pending.value = false
    invitation.value = ''
    days.value = '7'
    sendEmail.value = true
    mailRequested.value = false
    mailSent.value = false
    copiedCommand.value = false
    copiedInvite.value = false
    pairInvalid.value = false
    await nextTick()
    if (v && !el.value?.open) el.value?.showModal()
    if (!v && el.value?.open) {
      el.value.close()
      await nextTick()
      if (previousFocus?.isConnected && previousFocus.getClientRects().length) previousFocus.focus()
      else document.getElementById('reload')?.focus()
      previousFocus = null
    } else if (v) {
      await nextTick()
      const focusTarget = confirmation.value
        ? document.getElementById('device-action-cancel')
        : simpleInput.value
          ? el.value?.querySelector('input')
          : null
      if (focusTarget instanceof HTMLElement) {
        focusTarget.focus()
        if (
          (v.kind === 'rename' || v.kind === 'rename-space' || v.kind === 'client-alias') &&
          focusTarget instanceof HTMLInputElement
        )
          focusTarget.select()
      }
    }
  },
  { immediate: true }
)
function trapFocus(e: KeyboardEvent) {
  if (e.key !== 'Tab' || !el.value?.open) return
  const nodes = Array.from(
    el.value.querySelectorAll<HTMLElement>(
      'button:not(:disabled),a[href],input:not(:disabled),select:not(:disabled),textarea:not(:disabled),[tabindex]:not([tabindex="-1"])'
    )
  ).filter(
    (node) =>
      node.tabIndex >= 0 && node.getClientRects().length > 0 && !node.closest('[inert],[hidden]')
  )
  if (!nodes.length) {
    e.preventDefault()
    return
  }
  const index = nodes.indexOf(document.activeElement as HTMLElement)
  if (e.shiftKey && index <= 0) {
    e.preventDefault()
    nodes[nodes.length - 1].focus()
  } else if (!e.shiftKey && (index < 0 || index === nodes.length - 1)) {
    e.preventDefault()
    nodes[0].focus()
  }
}
const command = computed(() => s.commands[os.value])
watch([os, () => s.locale], clearCopy)
async function copyCommand() {
  clearCopy()
  copiedCommand.value = await s.copy(command.value, 'command')
  if (copiedCommand.value) copyTimer = window.setTimeout(clearCopy, 1800)
}
async function copyInvite() {
  clearCopy()
  copiedInvite.value = await s.copy(invitation.value)
  if (copiedInvite.value) copyTimer = window.setTimeout(clearCopy, 1800)
}

const confirmation = computed(() =>
  [
    'disconnect',
    'revoke',
    'delete-group',
    'cancel-share',
    'revoke-share',
    'remove-member',
    'leave-space',
    'delete-space',
    'revoke-client',
    'signout'
  ].includes(d.value.kind)
)
const simpleInput = computed(() =>
  [
    'rename',
    'client-alias',
    'new-group',
    'rename-group',
    'create-space',
    'rename-space',
    'join-space',
    'invite'
  ].includes(d.value.kind)
)
const inputLabel = computed(() =>
  d.value.kind === 'client-alias'
    ? t('Client alias (optional)', '客户端别名（选填）')
    : d.value.kind === 'invite'
      ? t('Email address', '邮箱地址')
      : d.value.kind === 'join-space'
        ? t('Invitation code', '邀请码')
        : d.value.kind === 'rename'
          ? t('Device name', '设备名称')
          : d.value.kind === 'create-space' || d.value.kind === 'rename-space'
            ? t('Space name', '空间名称')
            : t('Group name', '分组名称')
)
const reason = computed(
  () =>
    ({
      disconnect: t(
        'The device disconnects. Active work may be interrupted. Pairing stays intact.',
        '设备将断开，运行中的任务可能中断。配对保留。'
      ),
      revoke: t(
        'This removes the device pairing and its authorization.',
        '将取消设备配对并撤销授权。'
      ),
      'delete-group': s.treeEnabled
        ? t(
            'Only empty folder branches can be deleted. Devices remain paired and move to root.',
            '仅可删除没有子目录的目录，设备保留配对并移至根目录。'
          )
        : t('Devices stay paired and move to Ungrouped.', '设备保留配对并移至未分组。'),
      'cancel-share': t('Cancel this pending share request?', '取消此共享申请？'),
      'revoke-share': t('Members will lose access to this device.', '成员将失去此设备的访问权限。'),
      'remove-member': t(
        'This member will lose access to this space.',
        '该成员将失去此空间的访问权限。'
      ),
      'leave-space': t(
        'You will lose access to shared devices in this space.',
        '你将失去此空间共享设备的访问权限。'
      ),
      'delete-space': t(
        'Devices stay paired and are not deleted. Shared access and invitations for this space will be revoked.',
        '设备将保留配对，不会被删除。此空间的共享访问权限和邀请将被撤销。'
      ),
      'revoke-client': t(
        'Revoke this authorization? Devices remain paired. Other authorizations are unaffected.',
        '撤销这项授权？设备配对保留，其他授权不受影响。'
      ),
      signout: t('Sign out of this browser session?', '退出当前浏览器会话？')
    })[d.value.kind] || ''
)
function describeError(err: unknown) {
  return err instanceof StaleSession
    ? ''
    : err instanceof UiError
      ? s.tr(err.key, err.values)
      : s.tr('Request failed. Please try again.')
}
function clearFieldError() {
  if (error.value) s.clearNotice(error.value)
  error.value = ''
  pairInvalid.value = false
  simpleInvalid.value = false
  choiceInvalid.value = false
}
function onPairInput() {
  clearFieldError()
}
function reportError(text: string) {
  if (!text) return
  error.value = text
  s.toast(text, 'error')
}
async function simpleError(text: string, choiceField = false) {
  reportError(text)
  simpleInvalid.value = !choiceField
  choiceInvalid.value = choiceField
  await nextTick()
  el.value
    ?.querySelector<HTMLElement>(
      choiceField ? '#share-device' : '.modal-body label input:not([type=checkbox])'
    )
    ?.focus()
}
async function verify() {
  clearFieldError()
  const code = form.value.trim().toUpperCase()
  if (!/^[0-9A-F]{12}$/.test(code)) {
    reportError(
      code ? s.tr('Use the 12-character code (0–9, A–F).') : s.tr('Enter the verification code.')
    )
    pairInvalid.value = true
    await nextTick()
    pairCode.value?.focus()
    return
  }
  const target = s.dialog,
    epoch = s.session.epoch
  pending.value = true
  try {
    const result = await s.verifyPair(code)
    if (s.dialog === target && s.session.epoch === epoch) {
      verified.value = result
      step.value = 3
      await nextTick()
      if (s.dialog === target && s.session.epoch === epoch)
        document.getElementById('pair-confirm')?.focus()
    }
  } catch (err) {
    if (s.dialog === target && s.session.epoch === epoch) reportError(describeError(err))
  } finally {
    if (s.dialog === target && s.session.epoch === epoch) pending.value = false
  }
}
async function cancelPairVerification() {
  verified.value = null
  step.value = 2
  clearFieldError()
  await nextTick()
  pairCode.value?.focus()
}
async function approve() {
  if (!verified.value || pending.value) return
  const target = s.dialog,
    epoch = s.session.epoch,
    result = verified.value
  pending.value = true
  verified.value = null
  try {
    await s.approvePair(result)
    if (s.dialog === target && s.session.epoch === epoch) s.close()
  } catch (err) {
    if (s.dialog === target && s.session.epoch === epoch) {
      reportError(describeError(err))
      step.value = 2
      await nextTick()
      pairCode.value?.focus()
    }
  } finally {
    if (s.dialog === target && s.session.epoch === epoch) pending.value = false
  }
}
async function enterCode() {
  step.value = 2
  clearFieldError()
  await nextTick()
  pairCode.value?.focus()
}
async function submit() {
  // A background update dismisses the dialog synchronously. Ignore any
  // queued duplicate activation before Vue removes the old confirm button.
  if (!s.dialog || pending.value) return
  clearFieldError()
  const k = d.value.kind
  if (simpleInput.value && !['rename', 'client-alias'].includes(k) && !form.value.trim()) {
    await simpleError(t('This field is required.', '请输入内容。'))
    return
  }
  if (k === 'invite' && !/^\S+@\S+\.\S+$/.test(form.value)) {
    await simpleError(t('Enter a valid email address.', '请输入有效邮箱。'))
    return
  }
  if (k === 'share-device' && !choice.value) {
    await simpleError(t('Choose a device.', '请选择设备。'), true)
    return
  }
  const target = d.value,
    epoch = s.session.epoch,
    payload = {
      id: target.device?.id || target.group?.id || target.space?.id || target.client?.id,
      name: form.value.trim(),
      group: choice.value || null,
      device: target.sharedDevice?.id || choice.value,
      member: target.member?.id,
      family: target.family?.id,
      expected: target.family?.expiresAt,
      epoch: target.sharedDevice?.epoch,
      offerId: target.device?.offerId,
      version: target.device?.update,
      days: Number(days.value),
      email: form.value.trim(),
      send_email: sendEmail.value,
      code: form.value.trim(),
      os: os.value
    }
  if (k === 'update') {
    s.close()
    void s.action(k, payload, 'device:' + target.device.id, t('Update requested', '已提交更新'))
    return
  }
  pending.value = true
  const result = await s.action(
    k,
    payload,
    target.device ? 'device:' + target.device.id : k,
    (
      {
        update: t('Update requested', '已提交更新'),
        rename: t('Device renamed', '设备已重命名'),
        revoke: t('Device unpaired', '已取消设备配对'),
        disconnect: t('Disconnect requested', '已请求断开'),
        extend: t('Authorization extended', '已延长授权'),
        'revoke-client': s.tr('Client authorization revoked'),
        'client-alias': t('Client alias saved', '客户端别名已保存'),
        'revoke-share': t('Sharing revoked', '已撤销共享'),
        'rename-space': t('Space renamed', '空间已重命名'),
        'delete-space': t('Space deleted', '空间已删除')
      } as Record<string, string>
    )[k],
    (message) => {
      if (s.dialog === target && s.session.epoch === epoch) error.value = message
    }
  )
  if (s.dialog !== target || s.session.epoch !== epoch) return
  pending.value = false
  if (result && s.dialog === target) {
    if (k === 'invite') {
      invitation.value = result.code
      mailRequested.value = sendEmail.value
      mailSent.value = result.sent === true
      return
    }
    s.close()
    if (k === 'signout') {
      s.clearNotices()
    }
  }
  // s.action reports server failures using the same global notification queue.
}
function openDevice(action: string) {
  s.open(action, { device: d.value.device })
}
function groupGo(id: string) {
  s.group = id
  s.close()
}
</script>
<template>
  <dialog
    ref="el"
    class="modal device-dialog"
    @keydown="trapFocus"
    @cancel.prevent="!pending && s.close()"
    @click.self="!pending && s.close()"
    :role="confirmation ? 'alertdialog' : 'dialog'"
    aria-modal="true"
    :aria-label="title"
  >
    <div id="dialog-notice-anchor"></div>
    <div id="dialog-menu-anchor"></div>
    <div v-if="s.dialog" class="modal-surface">
      <header class="modal-head">
        <h2>{{ title }}</h2>
        <button
          class="icon-btn"
          :aria-label="t('Close', '关闭')"
          :disabled="pending"
          @click="s.close()"
        >
          <Icon name="close" />
        </button>
      </header>
      <div class="modal-body">
        <template v-if="d.kind === 'memory'">
          <DeviceMemory :s="s" :device="d.device" :key="d.device.id" />
        </template>
        <template v-else-if="d.kind === 'device-actions'"
          ><div class="action-menu">
            <button data-action="rename" @click="openDevice('rename')">
              {{ t('Rename', '重命名') }}<Icon name="chevron" /></button
            ><button
              v-if="s.capability.deviceMemory"
              data-action="memory"
              @click="openDevice('memory')"
            >
              {{ t('Memory', '记忆') }}<Icon name="chevron" /></button
            ><button v-if="s.grouping" data-action="move" @click="openDevice('move')">
              {{ t('Move to group', '移动到分组') }}<Icon name="chevron" /></button
            ><button
              v-if="
                d.device.update && d.device.status === 'online' && d.device.progress !== 'updating'
              "
              data-action="update"
              @click="openDevice('update')"
            >
              {{ t('Update', '更新') }}<Icon name="chevron" /></button
            ><button
              v-if="d.device.status === 'online'"
              data-action="disconnect"
              @click="openDevice('disconnect')"
            >
              {{ t('Disconnect', '断开连接') }}<Icon name="chevron" /></button
            ><button class="danger-text" data-action="revoke" @click="openDevice('revoke')">
              {{ t('Unpair', '取消配对') }}<Icon name="chevron" />
            </button></div
        ></template>
        <template v-else-if="d.kind === 'groups'"
          ><div class="action-menu sheet-groups-menu">
            <div class="sheet-group-row" :class="{ selected: s.group === 'all' }">
              <button
                class="sheet-group-item"
                data-group="all"
                :aria-pressed="s.group === 'all'"
                @click="groupGo('all')"
              >
                <Icon name="devices" :size="16" class="sheet-group-icon" />
                <span class="sheet-group-name">{{ t('All devices', '全部设备') }}</span>
                <small class="sheet-group-count">{{ s.data.devices.length }}</small>
              </button>
              <span v-if="s.data.groups.length" class="sheet-action-slot" aria-hidden="true" />
            </div>
            <div class="sheet-group-row" :class="{ selected: s.group === 'none' }">
              <button
                class="sheet-group-item"
                data-group="none"
                :aria-pressed="s.group === 'none'"
                @click="groupGo('none')"
              >
                <Icon name="folder" :size="16" class="sheet-group-icon" />
                <span class="sheet-group-name">{{ t('Ungrouped', '未分组') }}</span>
                <small class="sheet-group-count">{{
                  s.data.devices.filter((x) => !x.group).length
                }}</small>
              </button>
              <span v-if="s.data.groups.length" class="sheet-action-slot" aria-hidden="true" />
            </div>
            <div v-if="s.data.groups.length" class="sheet-divider" />
            <div
              v-for="g in s.data.groups"
              :key="g.id"
              class="sheet-group-row"
              :class="{ selected: s.group === g.id }"
            >
              <button
                class="sheet-group-item"
                :data-group="g.id"
                :aria-pressed="s.group === g.id"
                @click="groupGo(g.id)"
              >
                <Icon name="folder" :size="16" class="sheet-group-icon" />
                <span class="sheet-group-name">{{ groupLabel(s.data.groups, g.id) }}</span>
                <small class="sheet-group-count">{{
                  s.data.devices.filter((x) => x.group === g.id).length
                }}</small>
              </button>
              <button
                data-action="group-menu"
                class="icon-btn sheet-group-more"
                :aria-label="t('Group actions', '分组操作') + ' ' + g.name"
                @click="s.open('group-actions', { group: g })"
              >
                <Icon name="more" :size="16" />
              </button>
            </div>
            <div class="sheet-divider" />
            <button id="group-create" class="sheet-create-btn" @click="s.open('new-group')">
              <Icon name="plus" :size="16" /><span>{{ t('New group', '新建分组') }}</span>
            </button>
          </div></template
        >
        <template v-else-if="d.kind === 'group-actions'"
          ><div class="action-menu">
            <button
              v-if="s.treeEnabled"
              data-action="create-child"
              @click="s.open('new-group', { parent: d.group.id })"
            >
              {{ t('New subfolder', '新建子目录') }}
            </button>
            <button
              v-if="s.treeEnabled"
              data-action="move-group"
              @click="s.open('move-group', { group: d.group })"
            >
              {{ t('Move folder', '移动目录') }}
            </button>
            <button data-action="rename-group" @click="s.open('rename-group', { group: d.group })">
              {{ t('Rename group', '重命名分组') }}</button><button
              class="danger-text"
              data-action="delete-group"
              @click="s.open('delete-group', { group: d.group })"
            >
              {{ t('Delete group', '删除分组') }}
            </button>
          </div></template
        >
        <template v-else-if="d.kind === 'space-actions'"
          ><div class="action-menu">
            <template v-if="d.space?.role === 'owner'">
              <button
                data-action="rename-space"
                @click="s.open('rename-space', { space: d.space })"
              >
                {{ t('Rename space', '重命名空间') }}</button><button
                class="danger-text"
                data-action="delete-space"
                @click="s.open('delete-space', { space: d.space })"
              >
                {{ t('Delete space', '删除空间') }}
              </button>
            </template>
            <button
              v-else
              class="danger-text"
              data-action="leave-space"
              @click="s.open('leave-space', { space: d.space })"
            >
              {{ t('Leave space', '退出空间') }}
            </button>
          </div></template
        >
        <template v-else-if="d.kind === 'pair'"
          ><div id="pair-panel" class="step-indicator">
            <span
              v-for="(label, i) in [
                t('Install', '安装'),
                t('Verify', '验证'),
                t('Authorize', '授权')
              ]"
              :key="i"
              :class="{ current: step === i + 1, done: step > i + 1 }"
              ><i>{{ i + 1 }}</i
              >{{ label }}</span
            >
          </div>
          <template v-if="step === 1"
            ><p class="muted">
              {{
                t(
                  'Run the command on the device you want to connect.',
                  '在要连接的设备上运行安装命令。'
                )
              }}
            </p>
            <div class="segmented os-tabs">
              <button
                id="install-linux"
                :aria-pressed="os === 'linux'"
                :class="{ active: os === 'linux' }"
                @click="os = 'linux'"
              >
                <Icon name="linux" />Linux</button
              ><button
                id="install-windows"
                :aria-pressed="os === 'windows'"
                :class="{ active: os === 'windows' }"
                @click="os = 'windows'"
              >
                <Icon name="windows" />Windows
              </button>
            </div>
            <div class="terminal-code">
              <code id="install-command">{{ command }}</code><button
                id="copy-install"
                :aria-label="copiedCommand ? t('Copied', '已复制') : t('Copy command', '复制命令')"
                @click="copyCommand"
              >
                <Icon :name="copiedCommand ? 'check' : 'copy'" /><span class="copy-label">{{
                  copiedCommand ? s.tr('Copied') : s.tr('Copy command')
                }}</span>
              </button>
            </div>
            <button id="pair-open" class="primary full" @click="enterCode">
              {{ t('I have the code', '我已获得验证码') }}<Icon name="arrow" /></button></template
          ><template v-else-if="step === 2"
            ><form id="pair-form" class="pair-form" novalidate @submit.prevent="verify">
              <label for="pair-code"
                >{{ t('Device verification code', '设备验证码') }}
                <input
                  id="pair-code"
                  ref="pairCode"
                  v-model="form"
                  @input="onPairInput"
                  :aria-invalid="pairInvalid"
                  :aria-describedby="pairInvalid ? 'pair-code-error' : undefined"
                  required
                  class="code-input"
                  autocomplete="off"
                  autocapitalize="characters"
                  spellcheck="false"
                  :placeholder="t('e.g. A1B2C3D4E5F6', '请输入 12 位验证码（0–9 / A–F）')"
                />
                <p v-if="pairInvalid" id="pair-code-error" class="field-error">
                  {{ error }}
                </p>
              </label>
              <button id="verify-device" class="primary full" :disabled="pending" type="submit">
                {{ pending ? t('Verifying…', '验证中…') : t('Verify', '验证设备') }}
              </button>
            </form></template
          ><template v-else-if="verified"
            ><div id="pair-confirm" class="pair-confirm" tabindex="-1">
              <span class="os-icon"><Icon name="devices" :size="24" /></span>
              <div>
                <strong id="pair-name">{{ verified.device_name }}</strong><small
                  >{{ t('Verification code', '验证码') }} ·
                  <code class="verified-code">{{ verified.user_code }}</code></small
                >
              </div>
            </div>
            <div v-if="verified.requested_access" id="pair-full-scope" class="inline-note">
              <Icon name="shield" /><span v-if="verified.requested_access === FULL_ROOT">{{
                t(
                  'ROOT account (UID 0): file and terminal actions run as root with machine-wide privileges.',
                  'ROOT 账户（UID 0）：文件和终端操作以 root 身份运行，具有整机权限。'
                )
              }}</span
              ><span v-else-if="verified.requested_access === FULL_ACCOUNT">{{
                t(
                  'File and terminal actions use the current installed system account’s permissions.',
                  '文件和终端操作使用安装时系统账户的权限。'
                )
              }}</span
              ><span v-else>{{
                t(
                  'Authorize the requested device connection. Existing device and client permissions continue to apply.',
                  '授权此设备连接。已有设备权限及客户端授权仍然有效。'
                )
              }}</span>
            </div>
            <button id="pair-approve" class="primary full" :disabled="pending" @click="approve">
              {{ t('Authorize and pair', '授权并配对') }}</button><button
              id="pair-cancel"
              class="secondary full"
              :disabled="pending"
              @click="cancelPairVerification()"
            >
              {{ s.tr('Cancel') }}
            </button></template
          ></template
        >
        <template v-else>
          <p v-if="confirmation" class="confirm-copy">
            <strong v-if="d.device || d.group || d.sharedDevice || d.member || d.space"
              >{{
                d.device?.name ||
                d.group?.name ||
                d.sharedDevice?.name ||
                d.member?.email ||
                d.space?.name
              }}
              · </strong
            >{{ reason }}
          </p>
          <p v-if="d.kind === 'update'" class="confirm-copy">
            {{ d.device.name }} <span class="version">{{ d.device.version }}</span> →
            <strong>{{ d.device.update }}</strong><br /><span class="muted">{{
              t(
                'Update runs in the background. Active tasks may defer it.',
                '更新将在后台执行；如有正在运行的任务，将延后或拒绝更新。'
              )
            }}</span>
          </p>
          <label v-if="simpleInput && !invitation"
            >{{ inputLabel
            }}<input
              :maxlength="
                d.kind === 'rename' || d.kind === 'client-alias'
                  ? 80
                  : d.kind === 'join-space'
                    ? 43
                    : d.kind === 'invite'
                      ? 254
                      : d.kind === 'create-space' || d.kind === 'rename-space'
                        ? 80
                        : 64
              "
              :id="
                d.kind === 'client-alias'
                  ? 'client-alias-input'
                  : d.kind === 'rename'
                    ? 'device-alias-input'
                    : d.kind === 'create-space' || d.kind === 'rename-space'
                      ? 'space-name'
                      : d.kind === 'join-space'
                        ? 'space-join'
                        : d.kind === 'invite'
                          ? 'space-email'
                          : 'group-name-input'
              "
              v-model="form"
              :aria-invalid="simpleInvalid"
              :aria-describedby="simpleInvalid ? 'dialog-field-error' : undefined"
              @input="clearFieldError"
              :type="d.kind === 'invite' ? 'email' : 'text'"
              @keydown.enter.prevent="submit"
          /></label>
          <p v-if="simpleInvalid || choiceInvalid" id="dialog-field-error" class="field-error">
            {{ error }}
          </p>
          <button
            v-if="
              (d.kind === 'rename' && d.device.alias) ||
              (d.kind === 'client-alias' && d.family.alias)
            "
            class="text-button"
            @click="form = ''"
          >
            {{ s.tr('Restore original name') }}</button><label
            v-if="d.kind === 'invite' && !invitation"
            class="checkbox-row"
            ><input type="checkbox" v-model="sendEmail" />{{
              t('Send invitation email', '发送邀请邮件')
            }}</label
          >
          <div v-if="invitation" class="invite-result">
            <strong>{{ t('Invitation created', '已创建邀请') }}</strong>
            <div class="copy-field">
              <input
                id="invite-receipt"
                :value="invitation"
                readonly
                @focus="($event.target as HTMLInputElement).select()"
              /><button
                class="icon-btn"
                :aria-label="t('Copy invitation', '复制邀请码')"
                @click="copyInvite"
              >
                <Icon :name="copiedInvite ? 'check' : 'copy'" />
              </button>
            </div>
            <small>{{
              mailRequested
                ? mailSent
                  ? t('Invitation email accepted for delivery.', '邀请邮件已提交发送。')
                  : t(
                      'Email delivery not confirmed. You can copy the invitation code.',
                      '邮件发送未确认，你可以复制邀请码手动分享。'
                    )
                : t('Invitation expires in 15 minutes.', '邀请码 15 分钟后失效。')
            }}</small>
          </div>
          <div
            v-if="
              d.kind === 'move' ||
              d.kind === 'move-group' ||
              d.kind === 'share-device' ||
              (s.treeEnabled && d.kind === 'new-group')
            "
            class="dialog-field"
          >
            <span class="dialog-label">{{
              d.kind !== 'share-device' ? t('Group', '目录') : t('Device', '设备')
            }}</span>
            <SelectMenu
              :id="d.kind === 'share-device' ? 'share-device' : 'device-group-select'"
              v-model="choice"
              :invalid="choiceInvalid"
              :described-by="choiceInvalid ? 'dialog-field-error' : undefined"
              @update:model-value="clearFieldError"
              block
              align="start"
              :portal="false"
              :aria-label="d.kind !== 'share-device' ? t('Group', '目录') : t('Device', '设备')"
              :options="[
                {
                  value: '',
                  label:
                    d.kind !== 'share-device'
                      ? s.treeEnabled
                        ? t('Root', '根目录')
                        : t('Ungrouped', '未分组')
                      : t('Select device', '选择设备')
                },
                ...(d.kind !== 'share-device'
                  ? s.data.groups.filter(
                      (g) =>
                        d.kind !== 'move-group' ||
                        !groupPath(s.data.groups, g.id).some((a) => a.id === d.group.id)
                    )
                  : s.data.devices.filter((x) => !d.space.devices.some((y: any) => y.id === x.id))
                ).map((v: any) => ({
                  value: v.id,
                  label: d.kind !== 'share-device' ? groupLabel(s.data.groups, v.id) : v.name
                }))
              ]"
            />
          </div>
          <p v-if="d.kind === 'share-device'" class="muted">
            {{
              d.space?.ownerManagedSharing
                ? t(
                    'Saving authorizes space members to operate with the Agent’s installed OS account permissions, including root privileges if installed as root. Offline or outdated devices synchronize when connected and upgraded.',
                    '保存即允许空间成员以 Agent 安装账户的系统权限访问设备（root 安装即为 root 权限）。离线或旧版设备将在连接或升级后同步。'
                  )
                : t(
                    'The device owner must confirm on a supported Agent before members can use it.',
                    '需在支持共享的 Agent 本机确认后，成员才可访问。'
                  )
            }}
          </p>
          <p
            v-if="d.kind === 'revoke-client' || d.kind === 'extend' || d.kind === 'client-alias'"
            class="muted"
          >
            {{ d.family?.alias || d.client.name }}
          </p>
          <div v-if="d.kind === 'extend'" class="dialog-field">
            <span class="dialog-label">{{ t('Extend authorization by', '延长授权') }}</span>
            <SelectMenu
              id="client-extension-days"
              v-model="days"
              block
              align="start"
              :portal="false"
              :aria-label="t('Extend authorization by', '延长授权')"
              :options="[
                { value: '7', label: t('7 days', '7 天') },
                { value: '30', label: t('30 days', '30 天') },
                { value: '90', label: t('90 days', '90 天') }
              ]"
            />
            <small>{{
              t('Maximum validity: 90 days from today.', '最长有效期为从今天起 90 天。')
            }}</small><small
              >{{ t('New expiration', '新的到期时间') }}:
              {{
                new Intl.DateTimeFormat(s.locale, {
                  dateStyle: 'medium',
                  timeStyle: 'short'
                }).format(
                  new Date(
                    Math.min(
                      d.family.expiresAt + Number(days) * 86400,
                      Date.now() / 1000 + 90 * 86400
                    ) * 1000
                  )
                )
              }}</small
            >
          </div>

          <div class="modal-footer">
            <button
              id="device-action-cancel"
              class="secondary"
              :disabled="pending"
              @click="s.close()"
            >
              {{ invitation ? t('Done', '完成') : t('Cancel', '取消') }}</button><button
              id="device-action-confirm"
              v-if="!invitation"
              :class="confirmation ? 'danger' : 'primary'"
              :disabled="
                pending ||
                (simpleInput && !['rename', 'client-alias'].includes(d.kind) && !form.trim())
              "
              @click="submit"
            >
              {{
                pending
                  ? t('Working…', '处理中…')
                  : confirmation
                    ? t('Confirm', '确认')
                    : d.kind === 'update'
                      ? t('Update', '更新')
                      : d.kind === 'invite'
                        ? t('Create invitation', '创建邀请')
                        : t('Save', '保存')
              }}
            </button>
          </div>
        </template>
      </div>
    </div>
  </dialog>
</template>
