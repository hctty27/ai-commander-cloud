<script setup lang="ts">
import Icon from './Icon.vue'
import SpaceActions from './SpaceActions.vue'
import DynamicScopeEditor from './DynamicScopeEditor.vue'
import SharedDeviceTree from './SharedDeviceTree.vue'
import type { ConsoleState } from './state'
defineProps<{ s: ConsoleState }>()
</script>
<template>
  <div v-if="s.space" class="space-content shared-space-detail">
    <h2 class="sr-only">{{ s.space.name }}</h2>
    <div v-if="!s.spaceReady" class="empty space-empty" role="status">
      <span class="spinner" />
      <p>{{ s.tr('Loading…') }}</p>
    </div>
    <template v-else>
      <DynamicScopeEditor
        v-if="s.space.role === 'owner' && s.capability.dynamicScopeOwner"
        :s="s"
        :key="s.space.id"
      />
      <section class="space-section shared-devices-section" :data-role="s.space.role">
        <header class="panel-heading">
          <h3>
            {{ s.t('Shared devices', '共享设备') }}
            <span class="badge">{{ s.space.devices.length }}</span>
          </h3>
          <button
            v-if="s.space.role === 'owner' && s.space.available"
            class="secondary"
            id="request-share"
            :disabled="s.space.ownerManagedAvailable === false"
            @click="s.open('share-device', { space: s.space })"
          >
            <Icon name="plus" :size="16" />{{ s.t('Add device', '添加设备') }}
          </button>
        </header>
        <p v-if="!s.space.available" class="inline-note availability-note">
          {{ s.t('Device sharing is not enabled.', '设备共享暂未启用。') }}
        </p>
        <p
          v-if="
            s.space.role === 'owner' && s.space.available && s.space.ownerManagedAvailable === false
          "
          class="inline-note availability-note"
          role="status"
        >
          {{
            s.t(
              'New sharing is temporarily unavailable during the Cloud upgrade.',
              '云端滚动更新中，暂时无法添加共享设备。'
            )
          }}
        </p>
        <SharedDeviceTree
          v-if="
            s.space.role === 'member' && s.space.devices.some((d) => Array.isArray(d.groupPath))
          "
          :s="s"
        />
        <div v-else-if="s.space.devices.length" class="space-resource-list">
          <div class="space-list-head space-device-grid" aria-hidden="true">
            <span>{{ s.t('Device', '设备') }}</span>
            <span>{{ s.t('Sharing status', '共享状态') }}</span>
            <span v-if="s.space.role === 'member'">{{ s.t('Connection', '连接状态') }}</span>
            <span v-else>{{ s.t('Actions', '操作') }}</span>
          </div>
          <div v-for="d in s.space.devices" :key="d.id" class="device-row space-device-grid">
            <div class="space-resource-identity">
              <span
                class="os-icon space-resource-icon"
                :class="d.platform"
                :role="d.platform === 'unknown' ? undefined : 'img'"
                :aria-label="
                  d.platform === 'linux'
                    ? 'Linux'
                    : d.platform === 'windows'
                      ? 'Windows'
                      : undefined
                "
                :title="
                  d.platform === 'linux'
                    ? 'Linux'
                    : d.platform === 'windows'
                      ? 'Windows'
                      : undefined
                "
              >
                <Icon :name="d.platform === 'unknown' ? 'devices' : d.platform" :size="24" />
              </span>
              <div class="space-resource-name">
                <strong>{{ d.name }}</strong>
                <small v-if="d.groupPath?.length">{{ d.groupPath.join(' / ') }}</small>
                <small v-if="d.platform !== 'unknown'">{{
                  d.platform === 'linux' ? 'Linux' : 'Windows'
                }}</small>
              </div>
            </div>
            <div class="space-device-state">
              <span
                v-if="d.state === 'pending'"
                class="device-state pending-label share-status pending"
              >
                <span class="share-state-dot" />{{
                  s.space.ownerManagedAvailable === false
                    ? s.t('Cloud upgrade in progress', '云端更新中')
                    : d.sharingMode === 'owner_managed'
                      ? s.t('Syncing sharing', '正在同步')
                      : d.sharingMode === 'upgrade_required'
                        ? s.t('Upgrade Agent', '请升级 Agent')
                        : d.sharingMode === 'unknown'
                          ? s.t('Waiting for device connection', '等待设备连接')
                          : s.t('Pending local consent', '等待本机确认')
                }}
              </span>
              <span v-else class="device-state share-status confirmed">
                <span class="share-state-dot" />{{
                  s.space.role === 'owner'
                    ? s.t('Sharing confirmed', '共享已确认')
                    : s.t('Authorization confirmed', '授权已确认')
                }}
              </span>
            </div>
            <span
              v-if="d.state !== 'pending' && s.space.role === 'member'"
              class="space-connection"
            >
              {{
                d.connection === 'confirmed'
                  ? s.t('Connection confirmed', '连接已确认')
                  : s.t('Connection unknown', '连接状态待确认')
              }}
              <button
                v-if="s.capability.deviceMemory"
                class="secondary"
                @click="s.open('memory', { device: d })"
              >
                {{ s.t('Memory', '记忆') }}
              </button>
            </span>
            <SpaceActions v-if="s.space.role === 'owner'" :s="s" :space="s.space" :device="d" />
          </div>
        </div>
        <div v-if="!s.space.devices.length && s.space.available" class="empty space-empty">
          <Icon name="devices" :size="26" />
          <p>{{ s.t('No shared devices', '暂无共享设备') }}</p>
        </div>
      </section>
      <section v-if="s.space.role === 'owner'" class="space-section space-members-section">
        <header class="panel-heading">
          <h3>
            {{ s.t('Members', '成员') }}
            <span class="badge">{{ s.space.members.length }}</span>
          </h3>
          <button
            class="secondary"
            id="invite-member"
            @click="s.open('invite', { space: s.space })"
          >
            <Icon name="plus" :size="16" />{{ s.t('Invite', '邀请') }}
          </button>
        </header>
        <div v-if="s.space.members.length" class="space-resource-list">
          <div class="space-list-head space-member-grid" aria-hidden="true">
            <span>{{ s.t('Member', '成员') }}</span><span>{{ s.t('Role', '角色') }}</span
            ><span>{{ s.t('Actions', '操作') }}</span>
          </div>
          <div v-for="m in s.space.members" :key="m.id" class="member-row space-member-grid">
            <div class="space-resource-identity">
              <span class="space-resource-icon member-icon"
                ><Icon name="account" :size="22"
              /></span>
              <strong class="space-resource-name">{{ m.email }}</strong>
            </div>
            <span class="space-member-role">{{ s.t('Member', '成员') }}</span>
            <SpaceActions :s="s" :space="s.space" :member="m" />
          </div>
        </div>
        <div v-if="!s.space.members.length" class="empty space-empty">
          <Icon name="account" :size="26" />
          <p>{{ s.t('No members yet', '暂无成员') }}</p>
        </div>
      </section>
    </template>
  </div>
  <div v-else class="space-content space-placeholder">
    <div class="empty space-empty">
      <Icon name="spaces" :size="30" />
      <p>
        {{
          s.loadState.spaces === 'loading'
            ? s.tr('Loading…')
            : s.t('Create or join a shared space to collaborate.', '创建或加入共享空间以开始协作。')
        }}
      </p>
    </div>
  </div>
</template>
