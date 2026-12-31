<script setup lang="ts">
import { computed } from 'vue'
import Icon from './Icon.vue'
import SelectMenu from './SelectMenu.vue'
import SpaceDetails from './SpaceDetails.vue'
import SpaceActions from './SpaceActions.vue'
import type { ConsoleState } from './state'
const props = defineProps<{ s: ConsoleState }>()
const spaceOptions = computed(() =>
  props.s.data.spaces.map((space) => ({
    value: space.id,
    label: space.name,
    meta: space.role === 'owner' ? props.s.t('Owner', '所有者') : props.s.t('Member', '成员')
  }))
)
</script>
<template>
  <section id="shared-spaces-root" data-console-view="spaces">
    <header class="page-heading">
      <div>
        <h1>{{ s.tr('Shared spaces') }}</h1>
        <div class="heading-sub">
          {{ s.data.spaces.length }}
          {{ s.t(s.data.spaces.length === 1 ? 'space' : 'spaces', '个空间') }}
        </div>
      </div>
      <div class="heading-actions">
        <button
          class="icon-btn border refresh-button"
          :aria-label="s.tr('Refresh')"
          @click="s.refreshSpaces()"
        >
          <Icon name="refresh" :size="17" /></button
        ><button class="secondary" @click="s.open('join-space')">
          {{ s.t('Join space', '加入空间') }}</button
        ><button class="primary" id="create-space" @click="s.open('create-space')">
          <Icon name="plus" :size="19" />{{ s.t('Create space', '创建空间') }}
        </button>
      </div>
    </header>
    <p v-if="s.loadState.spaces === 'error'" class="inline-note">
      <button class="text-button" @click="s.refreshSpaces()">{{ s.tr('Try again') }}</button>
    </p>
    <div class="resource-space-picker">
      <span class="resource-picker-caption">{{ s.t('Current space', '当前空间') }}</span>
      <SelectMenu
        id="space-select"
        v-model="s.selectedSpace"
        :options="spaceOptions"
        icon="spaces"
        align="start"
        :placeholder="s.t('No shared spaces', '没有共享空间')"
        :aria-label="s.t('Select space', '选择空间')"
      />
      <SpaceActions v-if="s.space" :s="s" :space="s.space" />
    </div>
    <SpaceDetails :s="s" />
  </section>
</template>
