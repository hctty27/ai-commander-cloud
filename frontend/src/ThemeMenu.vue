<script setup lang="ts">
import Icon from './console/Icon.vue'
import { computed } from 'vue'
import {
  DropdownMenuRoot,
  DropdownMenuTrigger,
  DropdownMenuPortal,
  DropdownMenuContent,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuItemIndicator
} from 'reka-ui'
type Theme = 'system' | 'light' | 'dark'
const props = defineProps<{ locale: 'en' | 'zh-CN'; mode: Theme }>()
const emit = defineEmits<{ change: [value: Theme] }>()
const labels = computed(() =>
  props.locale === 'zh-CN'
    ? { theme: '主题', system: '跟随系统', light: '浅色', dark: '深色' }
    : { theme: 'Theme', system: 'Follow system', light: 'Light', dark: 'Dark' }
)
const options: Theme[] = ['system', 'light', 'dark']
const label = computed(() => labels.value.theme + ': ' + labels.value[props.mode])
function choose(value: string) {
  if (value === 'system' || value === 'light' || value === 'dark') emit('change', value)
}
</script>
<template>
  <DropdownMenuRoot :modal="false">
    <DropdownMenuTrigger
      id="theme-trigger"
      class="theme-trigger quiet"
      :aria-label="label"
      :title="label"
    >
      <Icon :name="mode === 'system' ? 'devices' : mode === 'light' ? 'sun' : 'moon'" />
    </DropdownMenuTrigger>
    <DropdownMenuPortal>
      <DropdownMenuContent class="locale-menu" align="end" :side-offset="8" :collision-padding="12">
        <DropdownMenuRadioGroup :model-value="mode" @update:model-value="choose">
          <DropdownMenuRadioItem
            v-for="option in options"
            :key="option"
            :id="'theme-' + option"
            class="locale-option"
            :value="option"
          >
            {{ labels[option] }}
            <DropdownMenuItemIndicator class="locale-check" aria-hidden="true"
              ><Icon name="check" :size="14"
            /></DropdownMenuItemIndicator>
          </DropdownMenuRadioItem>
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenuPortal>
  </DropdownMenuRoot>
</template>
