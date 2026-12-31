<script setup lang="ts">
import Icon from './console/Icon.vue'
import {
  DropdownMenuRoot,
  DropdownMenuTrigger,
  DropdownMenuPortal,
  DropdownMenuContent,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuItemIndicator
} from 'reka-ui'
type Locale = 'en' | 'zh-CN'
const props = defineProps<{ locale: Locale }>()
const emit = defineEmits<{ change: [locale: Locale] }>()
function choose(value: string) {
  if (value === 'en' || value === 'zh-CN') emit('change', value)
}
</script>

<template>
  <DropdownMenuRoot :modal="false">
    <DropdownMenuTrigger
      id="language-trigger"
      class="locale-trigger quiet"
      :aria-label="props.locale === 'zh-CN' ? '语言' : 'Language'"
    >
      <Icon name="globe" :size="18" />
      <span>{{ props.locale === 'zh-CN' ? '中文' : 'EN' }}</span>
      <Icon name="down" :size="14" class="locale-chevron" />
    </DropdownMenuTrigger>
    <DropdownMenuPortal>
      <DropdownMenuContent class="locale-menu" align="end" :side-offset="8" :collision-padding="12">
        <DropdownMenuRadioGroup :model-value="props.locale" @update:model-value="choose">
          <DropdownMenuRadioItem id="lang-en" class="locale-option" value="en" lang="en">
            English
            <DropdownMenuItemIndicator class="locale-check" aria-hidden="true"
              ><Icon name="check" :size="14"
            /></DropdownMenuItemIndicator>
          </DropdownMenuRadioItem>
          <DropdownMenuRadioItem id="lang-zh" class="locale-option" value="zh-CN" lang="zh-CN">
            简体中文
            <DropdownMenuItemIndicator class="locale-check" aria-hidden="true"
              ><Icon name="check" :size="14"
            /></DropdownMenuItemIndicator>
          </DropdownMenuRadioItem>
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenuPortal>
  </DropdownMenuRoot>
</template>
