<script setup lang="ts">
import {
  DropdownMenuRoot,
  DropdownMenuTrigger,
  DropdownMenuPortal,
  DropdownMenuContent,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuItemIndicator
} from 'reka-ui'
import Icon from './Icon.vue'
import { computed } from 'vue'

export type SelectOption = {
  value: string
  label: string
  meta?: string
  disabled?: boolean
}

const props = withDefaults(
  defineProps<{
    modelValue: string
    options: SelectOption[]
    ariaLabel?: string
    id?: string
    block?: boolean
    emphasized?: boolean
    icon?: string
    placeholder?: string
    align?: 'start' | 'end'
    portal?: boolean
    menuClass?: string
    invalid?: boolean
    describedBy?: string
  }>(),
  {
    block: false,
    align: 'end',
    portal: true
  }
)

const emit = defineEmits<{ 'update:modelValue': [value: string] }>()

const selected = computed(() => props.options.find((o) => o.value === props.modelValue))
const current = computed(
  () => selected.value?.label ?? props.placeholder ?? props.options[0]?.label ?? ''
)

function choose(value: string) {
  emit('update:modelValue', value)
}
</script>
<template>
  <DropdownMenuRoot :modal="false">
    <DropdownMenuTrigger
      :id="id"
      class="select-trigger"
      :class="{ 'select-block': block, 'is-filter-active': emphasized }"
      :aria-label="ariaLabel"
      :aria-invalid="invalid || undefined"
      :aria-describedby="describedBy"
      :title="block ? current : undefined"
      :disabled="!options.length"
    >
      <Icon v-if="icon" :name="icon" :size="16" class="select-leading" />
      <span class="select-label">{{ current }}</span>
      <span v-if="selected?.meta" class="badge select-trigger-meta">{{ selected.meta }}</span>
      <Icon name="down" :size="15" class="select-chevron" />
    </DropdownMenuTrigger>
    <DropdownMenuPortal v-if="portal">
      <DropdownMenuContent
        class="locale-menu select-menu"
        :class="[menuClass, { 'select-menu-match': block }]"
        :align="align"
        :side-offset="6"
        :collision-padding="12"
      >
        <DropdownMenuRadioGroup :model-value="modelValue" @update:model-value="choose">
          <DropdownMenuRadioItem
            v-for="o in options"
            :key="o.value"
            class="locale-option"
            :value="o.value"
            :disabled="o.disabled"
            :data-value="o.value"
            :title="o.label"
          >
            <Icon v-if="icon" :name="icon" :size="15" class="select-option-icon" />
            <span class="locale-option-label">{{ o.label }}</span>
            <span v-if="o.meta" class="badge select-option-meta">{{ o.meta }}</span>
            <span class="locale-check-slot" aria-hidden="true">
              <DropdownMenuItemIndicator class="locale-check"
                ><Icon name="check" :size="14"
              /></DropdownMenuItemIndicator>
            </span>
          </DropdownMenuRadioItem>
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenuPortal>
    <DropdownMenuContent
      v-else
      class="locale-menu select-menu select-menu-inline"
      :class="[menuClass, { 'select-menu-match': block }]"
      :align="align"
      :side-offset="6"
      :collision-padding="12"
    >
      <DropdownMenuRadioGroup :model-value="modelValue" @update:model-value="choose">
        <DropdownMenuRadioItem
          v-for="o in options"
          :key="o.value"
          class="locale-option"
          :value="o.value"
          :disabled="o.disabled"
          :data-value="o.value"
          :title="o.label"
        >
          <Icon v-if="icon" :name="icon" :size="15" class="select-option-icon" />
          <span class="locale-option-label">{{ o.label }}</span>
          <span v-if="o.meta" class="badge select-option-meta">{{ o.meta }}</span>
          <span class="locale-check-slot" aria-hidden="true">
            <DropdownMenuItemIndicator class="locale-check"
              ><Icon name="check" :size="14"
            /></DropdownMenuItemIndicator>
          </span>
        </DropdownMenuRadioItem>
      </DropdownMenuRadioGroup>
    </DropdownMenuContent>
  </DropdownMenuRoot>
</template>
