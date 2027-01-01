<script setup lang="ts">
import { computed, onMounted } from 'vue'
import type { ConsoleState } from './state'
const { s } = defineProps<{ s: ConsoleState }>()
const membership = computed(() => s.data.usage.membership)
const expires = computed(() => {
  const date = membership.value?.expires
  return date
    ? new Intl.DateTimeFormat(s.locale, { dateStyle: 'medium', timeStyle: 'short' }).format(
        new Date(date)
      )
    : ''
})
onMounted(() => void s.refreshUsage())
</script>
<template>
  <div v-if="membership" class="panel account-card membership-card">
    <header class="panel-heading">
      <h3>{{ s.t('Membership', '会员') }}</h3>
      <span class="badge">{{
        membership.effectivePlan === 'pro' ? 'Pro' : s.t('Free', '免费版')
      }}</span>
    </header>
    <div class="compact-row">
      <div class="row-grow">
        <strong>{{ s.t('Monthly MCP calls', '每月 MCP 调用') }}</strong>
        <small>{{
          s.t(
            'All connected devices and AI clients share this allowance.',
            '所有已连接设备和 AI 客户端共用该额度。'
          )
        }}</small>
      </div>
      <strong>{{
        s.data.usage.limit === null
          ? s.tr('Unlimited')
          : s.data.usage.limit.toLocaleString(s.locale)
      }}</strong>
    </div>
    <div v-if="membership.effectivePlan === 'pro'" class="compact-row">
      <div class="row-grow">
        <strong>{{ s.t('Valid until', '会员有效期') }}</strong>
      </div>
      <strong>{{ expires }}</strong>
    </div>
    <div v-else class="compact-row">
      <div class="row-grow">
        <strong>Pro</strong>
        <small>{{
          s.t('Unlimited monthly calls and device memory.', '不限每月调用次数，包含设备记忆。')
        }}</small>
      </div>
      <strong v-if="membership.price">{{ membership.price }}</strong>
    </div>
  </div>
</template>
