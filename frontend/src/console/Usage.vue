<script setup lang="ts">
import Icon from './Icon.vue'
import type { ConsoleState } from './state'
import { computed } from 'vue'
const props = defineProps<{ s: ConsoleState }>()
const usage = computed(() => props.s.data.usage)
const pct = computed(() =>
  usage.value.limit ? Math.min(100, (usage.value.used / usage.value.limit) * 100) : 0
)
const fmt = (n: number) => n.toLocaleString(props.s.locale)
const date = (s: string) =>
  s
    ? new Intl.DateTimeFormat(props.s.locale, { dateStyle: 'medium', timeStyle: 'short' }).format(
        new Date(s)
      )
    : '—'
const chartMax = computed(() => Math.max(1, ...usage.value.history.map((h) => h.used)))
const monthLabel = (s: string) =>
  new Intl.DateTimeFormat(props.s.locale, { month: 'short' }).format(new Date(s))
const chartLabel = computed(
  () =>
    props.s.t('Last 6 periods', '近 6 个计费周期') +
    ': ' +
    usage.value.history.map((h) => `${monthLabel(h.start)} ${fmt(h.used)}`).join(', ')
)
</script>
<template>
  <section data-console-view="usage">
    <header class="page-heading">
      <div>
        <h1>{{ s.tr('Usage') }}</h1>
        <div class="heading-sub">{{ s.tr('Monthly tool calls') }}</div>
      </div>
      <button class="icon-btn border" :aria-label="s.tr('Refresh')" @click="s.refreshUsage()">
        <Icon name="refresh" :size="17" />
      </button>
    </header>
    <div
      v-if="s.loadState.usage === 'loading'"
      id="usage-loading"
      class="panel empty"
      role="status"
    >
      {{ s.tr('Loading usage…') }}
    </div>
    <div v-else-if="s.loadState.usage === 'error'" id="usage-unavailable" class="panel empty">
      <p>{{ s.tr('Usage unavailable') }}</p>
      <button class="secondary" @click="s.refreshUsage()">{{ s.tr('Try again') }}</button>
    </div>
    <template v-else
      ><div id="usage-content" class="panel usage-panel">
        <div class="usage-top">
          <div>
            <span class="muted"
              >{{ s.t('Used this period', '本期已用')
              }}<span v-if="usage.membership" class="badge membership-badge">{{
                usage.membership.effectivePlan === 'pro' ? 'Pro' : s.t('Free', '免费版')
              }}</span></span
            >
            <div class="big-number">
              <span id="usage-used">{{ fmt(usage.used) }}</span>
              <small id="usage-limit"
                >/ {{ usage.limit ? fmt(usage.limit) : s.tr('Unlimited') }}</small
              >
            </div>
          </div>
          <span v-if="usage.limit !== null" class="badge" id="usage-percent"
            >{{ Math.round(pct) }}%</span
          >
        </div>
        <progress
          v-if="usage.limit !== null"
          id="usage-progress"
          class="meter"
          :value="pct"
          max="100"
          :aria-label="s.tr('Monthly tool calls')"
        />
        <div class="usage-split">
          <div>
            <small>{{ s.t('Remaining', '剩余调用') }}</small><strong id="usage-remaining">{{
              usage.remaining !== null ? fmt(usage.remaining) : s.tr('Unlimited')
            }}</strong>
          </div>
          <div v-if="usage.reserved" id="usage-reserved">
            <small>{{ s.t('In progress', '进行中') }}</small><strong>{{
              fmt(usage.reserved)
            }}</strong>
          </div>
          <div>
            <small>{{ s.tr('Next reset') }}</small><strong id="usage-reset">{{
              date(usage.reset)
            }}</strong>
          </div>
        </div>
        <p
          v-if="usage.limit !== null && (pct >= 80 || usage.remaining === 0)"
          id="usage-warning"
          class="inline-note"
          role="status"
        >
          {{
            pct >= 100
              ? s.tr('Monthly allowance reached. New metered calls resume after the reset.')
              : usage.remaining === 0
                ? s.tr('All remaining calls are currently reserved.')
                : s.tr('You have used at least 80% of your monthly allowance.')
          }}
        </p>
      </div>
      <div class="panel compact-row billing-period">
        <div class="row-grow">
          <strong>{{ s.t('Current period', '当前周期') }}</strong><small
            >{{ date(usage.start) }} — {{ date(usage.reset) }}</small
          >
        </div>
        <span class="muted">{{ s.t('Resets monthly', '每月重置') }}</span>
      </div>
      <div v-if="usage.history.length" class="panel usage-chart-panel">
        <div class="panel-heading">
          <h3>{{ s.t('Last 6 periods', '近 6 个计费周期') }}</h3>
        </div>
        <div
          class="usage-chart"
          role="img"
          :aria-label="chartLabel"
          :style="{
            gridTemplateColumns: `repeat(${usage.history.length},minmax(0,1fr))`
          }"
        >
          <div v-for="(h, i) in usage.history" :key="h.start" class="usage-bar-col">
            <span class="usage-bar-value">{{ fmt(h.used) }}</span>
            <div class="usage-bar-track">
              <div
                class="usage-bar"
                :class="{ current: i === usage.history.length - 1 }"
                :style="{ height: Math.max(2, Math.round((h.used / chartMax) * 100)) + '%' }"
              />
            </div>
            <small>{{ monthLabel(h.start) }}</small>
          </div>
        </div>
      </div></template
    >
  </section>
</template>
<style scoped>
.membership-badge {
  margin-inline-start: 8px;
}
</style>
