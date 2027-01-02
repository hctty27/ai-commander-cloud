<script setup lang="ts">
import { computed, ref } from 'vue'
import type { ConsoleState } from './state'
import type { Space } from './types'
import Icon from './Icon.vue'
const props = defineProps<{ s: ConsoleState }>()
type Node = { name: string; path: string[]; children: Map<string, Node>; devices: Space['devices'] }
const collapsed = ref(new Set<string>())
const root = computed(() => {
  const n: Node = { name: '', path: [], children: new Map(), devices: [] }
  for (const d of props.s.space?.devices || []) {
    let cursor = n
    for (const name of d.groupPath || []) {
      let child = cursor.children.get(name)
      if (!child) {
        child = { name, path: [...cursor.path, name], children: new Map(), devices: [] }
        cursor.children.set(name, child)
      }
      cursor = child
    }
    cursor.devices.push(d)
  }
  return n
})
const rows = computed(() => {
  const out: (
    | { kind: 'group'; id: string; node: Node; depth: number }
    | { kind: 'device'; id: string; device: Space['devices'][number]; depth: number }
  )[] = []
  function walk(n: Node, depth: number) {
    for (const d of n.devices) out.push({ kind: 'device', id: d.id, device: d, depth })
    for (const child of n.children.values()) {
      const id = JSON.stringify(child.path)
      out.push({ kind: 'group', id, node: child, depth })
      if (!collapsed.value.has(id)) walk(child, depth + 1)
    }
  }
  walk(root.value, 0)
  return out
})
function toggle(id: string) {
  const next = new Set(collapsed.value)
  next.has(id) ? next.delete(id) : next.add(id)
  collapsed.value = next
}
</script>
<template>
  <div class="shared-member-tree">
    <div
      v-for="r in rows"
      :key="r.id"
      class="shared-tree-row"
      :style="{ paddingInlineStart: `${Math.min(8, r.depth) * 13 + 6}px` }"
    >
      <template v-if="r.kind === 'group'"
        ><button class="tree-folder" :aria-expanded="!collapsed.has(r.id)" @click="toggle(r.id)">
          <span>{{ collapsed.has(r.id) ? '›' : '⌄' }}</span
          ><strong>{{ r.node.name }}</strong>
        </button></template
      ><template v-else
        ><Icon
          :name="r.device.platform === 'unknown' ? 'devices' : r.device.platform"
          :size="20"
        /><strong>{{ r.device.name }}</strong
        ><span class="device-state share-status confirmed"
          ><span class="share-state-dot" />{{
            r.device.connection === 'confirmed' ? s.t('Online', '在线') : s.t('Confirmed', '已授权')
          }}</span
        ></template
      >
    </div>
  </div>
</template>
<style scoped>
.shared-member-tree {
  display: grid;
  gap: 2px;
}
.shared-tree-row {
  display: flex;
  gap: 9px;
  align-items: center;
  min-height: 36px;
  border-bottom: 1px solid color-mix(in srgb, currentColor 9%, transparent);
}
.shared-tree-row strong {
  font-size: 13px;
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.tree-folder {
  display: flex;
  align-items: center;
  gap: 9px;
  background: transparent;
  border: 0;
  color: inherit;
  padding: 4px 0;
  width: 100%;
  text-align: left;
}
.tree-folder span {
  width: 17px;
  flex: none;
}
.shared-tree-row .device-state {
  margin-inline-end: 4px;
  white-space: nowrap;
  font-size: 11px;
}
</style>
