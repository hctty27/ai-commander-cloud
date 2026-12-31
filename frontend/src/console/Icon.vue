<script setup lang="ts">
defineProps<{ name: string; size?: number }>()
</script>
<template>
  <svg
    :width="size || 18"
    :height="size || 18"
    class="aic-icon"
    :data-icon="name"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    stroke-width="1.8"
    stroke-linecap="round"
    stroke-linejoin="round"
    aria-hidden="true"
  >
    <template v-if="name === 'logo'">
      <path d="m4 7 5 5-5 5m8-1h8" stroke-width="2" />
      <path
        d="m17 2 1.4 4.1L22 7.5l-3.6 1.2L17 13l-1.4-4.3L12 7.5l3.6-1.4Z"
        fill="currentColor"
        stroke="none"
      />
    </template>
    <template v-else-if="name === 'devices'">
      <rect x="3" y="4" width="18" height="13" rx="2" />
      <path d="M12 17v4M8 21h8" />
    </template>
    <template v-else-if="name === 'spaces'">
      <rect x="3" y="3" width="7" height="7" rx="2" />
      <rect x="14" y="3" width="7" height="7" rx="2" />
      <rect x="3" y="14" width="7" height="7" rx="2" />
      <rect x="14" y="14" width="7" height="7" rx="2" />
    </template>
    <template v-else-if="name === 'clients'">
      <path d="m12 7-2-2a3.5 3.5 0 0 0-5 5l2 2m5 5 2 2a3.5 3.5 0 0 0 5-5l-2-2M9 15l6-6" />
    </template>
    <template v-else-if="name === 'usage'">
      <path d="M4 19V5M4 19h16M8 15v-4m4 4V7m4 8v-6m4 6V4" />
    </template>
    <template v-else-if="name === 'account'">
      <circle cx="12" cy="8" r="4" />
      <path d="M4 21v-2c0-4 4-6 8-6s8 2 8 6v2" />
    </template>
    <template v-else-if="name === 'folder'">
      <path d="M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z" />
    </template>
    <template v-else-if="name === 'search'">
      <circle cx="10.5" cy="10.5" r="6" />
      <path d="m15 15 5 5" />
    </template>
    <template v-else-if="name === 'plus'"><path d="M12 5v14M5 12h14" /></template>
    <template v-else-if="name === 'more'">
      <circle cx="5" cy="12" r="1.6" fill="currentColor" stroke="none" />
      <circle cx="12" cy="12" r="1.6" fill="currentColor" stroke="none" />
      <circle cx="19" cy="12" r="1.6" fill="currentColor" stroke="none" />
    </template>
    <template v-else-if="name === 'chevron'"><path d="m9 6 6 6-6 6" /></template>
    <template v-else-if="name === 'left'"><path d="m15 6-6 6 6 6" /></template>
    <template v-else-if="name === 'down'"><path d="m6 9 6 6 6-6" /></template>
    <template v-else-if="name === 'refresh'"><path d="M20 11a8 8 0 1 0-2 6M20 4v7h-7" /></template>
    <template v-else-if="name === 'update'">
      <path d="M12 17V4m-5 5 5-5 5 5M4 16v4h16v-4" />
    </template>
    <template v-else-if="name === 'check'"><path d="m5 12 4 4L19 6" /></template>
    <template v-else-if="name === 'close'"><path d="m6 6 12 12M18 6 6 18" /></template>
    <template v-else-if="name === 'copy'">
      <rect x="8" y="8" width="12" height="12" rx="2" />
      <path d="M16 5V4H4v12h1" />
    </template>
    <template v-else-if="name === 'sun'">
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2v3m0 14v3M2 12h3m14 0h3M5 5l2 2m10 10 2 2M19 5l-2 2M7 17l-2 2" />
    </template>
    <template v-else-if="name === 'moon'">
      <path d="M20 15A8 8 0 0 1 9 4a8.5 8.5 0 1 0 11 11z" />
    </template>
    <template v-else-if="name === 'logout'">
      <path d="M10 4H4v16h6m4-13 5 5-5 5M9 12h10" />
    </template>
    <template v-else-if="name === 'mail'">
      <rect x="3" y="5" width="18" height="14" rx="2" />
      <path d="m3 7 9 6 9-6" />
    </template>
    <template v-else-if="name === 'shield'">
      <path d="m12 3 8 3v6c0 5-5 8-8 9-3-1-8-4-8-9V6z" />
      <path d="m8 12 3 3 5-6" />
    </template>
    <template v-else-if="name === 'windows'">
      <path
        fill="currentColor"
        stroke="none"
        d="M3 3h8v8H3zm10 0h8v8h-8zM3 13h8v8H3zm10 0h8v8h-8z"
      />
    </template>
    <template v-else-if="name === 'linux'">
      <ellipse cx="12" cy="12" rx="6.8" ry="8.6" fill="#263445" stroke="none" />
      <ellipse cx="12" cy="14" rx="4.2" ry="5.3" fill="#fff" stroke="none" />
      <circle cx="10.8" cy="8" r="1" fill="#fff" stroke="none" />
      <circle cx="13.2" cy="8" r="1" fill="#fff" stroke="none" />
      <path d="m10 10 2 1 2-1-2-1zM7 19l4 1v-2H8zm6-1v2l4-1-1-1z" fill="#e8b23e" stroke="none" />
    </template>
    <template v-else-if="name === 'arrow'"><path d="M4 12h15m-6-6 6 6-6 6" /></template>
    <template v-else-if="name === 'link'">
      <path
        d="M10 14l4-4m-6 7-2 2a4 4 0 0 1-6-6l4-4a4 4 0 0 1 6 0m4-2 2-2a4 4 0 0 1 6 6l-4 4a4 4 0 0 1-6 0"
        transform="translate(1 0) scale(.9)"
      />
    </template>
    <template v-else-if="name === 'globe'">
      <circle cx="12" cy="12" r="9" />
      <path d="M3 12h18m-9-9c2.5 2.5 4 5.5 4 9s-1.5 6.5-4 9c-2.5-2.5-4-5.5-4-9s1.5-6.5 4-9Z" />
    </template>
    <template v-else-if="name === 'eye' || name === 'eye-off'">
      <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z" />
      <circle cx="12" cy="12" r="3" />
      <path v-if="name === 'eye-off'" d="m3 3 18 18" />
    </template>
    <template v-else-if="name === 'external'">
      <path d="M13 5h6v6m0-6-9 9M19 14v5H5V5h5" />
    </template>
    <template v-else-if="name === 'edit'">
      <path d="m14 5 5 5M4 20l1-5L16 4a2 2 0 0 1 3 0l1 1a2 2 0 0 1 0 3L9 19Z" />
    </template>
    <template v-else-if="name === 'trash'">
      <path d="M4 7h16M10 11v6m4-6v6M7 7l1 14h8l1-14M9 7V4h6v3" />
    </template>
    <template v-else-if="name === 'unlink'">
      <path
        d="m8 16-2 2a3.5 3.5 0 0 1-5-5l4-4m11-1 2-2a3.5 3.5 0 0 1 5 5l-4 4M12 5V2M5 12H2m10 7v3m7-10h3"
      />
    </template>
    <template v-else-if="name === 'disconnect'">
      <path d="M7 3v5m10-5v5M5 8h14v3a7 7 0 0 1-7 7v3M12 18a7 7 0 0 1-7-7V8" />
      <path d="m4 4 16 16" />
    </template>
    <template v-else-if="name === 'lock'">
      <rect x="5" y="10" width="14" height="11" rx="2" />
      <path d="M8 10V7a4 4 0 1 1 8 0v3" />
    </template>
    <template v-else>
      <circle cx="12" cy="12" r="8" />
      <path d="M12 8v5m0 3h.01" />
    </template>
  </svg>
</template>
