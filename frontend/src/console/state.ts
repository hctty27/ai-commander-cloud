import { computed, onMounted, onUnmounted, reactive, ref, shallowRef, watch } from 'vue'
import type { Snapshot, Page, Device, Space, Client, T } from './types'
import { useSession, UiError, StaleSession } from './session'
import { initialLocale, LOCALE_KEY, translate } from './i18n'
import { readTheme, applyTheme } from '../theme'
import {
  readDeviceGroups,
  emptyGroups,
  validGroupReceipt,
  groupPath,
  groupLabel,
  type GroupAction
} from '../device-groups'
import { readAuthorizedClientPage, type AuthorizedClient } from '../authorized-clients-contract'
import { installerCommands } from '../installer-commands'
import { readVerification, FULL_ROOT, FULL_ACCOUNT, type Verified } from '../pairing-contract'
import { canonicalOpaque } from '../account-http'
import { parseReleaseTag, compareReleaseTags } from './releases'
import {
  uuid,
  validId,
  versionOffer,
  platform,
  emptySnapshot as empty,
  repository,
  legacyCommands,
  readUsage,
  clientView,
  isSpace
} from './contracts'

export const nav = [
  ['devices', 'Devices', '设备'],
  ['spaces', 'Shared spaces', '共享空间'],
  ['clients', 'Clients', '客户端'],
  ['usage', 'Usage', '用量'],
  ['account', 'Account', '账户']
] as const

export function useConsole() {
  const locale = ref(initialLocale()),
    theme = ref(readTheme()),
    systemDark = ref(matchMedia('(prefers-color-scheme: dark)').matches),
    t: T = (en, zh) => (locale.value === 'zh-CN' ? zh : en)
  const tr = (key: string, v: Record<string, unknown> = {}) => translate(locale.value, key, v)
  document.documentElement.lang = locale.value
  watch(locale, (v) => {
    document.documentElement.lang = v
    try {
      localStorage.setItem(LOCALE_KEY, v)
    } catch {}
  })
  watch(theme, (v) => applyTheme(v, true), { immediate: true })
  const page = ref<Page>('devices'),
    data = ref<Snapshot>(empty()),
    group = ref('all'),
    search = ref(''),
    status = ref('all'),
    p = ref(1),
    perPage = 24,
    selectedSpace = ref(''),
    clientTab = ref<'authorized' | 'connect'>('authorized')
  const refreshing = ref(false),
    busy = reactive(new Set<string>()),
    dialog = shallowRef<any>(null),
    notice = ref<{ text: string; kind: 'ok' | 'error' } | null>(null)
  const noticeQueue: { text: string; kind: 'ok' | 'error' }[] = []
  const loadState = reactive({
    devices: 'loading',
    groups: 'loading',
    spaces: 'loading',
    clients: 'loading',
    usage: 'loading'
  })
  const rawDevices = shallowRef<any[]>([]),
    groupRows = shallowRef(emptyGroups()),
    clientRows = shallowRef<AuthorizedClient[]>([]),
    clientNavigation = ref<{ previous: string | null; next: string | null }>({
      previous: null,
      next: null
    })
  const currentSpaceDetails = ref<{
      id: string
      members: Space['members']
      devices: Space['devices']
      available: boolean
      ownerManagedSharing: boolean
      ownerManagedAvailable?: boolean
    } | null>(null),
    spaceHint = ref(false)
  const localUpdates = reactive(
    new Map<
      string,
      {
        version: string
        offerId: string
        phase: 'updating' | 'unknown' | 'busy' | 'rejected' | 'success'
        accepted?: boolean
        deadline: number
      }
    >()
  )
  const spaceRows = shallowRef<{ id: string; name: string; role: 'owner' | 'member' }[]>([])
  let deviceRevision = 0,
    groupRevision = 0,
    spaceRevision = 0,
    clientRevision = 0,
    usageRevision = 0,
    noteTimer: number | undefined,
    pollTimer: number | undefined,
    spaceTimer: number | undefined,
    devicesLoading = false,
    spaceLoading = false,
    usageLoading = false
  const session = useSession(invalidate, enter)
  const capability = computed(() => session.capabilities.value)
  const spaceReady = computed(() => currentSpaceDetails.value?.id === selectedSpace.value)
  const availableNav = computed(() =>
    nav.filter(
      ([id]) =>
        id === 'devices' ||
        id === 'clients' ||
        (id === 'spaces' && capability.value.sharedSpaces) ||
        (id === 'usage' && capability.value.monthlyUsage) ||
        (id === 'account' && capability.value.identity)
    )
  )
  const grouping = computed(() => capability.value.deviceGroups && loadState.groups === 'ready')
  const treeEnabled = computed(() => grouping.value && groupRows.value.tree_enabled === true)
  const effectiveDark = computed(
    () => theme.value === 'dark' || (theme.value === 'system' && systemDark.value)
  )
  const commands = computed(() =>
    installerCommands(
      legacyCommands,
      location.origin,
      locale.value,
      capability.value.localizedInstallers
    )
  )
  const signedIn = computed(() => session.signedIn.value)
  const ready = computed(() => session.ready.value)
  const filtered = computed(() =>
    data.value.devices.filter(
      (d) =>
        (group.value === 'all' ||
          (group.value === 'none'
            ? d.group === null
            : d.group === group.value ||
              (treeEnabled.value &&
                d.group !== null &&
                groupPath(data.value.groups, d.group).some((g) => g.id === group.value)))) &&
        (status.value === 'all' || d.status === status.value) &&
        (search.value.trim() === '' ||
          [
            d.name,
            d.platform,
            d.version,
            treeEnabled.value && d.group ? groupLabel(data.value.groups, d.group) : ''
          ]
            .join(' ')
            .toLowerCase()
            .includes(search.value.trim().toLowerCase()))
    )
  )
  const totalPages = computed(() => Math.max(1, Math.ceil(filtered.value.length / perPage))),
    rows = computed(() => filtered.value.slice((p.value - 1) * perPage, p.value * perPage)),
    online = computed(() => data.value.devices.filter((d) => d.status === 'online').length)
  const space = computed(() => data.value.spaces.find((x) => x.id === selectedSpace.value))
  const accountIdentity = computed(() => capability.value.identity)
  watch(
    [page, locale, signedIn],
    () => {
      if (!signedIn.value) {
        document.title = 'AI Commander'
        return
      }
      const label = nav.find(([id]) => id === page.value)
      document.title = label ? `${t(label[1], label[2])} · AI Commander` : 'AI Commander'
    },
    { immediate: true }
  )
  watch([group, search, status], () => (p.value = 1))
  watch(totalPages, (n) => {
    if (p.value > n) p.value = n
  })
  watch(selectedSpace, () => {
    if (
      page.value === 'spaces' &&
      signedIn.value &&
      spaceRows.value.some((x) => x.id === selectedSpace.value)
    ) {
      currentSpaceDetails.value = null
      syncSpaces()
      void refreshSpaceDetails()
    }
  })
  function exposeNotice(next: { text: string; kind: 'ok' | 'error' } | null) {
    clearTimeout(noteTimer)
    notice.value = next
    if (next) noteTimer = window.setTimeout(dismissNotice, next.kind === 'error' ? 7000 : 4200)
  }
  function dismissNotice() {
    exposeNotice(noticeQueue.shift() ?? null)
  }
  function clearNotices() {
    noticeQueue.length = 0
    exposeNotice(null)
  }
  function toast(text: string, kind: 'ok' | 'error' = 'ok') {
    if (!text) return text
    const next = { text, kind }
    const same = (item: typeof next) => item.text === text && item.kind === kind
    if (notice.value && same(notice.value)) return text
    if (noticeQueue.some(same)) return text
    if (!notice.value || (kind === 'error' && notice.value.kind === 'ok')) {
      exposeNotice(next)
      return text
    }
    // Keep an error visible despite unrelated success feedback. Errors go first.
    if (kind === 'error') {
      const i = noticeQueue.findIndex((item) => item.kind === 'ok')
      noticeQueue.splice(i < 0 ? noticeQueue.length : i, 0, next)
    } else noticeQueue.push(next)
    // Bound bursts caused by concurrent actions or network interruptions.
    if (noticeQueue.length > 4) noticeQueue.pop()
    return text
  }
  function report(key: string, error = false, v: Record<string, unknown> = {}) {
    return toast(tr(key, v), error ? 'error' : 'ok')
  }
  function clearNotice(text: string) {
    for (let i = noticeQueue.length - 1; i >= 0; i--) {
      if (noticeQueue[i].text === text) noticeQueue.splice(i, 1)
    }
    if (notice.value?.text === text) dismissNotice()
  }
  function clearReport(key: string) {
    clearNotice(tr(key))
  }
  function showError(error: unknown) {
    if (error instanceof StaleSession) return ''
    return report(
      error instanceof UiError ? error.key : 'Request failed. Please try again.',
      true,
      error instanceof UiError ? error.values : {}
    )
  }
  function invalidate() {
    deviceRevision++
    groupRevision++
    spaceRevision++
    clientRevision++
    usageRevision++
    clearInterval(pollTimer)
    clearInterval(spaceTimer)
    clearTimeout(noteTimer)
    devicesLoading = false
    spaceLoading = false
    usageLoading = false
    refreshing.value = false
    rawDevices.value = []
    groupRows.value = emptyGroups()
    clientRows.value = []
    clientNavigation.value = { previous: null, next: null }
    currentSpaceDetails.value = null
    spaceRows.value = []
    spaceHint.value = false
    localUpdates.clear()
    busy.clear()
    dialog.value = null
    clearNotices()
    data.value = empty()
    group.value = 'all'
    search.value = ''
    status.value = 'all'
    p.value = 1
    selectedSpace.value = ''
    clientTab.value = 'authorized'
    Object.assign(loadState, {
      devices: 'loading',
      groups: 'loading',
      spaces: 'loading',
      clients: 'loading',
      usage: 'loading'
    })
  }
  function normalizeDevices() {
    const memberships = new Map(groupRows.value.memberships.map((m) => [m.device_id, m.group_id])),
      seen = new Set<string>(),
      next: Device[] = []
    for (const d of rawDevices.value) {
      if (
        !d ||
        !validId(d.id) ||
        typeof d.device_name !== 'string' ||
        seen.has(d.id) ||
        !['online', 'offline'].includes(d.status)
      )
        continue
      seen.add(d.id)
      const tag = d.status === 'online' ? parseReleaseTag(d.release_version) : null
      const row: Device = {
        id: d.id,
        name: d.device_name,
        platform: platform(d.platform),
        group: memberships.get(d.id) || null,
        status: d.status,
        reconnecting: d.status === 'offline' && d.reconnecting === true,
        version: tag ? d.release_version : '—',
        updateStatusAvailable: d.update_status_available !== false,
        alias: typeof d.device_alias === 'string' ? d.device_alias : undefined
      }
      if (tag) row.versionLabel = tag.channel
      if (
        d.status === 'online' &&
        row.updateStatusAvailable &&
        uuid(d.update?.id) &&
        versionOffer(d.update?.version)
      ) {
        row.update = d.update.version
        row.offerId = d.update.id
      }
      const manual = parseReleaseTag(d.manual_update_version)
      if (
        tag &&
        manual &&
        tag.channel === 'Stable' &&
        manual.channel === 'Stable' &&
        !row.update &&
        row.platform !== 'unknown' &&
        compareReleaseTags(tag, manual) < 0
      )
        row.manualVersion = d.manual_update_version
      if (tag?.channel === 'Preview') {
        const published = parseReleaseTag('v0.1.0-preview.1')
        if (published && compareReleaseTags(tag, published) < 0) {
          row.manualVersion = 'v0.1.0-preview.1'
          row.manualHref = 'https://github.com/' + repository + '/releases/tag/v0.1.0-preview.1'
        }
      }
      const progress = d.update_progress
      let pending = localUpdates.get(d.id)
      if (pending?.phase === 'success' && Date.now() > pending.deadline) {
        localUpdates.delete(d.id)
        pending = undefined
      }
      if (
        progress &&
        uuid(progress.id) &&
        versionOffer(progress.version) &&
        ['updating', 'success', 'busy', 'unknown', 'rejected'].includes(progress.phase) &&
        (!pending || (progress.id === pending.offerId && progress.version === pending.version))
      ) {
        row.progress = progress.phase
        localUpdates.delete(d.id)
      } else if (pending) {
        if (
          pending.phase === 'updating' &&
          pending.accepted &&
          row.status === 'online' &&
          row.version === pending.version
        ) {
          pending.phase = 'success'
          pending.deadline = Date.now() + 5000
        } else if (Date.now() > pending.deadline && pending.phase === 'updating')
          pending.phase = 'unknown'
        row.progress = pending.phase
      }
      next.push(row)
    }
    for (const id of localUpdates.keys()) if (!seen.has(id)) localUpdates.delete(id)
    data.value.devices = next
    data.value.groups = groupRows.value.groups
    if (dialog.value?.device) {
      const current = next.find((d) => d.id === dialog.value.device.id)
      if (
        !current ||
        (dialog.value.kind === 'update' &&
          (current.status !== 'online' ||
            current.offerId !== dialog.value.device.offerId ||
            current.update !== dialog.value.device.update))
      )
        close()
    }
    if (
      group.value !== 'all' &&
      group.value !== 'none' &&
      !data.value.groups.some((g) => g.id === group.value)
    )
      group.value = 'all'
    syncSpaces()
  }
  async function refreshDevices(signal?: AbortSignal, e = session.epoch.value, force = false) {
    if (devicesLoading && !force) return
    const rev = ++deviceRevision
    devicesLoading = true
    try {
      const rows = await session.request('/devices', 'GET', undefined, signal, e)
      session.ensure(e)
      if (rev !== deviceRevision) return
      if (!Array.isArray(rows)) throw new UiError('Unexpected response')
      rawDevices.value = rows
      loadState.devices = 'ready'
      normalizeDevices()
    } catch (err) {
      if (e === session.epoch.value && rev === deviceRevision) {
        const newlyFailed = loadState.devices !== 'error'
        loadState.devices = 'error'
        if (force || (newlyFailed && !rawDevices.value.length)) throw err
        if (newlyFailed) showError(err)
      } else if (err instanceof StaleSession) throw err
    } finally {
      if (rev === deviceRevision) devicesLoading = false
    }
  }
  async function refreshGroups(signal?: AbortSignal, e = session.epoch.value) {
    if (!capability.value.deviceGroups) return
    const rev = ++groupRevision
    try {
      const r = readDeviceGroups(
        await session.request('/device-groups', 'GET', undefined, signal, e)
      )
      session.ensure(e)
      if (rev !== groupRevision) return
      groupRows.value = r
      loadState.groups = 'ready'
      normalizeDevices()
    } catch (err) {
      if (e === session.epoch.value && rev === groupRevision) {
        if (loadState.groups !== 'error') showError(err)
        loadState.groups = 'error'
      }
    }
  }
  async function refresh(signal?: AbortSignal, e = session.epoch.value) {
    await Promise.all([refreshDevices(signal, e, true), refreshGroups(signal, e)])
  }
  async function manualRefresh() {
    if (refreshing.value) return
    const e = session.epoch.value
    refreshing.value = true
    try {
      await refresh(undefined, e)
    } catch (err) {
      showError(err)
    } finally {
      if (e === session.epoch.value) refreshing.value = false
    }
  }
  function syncSpaces() {
    data.value.spaces = spaceRows.value.map((s) => ({
      id: s.id,
      name: s.name,
      role: s.role,
      members: currentSpaceDetails.value?.id === s.id ? currentSpaceDetails.value.members : [],
      devices:
        currentSpaceDetails.value?.id === s.id
          ? currentSpaceDetails.value.devices.map((d) => ({
              ...d,
              name:
                s.role === 'owner'
                  ? data.value.devices.find((x) => x.id === d.id)?.name || d.name
                  : d.name
            }))
          : [],
      available:
        currentSpaceDetails.value?.id === s.id ? currentSpaceDetails.value.available : false,
      ownerManagedSharing:
        currentSpaceDetails.value?.id === s.id && currentSpaceDetails.value.ownerManagedSharing,
      ownerManagedAvailable:
        currentSpaceDetails.value?.id === s.id
          ? currentSpaceDetails.value.ownerManagedAvailable
          : undefined
    }))
  }
  function spacePath(id: string) {
    if (!uuid(id)) throw new UiError('Unexpected response')
    return '/account/shared-spaces/' + encodeURIComponent(id)
  }
  function requestPath(id: string) {
    if (!uuid(id)) throw new UiError('Unexpected response')
    return '/shared-spaces/' + encodeURIComponent(id) + '/device-requests'
  }
  async function refreshSpaces() {
    if (!capability.value.sharedSpaces || page.value !== 'spaces') return
    const e = session.epoch.value,
      rev = ++spaceRevision
    spaceLoading = true
    try {
      const result = await session.request('/account/shared-spaces')
      session.ensure(e)
      if (rev !== spaceRevision || page.value !== 'spaces') return
      if (!Array.isArray(result?.spaces) || !result.spaces.every(isSpace))
        throw new UiError('Unexpected response')
      spaceRows.value = result.spaces
      spaceHint.value = result.device_sharing_available === true
      if (!spaceRows.value.some((s) => s.id === selectedSpace.value)) {
        currentSpaceDetails.value = null
        selectedSpace.value = spaceRows.value[0]?.id || ''
      }
      syncSpaces()
      loadState.spaces = 'ready'
      await readSpaceDetails(selectedSpace.value, e, rev)
    } catch (err) {
      if (e === session.epoch.value && rev === spaceRevision) {
        currentSpaceDetails.value = null
        syncSpaces()
        if (loadState.spaces !== 'error') showError(err)
        loadState.spaces = 'error'
      }
    } finally {
      if (rev === spaceRevision) spaceLoading = false
    }
  }
  async function readSpaceDetails(id: string, e: number, rev: number) {
    const current = spaceRows.value.find((s) => s.id === id)
    if (!current) return
    let members: Space['members'] = [],
      devices: Space['devices'] = [],
      available = false,
      ownerManagedSharing = false,
      ownerManagedAvailable: boolean | undefined = undefined
    if (current.role === 'owner') {
      const [m, pending] = await Promise.all([
        session.request(spacePath(id) + '/members'),
        session.request(requestPath(id))
      ])
      session.ensure(e)
      if (rev !== spaceRevision || id !== selectedSpace.value) return
      if (!Array.isArray(m?.members) || !Array.isArray(pending?.requests))
        throw new UiError('Unexpected response')
      members = m.members
        .filter(
          (v: any) => v && uuid(v.account_id) && (typeof v.email === 'string' || v.email === null)
        )
        .map((v: any) => ({ id: v.account_id, email: v.email || tr('Unknown member') }))
      available = pending.device_sharing_available === true
      ownerManagedAvailable =
        typeof pending.owner_managed_sharing_available === 'boolean'
          ? pending.owner_managed_sharing_available
          : undefined
      ownerManagedSharing =
        !!pending.agent_sharing_modes &&
        typeof pending.agent_sharing_modes === 'object' &&
        !Array.isArray(pending.agent_sharing_modes)
      devices = pending.requests
        .filter(
          (v: any) =>
            v &&
            uuid(v.device_id) &&
            uuid(v.share_epoch) &&
            ['pending_local_consent', 'approved'].includes(v.state)
        )
        .map((v: any) => {
          const known = data.value.devices.find((d) => d.id === v.device_id)
          return {
            id: v.device_id,
            name: known?.name || tr('Device unavailable'),
            platform: known?.platform || 'unknown',
            state: v.state === 'approved' ? 'approved' : 'pending',
            epoch: v.share_epoch,
            sharingMode: ownerManagedSharing
              ? ['owner_managed', 'upgrade_required'].includes(
                  pending.agent_sharing_modes[v.device_id]
                )
                ? pending.agent_sharing_modes[v.device_id]
                : 'unknown'
              : 'legacy'
          }
        })
    } else {
      const out = await session.request('/shared-spaces/' + encodeURIComponent(id) + '/devices')
      session.ensure(e)
      if (rev !== spaceRevision || id !== selectedSpace.value) return
      if (!Array.isArray(out?.devices)) throw new UiError('Unexpected response')
      available = out.device_sharing_available === true
      devices = available
        ? out.devices
            .filter(
              (v: any) =>
                v &&
                uuid(v.device_id) &&
                typeof v.device_name === 'string' &&
                v.state === 'approved' &&
                ['confirmed', 'unknown'].includes(v.connection)
            )
            .map((v: any) => ({
              id: v.device_id,
              name: v.device_name,
              platform: platform(v.platform),
              state: 'approved',
              connection: v.connection,
              groupPath:
                Array.isArray(v.group_path) &&
                v.group_path.every((p: unknown) => typeof p === 'string')
                  ? v.group_path
                  : undefined
            }))
        : []
    }
    if (rev === spaceRevision && selectedSpace.value === id && page.value === 'spaces') {
      currentSpaceDetails.value = {
        id,
        members,
        devices,
        available,
        ownerManagedSharing,
        ownerManagedAvailable
      }
      syncSpaces()
      loadState.spaces = 'ready'
    }
  }
  async function refreshSpaceDetails() {
    if (!capability.value.sharedSpaces || !selectedSpace.value || page.value !== 'spaces') return
    const e = session.epoch.value,
      rev = ++spaceRevision,
      id = selectedSpace.value
    spaceLoading = true
    try {
      await readSpaceDetails(id, e, rev)
    } catch (err) {
      if (e === session.epoch.value && rev === spaceRevision) {
        currentSpaceDetails.value = null
        syncSpaces()
        if (loadState.spaces !== 'error') showError(err)
        loadState.spaces = 'error'
        void refreshSpaces()
      }
    } finally {
      if (rev === spaceRevision) spaceLoading = false
    }
  }
  async function refreshClients(query: Record<string, string> = {}) {
    if (!capability.value.authorizedClients) return
    const e = session.epoch.value,
      rev = ++clientRevision,
      c = new AbortController(),
      timer = setTimeout(() => c.abort(), 12000)
    loadState.clients = 'loading'
    try {
      const qs = new URLSearchParams(query).toString(),
        result = readAuthorizedClientPage(
          await session.request(
            '/account/clients' + (qs ? '?' + qs : ''),
            'GET',
            undefined,
            c.signal,
            e
          )
        )
      session.ensure(e)
      if (rev !== clientRevision) return
      clientRows.value = result.rows
      clientNavigation.value = { previous: result.previous, next: result.next }
      data.value.clients = result.rows.map(clientView)
      loadState.clients = 'ready'
    } catch (err) {
      if (e === session.epoch.value && rev === clientRevision) {
        showError(err)
        loadState.clients = 'error'
        clientRows.value = []
        data.value.clients = []
        clientNavigation.value = { previous: null, next: null }
      }
    } finally {
      clearTimeout(timer)
    }
  }
  async function pageClient(direction: 'previous' | 'next') {
    const cursor = clientNavigation.value[direction]
    if (cursor)
      await refreshClients({
        [direction === 'previous' ? 'before_client' : 'after_client']: cursor
      })
  }
  async function pageFamily(client: Client, direction: 'previous' | 'next') {
    const cursor = client[direction],
      key = 'family-page:' + client.id
    if (!cursor || busy.has(key)) return
    busy.add(key)
    const e = session.epoch.value,
      rev = clientRevision,
      c = new AbortController(),
      timeout = setTimeout(() => c.abort(), 12000)
    try {
      const result = readAuthorizedClientPage(
        await session.request(
          '/account/clients?' +
            new URLSearchParams({
              client: client.id,
              [direction === 'previous' ? 'before_family' : 'after_family']: cursor
            }),
          'GET',
          undefined,
          c.signal,
          e
        )
      )
      session.ensure(e)
      if (rev !== clientRevision) return
      if (result.rows.length !== 1 || result.rows[0].client_id !== client.id) {
        await refreshClients()
        return
      }
      clientRows.value = clientRows.value.map((row) =>
        row.client_id === client.id ? result.rows[0] : row
      )
      data.value.clients = clientRows.value.map(clientView)
    } catch (err) {
      showError(err)
    } finally {
      clearTimeout(timeout)
      if (e === session.epoch.value) busy.delete(key)
    }
  }
  async function refreshUsage() {
    if (!capability.value.monthlyUsage || usageLoading) return
    const e = session.epoch.value,
      rev = ++usageRevision
    usageLoading = true
    try {
      const result = readUsage(await session.request('/account/usage'))
      session.ensure(e)
      if (rev !== usageRevision) return
      if (!result) throw new UiError('Unexpected response')
      data.value.usage = result
      loadState.usage = 'ready'
    } catch (err) {
      if (e === session.epoch.value && rev === usageRevision) {
        if (loadState.usage !== 'error') showError(err)
        loadState.usage = 'error'
      }
    } finally {
      if (rev === usageRevision) usageLoading = false
    }
  }
  function open(kind: string, target: any = {}) {
    dialog.value = { kind, ...target }
  }
  function close() {
    dialog.value = null
    if (location.hash === '#pair')
      history.replaceState(null, '', location.pathname + location.search + '#devices')
  }
  function go(next: Page) {
    if (!availableNav.value.some(([id]) => id === next)) next = 'devices'
    clearNotices()
    dialog.value = null
    page.value = next
    location.hash = next
    window.scrollTo({ top: 0 })
    activate()
  }
  function activate() {
    clearInterval(spaceTimer)
    if (page.value === 'spaces') {
      void refreshSpaces()
      spaceTimer = window.setInterval(() => {
        if (!document.hidden && !spaceLoading && !dialog.value) void refreshSpaceDetails()
      }, 6000)
    } else {
      ++spaceRevision
      spaceLoading = false
      currentSpaceDetails.value = null
      syncSpaces()
      if (page.value === 'clients' && capability.value.authorizedClients) void refreshClients()
      if (page.value === 'usage' || page.value === 'account') void refreshUsage()
    }
  }
  function hash() {
    if (!signedIn.value) return
    const h = location.hash.slice(1)
    if (h === 'pair') {
      page.value = 'devices'
      open('pair')
      return
    }
    const target = availableNav.value.some(([id]) => id === h) ? (h as Page) : 'devices'
    if (page.value !== target) {
      dialog.value = null
      page.value = target
      activate()
    } else if (h !== 'pair' && dialog.value?.kind === 'pair') dialog.value = null
  }
  async function enter(signal: AbortSignal, e: number) {
    await refresh(signal, e)
    session.ensure(e)
    const identity = capability.value.identity
    if (identity)
      data.value.account = {
        email: identity.email || '',
        provider: identity.provider,
        googleLink: identity.googleLink,
        verified: true
      }
    data.value.signedIn = true
    clientTab.value = capability.value.authorizedClients ? 'authorized' : 'connect'
    clearInterval(pollTimer)
    pollTimer = window.setInterval(() => {
      if (document.hidden) return
      void session.checkSession()
      refreshDevices(undefined, e).catch(showError)
      if (page.value === 'devices') void refreshGroups(undefined, e)
      if (page.value === 'usage' || page.value === 'account') void refreshUsage()
    }, 5000)
  }
  async function copy(value: string, kind: 'url' | 'prompt' | 'command' = 'url') {
    const key =
      kind === 'prompt'
        ? 'Copy the setup prompt manually'
        : kind === 'command'
          ? 'Copy the command from the field'
          : 'Copy the URL from the field'
    try {
      await navigator.clipboard.writeText(value)
      clearReport(key)
      return true
    } catch {
      report(key, true)
      return false
    }
  }
  function askDevice(kind: string, d: Device) {
    if (data.value.devices.some((x) => x.id === d.id)) open(kind, { device: d })
  }
  async function verifyPair(code: string): Promise<Verified> {
    const response = await session.request('/device/verify', 'POST', { user_code: code })
    let verified: Verified
    try {
      verified = readVerification(response)
    } catch {
      throw new UiError('Unexpected response')
    }
    if (verified.user_code !== code) throw new UiError('Unexpected response')
    return verified
  }
  async function approvePair(value: Verified) {
    const e = session.epoch.value,
      access = value.requested_access
    if (access !== undefined && access !== FULL_ROOT && access !== FULL_ACCOUNT)
      throw new UiError('Unexpected response')
    const body: Record<string, unknown> = { user_code: value.user_code }
    if (access === FULL_ROOT) body.requested_access = FULL_ROOT
    const result = await session.request('/device/approve', 'POST', body, undefined, e)
    if (result?.approved !== true || result.requested_access !== access)
      throw new UiError('Unexpected response')
    report('Authorized. Waiting for the device to connect.')
    void refresh(undefined, e).catch(showError)
  }
  async function action(
    kind: string,
    payload: any = {},
    key = kind,
    success?: string,
    onError?: (text: string) => void
  ) {
    if (busy.has(key)) return null
    const e = session.epoch.value
    busy.add(key)
    try {
      let out: any = {}
      const id = payload.id,
        device = data.value.devices.find((d) => d.id === id),
        c = clientRows.value.find((x) => x.client_id === id)
      switch (kind) {
        case 'update': {
          if (
            !device ||
            device.status !== 'online' ||
            !device.offerId ||
            device.offerId !== payload.offerId ||
            device.update !== payload.version
          )
            throw new UiError('Update unavailable. Refresh the device list.')
          const offerId = device.offerId,
            version = device.update!
          localUpdates.set(id, {
            version,
            offerId,
            phase: 'updating',
            deadline: Date.now() + 120000
          })
          normalizeDevices()
          const controller = new AbortController(),
            timeout = setTimeout(() => controller.abort(), 30000)
          try {
            const r = await session.request(
              '/device/update',
              'POST',
              { device_id: id, offer_id: offerId, background: true },
              controller.signal,
              e
            )
            if (r?.status !== 'requested' || r.version !== version)
              throw new UiError('Unexpected response')
            const pending = localUpdates.get(id)
            if (pending && pending.offerId === offerId) pending.accepted = true
          } catch (err) {
            session.ensure(e)
            const u = localUpdates.get(id)
            if (u?.offerId === offerId) {
              u.phase =
                err instanceof UiError && err.values?.status === 409
                  ? 'busy'
                  : err instanceof UiError && err.values?.status === 404
                    ? 'rejected'
                    : 'unknown'
              normalizeDevices()
            }
            if (!(err instanceof UiError) || !err.values?.status)
              throw new UiError('Update status unknown. Check the device before retrying.')
            throw err
          } finally {
            clearTimeout(timeout)
            void refreshDevices(undefined, e, true).catch(showError)
          }
          break
        }
        case 'rename':
          if (!device) throw new UiError('Unexpected response')
          out = await session.request('/device/rename', 'POST', {
            device_id: id,
            alias: payload.name?.trim() || null
          })
          if (out?.renamed !== true || out.device_id !== id)
            throw new UiError('Unexpected response')
          await refresh(undefined, e)
          break
        case 'disconnect':
        case 'revoke':
          if (!device) throw new UiError('Unexpected response')
          out = await session.request('/device/' + kind, 'POST', { device_id: id })
          if (kind === 'disconnect' && out?.isError) throw new UiError('Device rejected disconnect')
          await refresh(undefined, e)
          break
        case 'new-group':
        case 'rename-group':
        case 'delete-group':
        case 'move-group':
        case 'move': {
          if (!grouping.value) throw new UiError('Group refresh unavailable')
          const action: GroupAction =
            kind === 'new-group'
              ? 'create'
              : kind === 'rename-group'
                ? 'rename'
                : kind === 'delete-group'
                  ? 'delete'
                  : kind === 'move-group'
                    ? 'move'
                    : 'assign'
          const body: Record<string, unknown> =
            action === 'create'
              ? {
                  name: payload.name,
                  ...(treeEnabled.value && payload.group ? { parent_id: payload.group } : {})
                }
              : action === 'rename'
                ? { group_id: id, name: payload.name }
                : action === 'delete'
                  ? { group_id: id }
                  : action === 'move'
                    ? { group_id: id, parent_id: payload.group || null }
                    : { device_id: id, group_id: payload.group || null }
          if (action === 'assign' && !device) throw new UiError('Unexpected response')
          out = await session.request('/device-groups/' + action, 'POST', body)
          if (!validGroupReceipt(action, body, out)) throw new UiError('Unexpected response')
          await refresh(undefined, e)
          break
        }
        case 'create-space':
        case 'join-space': {
          if (!capability.value.sharedSpaces) throw new UiError('Unexpected response')
          out = await session.request(
            '/account/shared-spaces' + (kind === 'join-space' ? '/accept' : ''),
            'POST',
            kind === 'join-space' ? { token: payload.code } : { name: payload.name }
          )
          if (!uuid(out?.id)) throw new UiError('Unexpected response')
          selectedSpace.value = out.id
          await refreshSpaces()
          break
        }
        case 'rename-space': {
          if (
            !capability.value.sharedSpaces ||
            spaceRows.value.find((s) => s.id === id)?.role !== 'owner'
          )
            throw new UiError('Unexpected response')
          out = await session.request(spacePath(id) + '/rename', 'POST', { name: payload.name })
          if (out?.renamed !== true || out.id !== id || typeof out.name !== 'string')
            throw new UiError('Unexpected response')
          await refreshSpaces()
          break
        }
        case 'delete-space': {
          if (
            !capability.value.sharedSpaces ||
            spaceRows.value.find((s) => s.id === id)?.role !== 'owner'
          )
            throw new UiError('Unexpected response')
          out = await session.request(spacePath(id) + '/delete', 'POST', {})
          if (out?.deleted !== true || out.id !== id) throw new UiError('Unexpected response')
          if (selectedSpace.value === id) {
            selectedSpace.value = ''
            currentSpaceDetails.value = null
          }
          await refreshSpaces()
          break
        }
        case 'invite':
          if (
            !capability.value.sharedSpaces ||
            spaceRows.value.find((s) => s.id === id)?.role !== 'owner'
          )
            throw new UiError('Unexpected response')
          out = await session.request(spacePath(id) + '/invite', 'POST', {
            email: payload.email,
            send_email: payload.send_email === true,
            locale: locale.value
          })
          if (!canonicalOpaque(out?.token)) throw new UiError('Unexpected response')
          out = { code: out.token, sent: out.sent === true }
          break
        case 'share-device':
          if (currentSpaceDetails.value?.ownerManagedAvailable === false)
            throw new UiError('New sharing is temporarily unavailable during the Cloud upgrade.')
          if (
            !currentSpaceDetails.value?.available ||
            currentSpaceDetails.value.id !== id ||
            spaceRows.value.find((s) => s.id === id)?.role !== 'owner' ||
            !data.value.devices.some((d) => d.id === payload.device)
          )
            throw new UiError('Unexpected response')
          out = await session.request(requestPath(id), 'POST', { device_id: payload.device })
          await refreshSpaceDetails()
          break
        case 'cancel-share':
        case 'revoke-share':
          if (
            spaceRows.value.find((s) => s.id === id)?.role !== 'owner' ||
            !uuid(payload.epoch) ||
            !currentSpaceDetails.value?.devices.some(
              (d) => d.id === payload.device && d.epoch === payload.epoch
            )
          )
            throw new UiError('Unexpected response')
          out = await session.request(requestPath(id) + '/cancel', 'POST', {
            device_id: payload.device,
            share_epoch: payload.epoch
          })
          if (out?.cancelled !== true) throw new UiError('Unexpected response')
          await refreshSpaceDetails()
          break
        case 'remove-member':
        case 'leave-space':
          if (
            !capability.value.sharedSpaces ||
            spaceRows.value.find((s) => s.id === id)?.role !==
              (kind === 'remove-member' ? 'owner' : 'member')
          )
            throw new UiError('Unexpected response')
          out = await session.request(
            spacePath(id) + (kind === 'remove-member' ? '/remove' : '/leave'),
            'POST',
            kind === 'remove-member' ? { account_id: payload.member } : {}
          )
          await refreshSpaces()
          break
        case 'revoke-client': {
          const family = c?.grant_families.find(
            (f) => f.id === payload.family && f.expires_at === payload.expected
          )
          if (!family || !capability.value.authorizedClients)
            throw new UiError('Authorization changed. Refresh and try again.')
          // Never fall back to the older all-client endpoint, even during an
          // adjacent-version rolling update. A 404 cannot broaden authorization.
          out = await session.request('/account/clients/revoke-family', 'POST', {
            client_id: id,
            family_id: family.id,
            expected_expires_at: family.expires_at
          })
          if (out?.revoked !== true) throw new UiError('Unexpected response')
          await refreshClients()
          break
        }
        case 'client-alias': {
          const family = c?.grant_families.find(
            (f) => f.id === payload.family && f.expires_at === payload.expected
          )
          if (!family || family.alias === undefined || !capability.value.authorizedClients)
            throw new UiError('Authorization changed. Refresh and try again.')
          out = await session.request('/account/clients/alias', 'POST', {
            client_id: id,
            family_id: family.id,
            expected_expires_at: family.expires_at,
            alias: payload.name?.trim() || null
          })
          if (out?.renamed !== true) throw new UiError('Unexpected response')
          await refreshClients()
          break
        }
        case 'extend': {
          const family = c?.grant_families.find(
            (f) => f.id === payload.family && f.expires_at === payload.expected
          )
          if (!family || !capability.value.authorizedClients || ![7, 30, 90].includes(payload.days))
            throw new UiError('Authorization changed. Refresh and try again.')
          out = await session.request('/account/clients/extend', 'POST', {
            client_id: id,
            family_id: family.id,
            expected_expires_at: family.expires_at,
            days: payload.days
          })
          if (!Number.isSafeInteger(out?.expires_at) || out.expires_at <= family.expires_at)
            throw new UiError('Unexpected response')
          await refreshClients()
          break
        }
        case 'signout':
          if (!(await session.signout())) return null
          return { ok: true }
        default:
          throw new UiError('Unexpected response')
      }
      session.ensure(e)
      if (success) toast(success)
      return { ok: true, ...out }
    } catch (err) {
      if (e === session.epoch.value) {
        let message = ''
        if (kind === 'rename' && err instanceof UiError && err.values?.status === 409)
          message = report('This name is already used by another device', true)
        else if (kind === 'rename' && err instanceof UiError && err.values?.status === 400)
          message = report('Invalid device name', true)
        else if (
          ['new-group', 'rename-group'].includes(kind) &&
          err instanceof UiError &&
          err.values?.status === 409
        )
          message = report('Group name already in use', true)
        else if (kind === 'rename-space' && err instanceof UiError && err.values?.status === 400)
          message = toast(t('Invalid space name', '空间名称无效'), 'error')
        else if (kind === 'join-space')
          message = toast(
            t(
              'Invitation unavailable. Use the invited account with a verified email, or sign in again with Google.',
              '邀请码不可用。请使用受邀且已验证邮箱的账户，或重新登录 Google。'
            ),
            'error'
          )
        else message = showError(err)
        if (message) onError?.(message)
      }
      return null
    } finally {
      if (e === session.epoch.value) busy.delete(key)
    }
  }
  function init() {
    return session.init(report)
  }
  function changeAuthView(view: string) {
    session.changeAuthView(view, report)
  }
  watch(
    signedIn,
    (v) => {
      if (v) {
        const h = location.hash.slice(1)
        page.value = availableNav.value.some(([id]) => id === h) ? (h as Page) : 'devices'
        activate()
        if (h === 'pair') open('pair')
      }
    },
    { flush: 'sync' }
  )
  const media = matchMedia('(prefers-color-scheme: dark)'),
    scheme = () => (systemDark.value = media.matches)
  const renewal = () => void session.maybeRenewSession()
  const visibility = () => {
    if (!document.hidden) {
      void session.checkSession()
      renewal()
    }
  }
  onMounted(() => {
    window.addEventListener('hashchange', hash)
    window.addEventListener('popstate', hash)
    window.addEventListener('focus', visibility)
    document.addEventListener('pointerdown', renewal, { passive: true })
    document.addEventListener('keydown', renewal)
    document.addEventListener('visibilitychange', visibility)
    media.addEventListener('change', scheme)
    void init()
  })
  onUnmounted(() => {
    session.dispose()
    clearInterval(pollTimer)
    clearInterval(spaceTimer)
    clearTimeout(noteTimer)
    window.removeEventListener('hashchange', hash)
    window.removeEventListener('popstate', hash)
    window.removeEventListener('focus', visibility)
    document.removeEventListener('pointerdown', renewal)
    document.removeEventListener('keydown', renewal)
    document.removeEventListener('visibilitychange', visibility)
    media.removeEventListener('change', scheme)
  })
  return reactive({
    t,
    tr,
    locale,
    theme,
    effectiveDark,
    page,
    data,
    group,
    search,
    status,
    p,
    perPage,
    filtered,
    totalPages,
    rows,
    selectedSpace,
    space,
    clientTab,
    online,
    ready,
    signedIn,
    busy,
    dialog,
    notice,
    refresh,
    manualRefresh,
    refreshing,
    action,
    go,
    open,
    close,
    copy,
    askDevice,
    toast,
    report,
    clearReport,
    clearNotice,
    clearNotices,
    dismissNotice,
    capability,
    availableNav,
    grouping,
    treeEnabled,
    loadState,
    spaceReady,
    refreshSpaces,
    refreshSpaceDetails,
    refreshClients,
    refreshUsage,
    pageClient,
    pageFamily,
    clientNavigation,
    commands,
    verifyPair,
    approvePair,
    accountIdentity,
    session,
    init,
    changeAuthView,
    releaseRepo: repository,
    endpoint: location.origin + '/mcp'
  })
}
export type ConsoleState = ReturnType<typeof useConsole>
