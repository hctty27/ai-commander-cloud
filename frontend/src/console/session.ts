import { ref, shallowRef } from 'vue'
import {
  captureAccountFlow,
  readAccountCapabilities,
  submitAccount,
  linkGoogle
} from '../account-http'
import type { EmailAuthAction, EmailAuthEntry } from '../email-auth-contract'

export class UiError extends Error {
  constructor(
    public key: string,
    public values: Record<string, unknown> = {}
  ) {
    super(key)
  }
}
export class StaleSession extends Error {}
const defaults = () => ({
  enabled: false,
  registration: false,
  identity: null,
  authorizedClients: false,
  sharedSpaces: false,
  deviceGroups: false,
  dynamicScopeOwner: null,
  monthlyUsage: false,
  deviceMemory: false,
  localizedInstallers: false
})
/** Only session transport owns credentials; no reactive view serializes them. */
export function useSession(
  onInvalidate: () => void,
  onEnter: (signal: AbortSignal, epoch: number) => Promise<void>
) {
  const mode = ref<'loading' | 'local' | 'oidc'>('loading'),
    ready = ref(false),
    signedIn = ref(false),
    retry = ref(false),
    mock = ref(false),
    epoch = ref(0),
    capabilities = shallowRef<any>(defaults()),
    authView = ref<string>('login'),
    busy = ref(false)
  const flow = captureAccountFlow(new URL(location.href), (path) =>
    history.replaceState(null, '', path)
  )
  authView.value = flow.entry
  let owner = '',
    csrf = '',
    controller = new AbortController(),
    initController: AbortController | null = null,
    renewAt = Infinity,
    renewing = false
  const sessionMarker = 'aic-browser-session-changed'
  let rechecking = false,
    activeReport:
      ((key: string, error?: boolean, values?: Record<string, unknown>) => void) | null = null,
    disposed = false
  const channel =
    typeof BroadcastChannel === 'function' ? new BroadcastChannel(sessionMarker) : null
  function broadcast() {
    try {
      localStorage.setItem(sessionMarker, crypto.randomUUID())
      localStorage.removeItem(sessionMarker)
    } catch {}
    try {
      channel?.postMessage('changed')
    } catch {}
  }
  function ensure(e: number) {
    if (e !== epoch.value) throw new StaleSession()
  }
  function invalidate() {
    controller.abort()
    controller = new AbortController()
    epoch.value++
    owner = ''
    csrf = ''
    signedIn.value = false
    busy.value = false
    renewAt = Infinity
    renewing = false
    capabilities.value = defaults()
    onInvalidate()
  }
  function linked(signal?: AbortSignal) {
    if (!signal) return { signal: controller.signal, cleanup: () => {} }
    const scoped = controller.signal,
      c = new AbortController()
    const abort = () => c.abort()
    if (scoped.aborted || signal.aborted) abort()
    else {
      scoped.addEventListener('abort', abort, { once: true })
      signal.addEventListener('abort', abort, { once: true })
    }
    return {
      signal: c.signal,
      cleanup: () => {
        scoped.removeEventListener('abort', abort)
        signal.removeEventListener('abort', abort)
      }
    }
  }
  const logged = () =>
    mode.value === 'oidc' ? Boolean(csrf) : mode.value === 'local' && Boolean(owner)
  function reset() {
    const previous = capabilities.value
    invalidate()
    if (mode.value === 'oidc')
      capabilities.value = {
        ...defaults(),
        enabled: previous.enabled,
        registration: previous.registration
      }
    authView.value = flow.entry
    ready.value = true
    if (
      ['devices', 'pair', 'spaces', 'clients', 'usage', 'account'].includes(location.hash.slice(1))
    )
      history.replaceState(null, '', location.pathname + location.search)
  }
  async function request(
    path: string,
    method = 'GET',
    body?: Record<string, unknown>,
    signal?: AbortSignal,
    e = epoch.value
  ) {
    ensure(e)
    if (!logged()) throw new UiError('Sign in first')
    const headers: Record<string, string> =
      mode.value === 'oidc' ? { 'X-AIC-CSRF': csrf } : { Authorization: 'Bearer ' + owner }
    const l = linked(signal)
    const opts: RequestInit = {
      method,
      headers,
      credentials: mode.value === 'oidc' ? 'same-origin' : 'omit',
      cache: 'no-store',
      signal: l.signal
    }
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json'
      opts.body = JSON.stringify(body)
    }
    if (path === '/device/update' && method === 'POST' && body?.background === true)
      opts.keepalive = true
    let res: Response, data: any
    try {
      res = await fetch(path, opts)
      ensure(e)
      try {
        data = await res.json()
      } catch {
        ensure(e)
        throw new UiError('Unexpected response')
      }
      ensure(e)
    } catch (err) {
      ensure(e)
      throw err
    } finally {
      l.cleanup()
    }
    if (!res.ok) {
      if (
        mode.value === 'oidc' &&
        (res.status === 401 ||
          (method === 'GET' && res.status === 403 && data?.error === 'invalid_session'))
      ) {
        const recover = ready.value && signedIn.value
        reset()
        if (recover && activeReport) void init(activeReport, false)
        throw new StaleSession()
      }
      if (path === '/device/update' && res.status === 409 && data?.error === 'update_busy')
        throw new UiError('Device has active tasks. Wait and manually retry the update.', {
          status: 409
        })
      if (res.status === 409 && data?.error === 'owner_managed_sharing_upgrade_required')
        throw new UiError('New sharing is temporarily unavailable during the Cloud upgrade.', {
          status: 409
        })
      if (res.status === 409 && data?.error === 'shared_space_upgrade_pending')
        throw new UiError(
          'Shared space deletion is temporarily unavailable during the Cloud upgrade.',
          { status: 409 }
        )
      if (res.status === 409 && path === '/account/clients/alias')
        throw new UiError('Authorization changed. Refresh and try again.', { status: 409 })
      throw new UiError('Request failed: {status}', { status: res.status })
    }
    return data
  }
  function scheduleRenew(s: unknown) {
    renewAt =
      typeof s === 'number' && Number.isSafeInteger(s) && s >= 0 && s <= 604800
        ? Date.now() + s * 1000
        : Infinity
  }
  async function maybeRenewSession() {
    if (document.hidden || mode.value !== 'oidc' || !csrf || renewing || Date.now() < renewAt)
      return
    const e = epoch.value
    renewing = true
    renewAt = Date.now() + 60000
    try {
      const r = await fetch('/admin/session/renew', {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: { 'X-AIC-CSRF': csrf },
        signal: controller.signal
      })
      ensure(e)
      if (r.ok) {
        const value = await r.json()
        ensure(e)
        scheduleRenew(value.session_renew_after)
      }
    } catch {
    } finally {
      if (e === epoch.value) renewing = false
    }
  }
  async function init(
    report: (key: string, error?: boolean, values?: Record<string, unknown>) => void,
    announce = true
  ) {
    activeReport = report
    initController?.abort()
    invalidate()
    mode.value = 'loading'
    ready.value = false
    retry.value = false
    const e = epoch.value,
      c = new AbortController()
    initController = c
    const timeout = setTimeout(() => c.abort(), 12000)
    try {
      const response = await fetch('/admin/session', {
        cache: 'no-store',
        credentials: 'same-origin',
        signal: c.signal
      })
      ensure(e)
      if (!response.ok) throw new UiError('Could not check sign-in status')
      const sess = await response.json()
      ensure(e)
      if (sess.mode === 'oidc') {
        mode.value = 'oidc'
        if (typeof sess.authenticated !== 'boolean') throw new UiError('Unexpected response')
        const caps = readAccountCapabilities(sess)
        capabilities.value = {
          ...caps,
          deviceGroups: sess.authenticated === true && sess.device_groups === true,
          dynamicScopeOwner:
            sess.authenticated === true && typeof sess.dynamic_scope_owner_id === 'string'
              ? sess.dynamic_scope_owner_id
              : null,
          monthlyUsage: sess.authenticated === true && sess.monthly_usage === true,
          deviceMemory: sess.authenticated === true && sess.device_memory === true,
          localizedInstallers: sess.authenticated === true && sess.localized_installers === true
        }
        mock.value = sess.mock === true
        if (caps.enabled && flow.fromLink) {
          authView.value = flow.entry
        } else if (sess.authenticated) {
          if (typeof sess.csrf !== 'string' || !sess.csrf) throw new UiError('Unexpected response')
          csrf = sess.csrf
          scheduleRenew(sess.session_renew_after)
          if (caps.enabled && flow.consent) {
            location.assign('/authorize/resume?consent_id=' + encodeURIComponent(flow.consent))
            return
          }
          await onEnter(c.signal, e)
          ensure(e)
          signedIn.value = true
          if (announce) broadcast()
          void maybeRenewSession()
        }
      } else if (sess.mode === 'local') {
        mode.value = 'local'
      } else throw new UiError('Unexpected response')
    } catch (err) {
      if (e === epoch.value) {
        reset()
        retry.value = true
        report(
          c.signal.aborted
            ? 'Could not check sign-in status'
            : err instanceof UiError
              ? err.key
              : 'Request failed. Please try again.',
          true,
          err instanceof UiError ? err.values : {}
        )
      }
    } finally {
      clearTimeout(timeout)
      if (initController === c) {
        initController = null
        ready.value = true
      }
    }
  }
  async function localLogin(
    credential: string,
    report: (key: string, error?: boolean, values?: Record<string, unknown>) => void
  ) {
    if (mode.value !== 'local' || busy.value) return false
    if (!credential.trim()) {
      report('Enter your credential', true)
      return false
    }
    const e = epoch.value
    busy.value = true
    owner = credential
    try {
      await onEnter(controller.signal, e)
      ensure(e)
      signedIn.value = true
      return true
    } catch (err) {
      if (e === epoch.value) {
        reset()
        report(
          err instanceof UiError ? err.key : 'Request failed. Please try again.',
          true,
          err instanceof UiError ? err.values : {}
        )
      }
      return false
    } finally {
      if (e === epoch.value) busy.value = false
    }
  }
  async function signout() {
    if (busy.value || !logged()) return false
    const e = epoch.value
    busy.value = true
    try {
      if (mode.value === 'oidc') {
        const r = await fetch('/signin/logout', {
          method: 'POST',
          credentials: 'same-origin',
          cache: 'no-store',
          signal: controller.signal,
          body: new URLSearchParams({ csrf, consent_id: '' })
        })
        ensure(e)
        if (!r.ok) throw new UiError('Sign-out failed')
      }
      ensure(e)
      reset()
      if (mode.value === 'oidc') broadcast()
      return true
    } finally {
      if (e === epoch.value) busy.value = false
    }
  }
  async function emailSubmit(action: EmailAuthAction) {
    const e = epoch.value
    if (mode.value !== 'oidc' || !capabilities.value.enabled)
      return { result: 'error' as const, reason: 'unavailable' as const }
    if (action.kind === 'login' && logged())
      return { result: 'error' as const, reason: 'account_switch_required' as const }
    const c = new AbortController(),
      l = linked(c.signal),
      timer = setTimeout(() => c.abort(), 15000)
    try {
      const out = await submitAccount(action, flow, capabilities.value.registration, l.signal)
      ensure(e)
      return out
    } catch (err) {
      ensure(e)
      return { result: 'error' as const, reason: 'unavailable' as const }
    } finally {
      clearTimeout(timer)
      l.cleanup()
    }
  }
  async function googleLink(email: string, password: string) {
    const e = epoch.value
    if (
      mode.value !== 'oidc' ||
      !logged() ||
      capabilities.value.identity?.provider !== 'email' ||
      capabilities.value.identity?.googleLink !== 'available'
    )
      return 'unavailable' as const
    const c = new AbortController(),
      l = linked(c.signal),
      timer = setTimeout(() => c.abort(), 15000)
    try {
      const result = await linkGoogle(email, password, csrf, l.signal)
      ensure(e)
      if (result.result === 'redirecting') location.assign(result.url.href)
      return result.result
    } catch {
      ensure(e)
      return 'unavailable' as const
    } finally {
      clearTimeout(timer)
      l.cleanup()
    }
  }
  function changeAuthView(view: string, report: (key: string, error?: boolean) => void) {
    authView.value = view
    if (flow.fromLink && view !== 'verify' && view !== 'reset') flow.token = null
    if (flow.fromLink && view === 'login') {
      flow.fromLink = false
      flow.entry = 'login'
      history.replaceState(null, '', '/')
      void init(report)
    }
  }
  // Never place credentials, account IDs or tokens on the cross-tab channel.
  // The cookie is shared by the origin; the held credential remains in memory.
  async function checkSession() {
    if (
      disposed ||
      rechecking ||
      initController ||
      mode.value !== 'oidc' ||
      busy.value ||
      flow.fromLink ||
      !activeReport
    )
      return
    const e = epoch.value
    rechecking = true
    const c = new AbortController(),
      timer = setTimeout(() => c.abort(), 7000),
      l = linked(c.signal)
    try {
      const r = await fetch('/admin/session', {
        credentials: 'same-origin',
        cache: 'no-store',
        signal: l.signal
      })
      ensure(e)
      if (!r.ok) return
      const v = await r.json()
      ensure(e)
      if (
        v?.mode === 'oidc' &&
        typeof v.authenticated === 'boolean' &&
        (v.authenticated ? typeof v.csrf === 'string' && v.csrf !== csrf : Boolean(csrf))
      ) {
        void init(activeReport, false)
      }
    } catch {
    } finally {
      clearTimeout(timer)
      l.cleanup()
      rechecking = false
    }
  }
  function storageChanged(event: StorageEvent) {
    if (event.key === sessionMarker) void checkSession()
  }
  function channelChanged(event: MessageEvent) {
    if (event.data === 'changed') void checkSession()
  }
  window.addEventListener('storage', storageChanged)
  channel?.addEventListener('message', channelChanged)
  function dispose() {
    disposed = true
    window.removeEventListener('storage', storageChanged)
    channel?.removeEventListener('message', channelChanged)
    channel?.close()
    controller.abort()
    initController?.abort()
    epoch.value++
  }
  return {
    mode,
    ready,
    signedIn,
    retry,
    mock,
    epoch,
    capabilities,
    authView,
    busy,
    flowEntry: () => flow.entry as EmailAuthEntry,
    googleHref: () =>
      capabilities.value.enabled && flow.consent
        ? '/signin/start?consent_id=' + encodeURIComponent(flow.consent)
        : '/signin/dashboard',
    request,
    init,
    localLogin,
    signout,
    emailSubmit,
    googleLink,
    changeAuthView,
    ensure,
    maybeRenewSession,
    checkSession,
    dispose
  }
}
