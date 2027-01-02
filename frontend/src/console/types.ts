export type Page = 'devices' | 'spaces' | 'clients' | 'usage' | 'account'
export type Device = {
  id: string
  name: string
  platform: 'windows' | 'linux' | 'unknown'
  group: string | null
  status: 'online' | 'offline'
  reconnecting?: boolean
  version: string
  updateStatusAvailable?: boolean
  update?: string
  offerId?: string
  manualVersion?: string
  manualHref?: string
  alias?: string
  versionLabel?: string
  progress?: 'updating' | 'success' | 'busy' | 'unknown' | 'rejected'
  updatedAt?: number
}
export type Group = { id: string; name: string; parent_id?: string | null }
export type Space = {
  id: string
  name: string
  role: 'owner' | 'member'
  members: { id: string; email: string }[]
  devices: {
    id: string
    name: string
    platform: 'windows' | 'linux' | 'unknown'
    state: 'pending' | 'approved'
    epoch?: string
    groupPath?: string[]
    connection?: 'confirmed' | 'unknown'
    sharingMode?: 'owner_managed' | 'upgrade_required' | 'unknown' | 'legacy'
  }[]
  available: boolean
  ownerManagedSharing?: boolean
  ownerManagedAvailable?: boolean
}
export type Client = {
  id: string
  name: string
  families: { id: string; expires: string; expiresAt: number; alias?: string | null }[]
  familyCount: number
  previous: string | null
  next: string | null
}
export type Membership = {
  effectivePlan: 'free' | 'pro'
  expires: string | null
  freeLimit: number
  price: string | null
}
export type Snapshot = {
  devices: Device[]
  groups: Group[]
  spaces: Space[]
  clients: Client[]
  usage: {
    used: number
    limit: number | null
    remaining: number | null
    reserved: number
    reset: string
    start: string
    history: { start: string; used: number }[]
    membership: Membership | null
  }
  account: {
    email: string
    provider: 'google' | 'email' | null
    googleLink: 'available' | 'linked' | 'unavailable'
    verified: boolean
  }
  signedIn: boolean
}
export type T = (en: string, zh: string) => string
