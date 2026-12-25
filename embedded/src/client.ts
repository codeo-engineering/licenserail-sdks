import { hex, utf8Encode } from './encoding.js'
import { evaluate, summarize, type LicenseStatus, type LicenseSummary } from './evaluate.js'
import { fingerprintMatches } from './fingerprint.js'
import {
  activateRequest, borrowRequest, consumeRequest, deactivateRequest, readResponse, readUseResponse, refreshDueAt, refreshRequest, trialRequest,
  type ErrorResponse, type HttpRequestDescription, type TrialHost,
} from './protocol.js'
import { sha256 } from './sha256.js'
import { verifyTokenAsync, type Fingerprint, type LicensePayload } from './token.js'

// A ready client for hosts that can await HTTP calls (browser extensions, web apps, workers, Electron renderers).
// Hosts with callback-style I/O (YouTrack apps) use the functions in protocol.ts directly; see licenserail-youtrack.

/** Key-value storage for the token and the last-run time (e.g. chrome.storage, localStorage, a settings store). */
export interface LicenseStorage {
  get(key: string): Promise<string | null> | string | null
  set(key: string, value: string): Promise<void> | void
  remove(key: string): Promise<void> | void
}

/**
 * Sends a request description; returns the status (0 on network failure), the body text and, when the host can read it, the
 * Retry-After header (sent with 429).
 */
export type Transport = (request: HttpRequestDescription) => Promise<TransportResponse>

export type TransportResponse = { status: number; body: string; retryAfter?: string | null }

export interface ClientOptions {
  apiUrl: string
  /** The environment's public key (PEM) from the dashboard. Not a secret. */
  publicKeyPem: string
  product: string
  /** The device or installation (see installationFingerprint). */
  fingerprint: Fingerprint
  storage: LicenseStorage
  transport?: Transport
  machineName?: string
  appVersion?: string
  /** The host's current number of users, if the license is priced per host user. */
  hostUsers?: () => number | undefined
  now?: () => Date
  /** Request timeout in milliseconds for the built-in transport (default 10 s). */
  timeoutMs?: number
  /** Storage key prefix (default "licenserail:"). */
  prefix?: string
}

export interface LicenseState {
  status: LicenseStatus
  payload: LicensePayload | null
  summary: LicenseSummary | null
}

/**
 * `code` is the server's code, or the SDK's own (`network` when the license server couldn't be reached, `no_license`, ...);
 * `message` is the server's message or the fallback text (ERROR_MESSAGES). `retryAfterSeconds`: when to try again (429).
 */
export type ActionResult =
  | { ok: true; state: LicenseState }
  | { ok: false; code: string; message: string; state: LicenseState; retryAfterSeconds?: number }

/** Result of consume(): the license's use counter after the use, or why it was refused. */
export type ConsumeResult =
  | { ok: true; uses: number | null; maxUses: number | null }
  | { ok: false; code: string; message: string; retryAfterSeconds?: number }

type FetchLike = (url: string, init: object) => Promise<{ status: number; text(): Promise<string>; headers?: { get?(name: string): string | null } }>

interface HostGlobals {
  fetch?: FetchLike
  AbortController?: new () => { signal: unknown; abort(): void }
  setTimeout?: (f: () => void, ms: number) => unknown
  clearTimeout?: (timer: unknown) => void
}

const fetchTransport = (timeoutMs: number): Transport => async (r) => {
  const host = globalThis as HostGlobals
  if (!host.fetch) return { status: 0, body: '' }
  // Hosts without timers or AbortController rely on their own request timeout.
  const controller = host.AbortController && host.setTimeout ? new host.AbortController() : null
  const timer = controller ? host.setTimeout!(() => controller.abort(), timeoutMs) : null
  try {
    const res = await host.fetch(r.url, { method: r.method, headers: r.headers, body: r.body, ...(controller ? { signal: controller.signal } : {}) })
    const retryAfter = typeof res.headers?.get === 'function' ? res.headers.get('retry-after') : null
    return { status: res.status, body: await res.text(), ...(retryAfter ? { retryAfter } : {}) }
  } catch {
    return { status: 0, body: '' }
  } finally {
    if (timer !== null) host.clearTimeout?.(timer)
  }
}

/** After license_expired, refresh() asks the server again at most this often (until a fresh token arrives), unless forced. */
const EXPIRED_RETRY_MS = 60 * 60 * 1000

/** The one rule (refresh, consume, borrow) for removing the local license: a revoking code or lease_expired. */
const removesLicense = (code: string, revoking: boolean) => revoking || code === 'lease_expired'

const tokenHash = (token: string) => hex(sha256(utf8Encode(token)))

export function createLicenseClient(o: ClientOptions) {
  const send = o.transport ?? fetchTransport(o.timeoutMs ?? 10_000)
  const now = () => (o.now ? o.now() : new Date())
  const key = (k: string) => (o.prefix ?? 'licenserail:') + k
  const target = { apiUrl: o.apiUrl, product: o.product, fingerprint: o.fingerprint }
  /** The token the server last refused with license_expired, and when: kept, but Expired until a fresh token replaces it. */
  let expired: { token: string; at: number } | null = null

  /**
   * license_expired keeps the license (the device stays activated on the server) but marks the token that was sent Expired, so
   * the app is told and the next refresh asks again; a renewal is picked up by that refresh without entering the key.
   */
  const keepIfExpired = async (r: ErrorResponse, sent?: string) => {
    if (!sent || r.code !== 'license_expired') return
    expired = { token: sent, at: now().getTime() }
    // Kept next to the token, so a restart doesn't turn the refused token Valid again until refreshAfter (2026-12-04).
    await o.storage.set(key('expired'), JSON.stringify({ token: tokenHash(sent), at: Math.floor(expired.at / 1000) }))
  }

  /** When the stored token was refused with license_expired (ms), from the `expired` entry; null for another token. */
  async function storedExpiredAnswer(token: string): Promise<number | null> {
    try {
      const raw = await o.storage.get(key('expired'))
      if (!raw) return null
      const d = JSON.parse(raw)
      return d?.token === tokenHash(token) && Number.isInteger(d.at) ? d.at * 1000 : null
    } catch {
      return null
    }
  }

  /** Removes the local license (and the license_expired record that belongs to it). */
  async function clearLicense() {
    await o.storage.remove(key('token'))
    await o.storage.remove(key('expired'))
  }

  async function load(): Promise<{ token: string | null; lastSeen: Date | null }> {
    const token = await o.storage.get(key('token'))
    const seen = await o.storage.get(key('lastSeen'))
    return { token, lastSeen: seen ? new Date(Number(seen)) : null }
  }

  async function state(): Promise<LicenseState> {
    const { token, lastSeen } = await load()
    if (!token) return { status: 'Missing', payload: null, summary: null }
    const payload = await verifyTokenAsync(token, o.publicKeyPem)
    if (!expired) {
      const at = await storedExpiredAnswer(token)
      if (at !== null) expired = { token, at }   // refused as expired before this process started
    }
    let status = evaluate(payload, o.product, o.fingerprint, now(), lastSeen, o.appVersion)
    if (status === 'Valid' && token === expired?.token) status = 'Expired'   // the server said license_expired: valid after a renewal
    if (status === 'Valid') await o.storage.set(key('lastSeen'), String(now().getTime()))
    return { status, payload, summary: payload ? summarize(payload, o.hostUsers?.()) : null }
  }

  /** Set when a license for this device or installation would never match it again: activating would only use up a seat. */
  async function unidentified(): Promise<ActionResult | null> {
    if (fingerprintMatches(o.fingerprint, o.fingerprint)) return null
    return { ok: false, code: 'device_not_identified', message: "This device can't be identified, so a license can't be activated on it.", state: await state() }
  }

  /** The failure fields of a response, with retryAfterSeconds only when the server sent Retry-After. */
  const failure = (r: ErrorResponse) =>
    ({ ok: false as const, code: r.code, message: r.message, ...(r.retryAfterSeconds !== undefined ? { retryAfterSeconds: r.retryAfterSeconds } : {}) })

  async function accept(response: TransportResponse, sent?: string): Promise<ActionResult> {
    const r = readResponse(response.status, response.body, response.retryAfter)
    if (r.ok && r.token) {
      const payload = await verifyTokenAsync(r.token, o.publicKeyPem)
      if (!payload) return { ok: false, code: 'invalid_token', message: 'The license server returned a token that does not verify.', state: await state() }
      await o.storage.set(key('token'), r.token)
      await o.storage.set(key('lastSeen'), String(now().getTime()))
      return { ok: true, state: await state() }
    }
    if (!r.ok) {
      if (removesLicense(r.code, r.revokesLocalLicense)) await clearLicense()
      await keepIfExpired(r, sent)
      return { ...failure(r), state: await state() }
    }
    return { ok: true, state: await state() }
  }

  async function deactivate(): Promise<ActionResult> {
    const { token } = await load()
    const current = await state()
    if (!token || !current.payload || current.payload.trial === true) {
      await clearLicense()
      return { ok: true, state: await state() }
    }
    const res = await send(deactivateRequest({ ...target, token, floating: current.payload.floating === true }))
    const r = readResponse(res.status, res.body, res.retryAfter)
    if (r.ok || r.revokesLocalLicense) {
      await clearLicense()
      return { ok: true, state: await state() }
    }
    return { ...failure(r), state: current }
  }

  return {
    /** The current license, checked offline. */
    state,

    /** Activates a license key on this device or installation. */
    async activate(licenseKey: string, floating = false): Promise<ActionResult> {
      return (await unidentified()) ?? accept(await send(activateRequest({
        ...target, licenseKey, publicKeyPem: o.publicKeyPem, machineName: o.machineName, appVersion: o.appVersion, hostUsers: o.hostUsers?.(), floating, clientTime: now(),
      })))
    },

    /** Starts (or gets back) this device's or installation's keyless trial; apps inside a host pass the installation. */
    async startTrial(keyId: string, host?: TrialHost): Promise<ActionResult> {
      return (await unidentified()) ?? accept(await send(trialRequest({
        ...target, keyId, machineName: o.machineName, appVersion: o.appVersion, hostUsers: o.hostUsers?.(), host, clientTime: now(),
      })))
    },

    /** Refreshes when the token asks for it (or always with force); keeps the token on network errors. A keyless trial is never
     * sent to the server, even with force: it is returned as it is. When the offline check refuses the app version
     * (AppVersionNotAllowed: the app was updated past the token's maxAppVersion), it refreshes at once, so an app updated before
     * the license expires gets a new cap without waiting for refreshAfter. An Expired license is refreshed at once too: after
     * license_expired the license stays and refresh asks again, at most once per EXPIRED_RETRY_MS (an hour) unless forced, so a
     * renewal is picked up without entering the key. activate() is never held back. */
    async refresh(force = false): Promise<ActionResult> {
      const { token } = await load()
      const current = await state()
      if (!token || !current.payload) return { ok: false, code: 'no_license', message: 'No license to refresh.', state: current }
      if (current.payload.trial === true) return { ok: true, state: current }
      const due = refreshDueAt(current.payload)
      const serverOnly = current.status === 'AppVersionNotAllowed' || current.status === 'Expired'
      const expiredWaits = current.status === 'Expired' && expired?.token === token && now().getTime() - expired.at < EXPIRED_RETRY_MS
      if (!force && expiredWaits) return { ok: true, state: current }
      if (!force && !serverOnly && (!due || due.getTime() > now().getTime())) return { ok: true, state: current }
      return accept(await send(refreshRequest({
        ...target, token, appVersion: o.appVersion, hostUsers: o.hostUsers?.(), floating: current.payload.floating === true, clientTime: now(),
      })), token)
    },

    /**
     * Floating: keeps the checked-out seat for offline use for `hours` (up to the license's limit). Refused without a request
     * with `no_license` when there is no license and `borrow_not_allowed` when it isn't a checked-out floating license; a keyless
     * trial gets `bad_request` (it is never sent to the server). The license is removed only on a revoking code or lease_expired;
     * other refusals keep it.
     */
    async borrow(hours: number): Promise<ActionResult> {
      const { token } = await load()
      const current = await state()
      if (typeof hours !== 'number' || !Number.isInteger(hours) || hours < 1)
        return { ok: false, code: 'bad_request', message: 'Borrow for a whole number of hours (at least 1).', state: current }
      if (!token) return { ok: false, code: 'no_license', message: 'There is no license on this device.', state: current }
      if (current.payload?.trial === true) return { ok: false, code: 'bad_request', message: "A trial can't be borrowed.", state: current }
      if (current.payload?.floating !== true)
        return { ok: false, code: 'borrow_not_allowed', message: 'Only a checked-out floating license can be borrowed.', state: current }
      return accept(await send(borrowRequest({ ...target, token, hours, appVersion: o.appVersion, clientTime: now() })), token)
    },

    /**
     * Returns a borrowed floating seat early (releases the seat of a floating license). On a node-locked license or a keyless
     * trial it returns `borrow_not_allowed` without a request, so it can never use up a deactivation. Without a license it
     * succeeds.
     */
    async returnBorrow(): Promise<ActionResult> {
      const { token } = await load()
      const current = await state()
      if (!token) return { ok: true, state: current }
      if (current.payload?.floating !== true || current.payload.trial === true)
        return { ok: false, code: 'borrow_not_allowed', message: 'Only a floating license can be borrowed and returned.', state: current }
      return deactivate()
    },

    /**
     * Licenses with a use limit: consumes `count` uses on the server (use_limit_reached when they are used up). A count below 1
     * is refused with `bad_request` and no license with `no_license`, both without a request; so is a keyless trial (`bad_request`:
     * it is never sent to the server). The license is removed only on a revoking code or lease_expired; any other refusal keeps it.
     */
    async consume(count = 1): Promise<ConsumeResult> {
      if (typeof count !== 'number' || !Number.isInteger(count) || count < 1)
        return { ok: false, code: 'bad_request', message: 'Consume a whole number of uses (at least 1).' }
      const { token } = await load()
      if (!token) return { ok: false, code: 'no_license', message: 'There is no license on this device.' }
      if ((await verifyTokenAsync(token, o.publicKeyPem))?.trial === true)
        return { ok: false, code: 'bad_request', message: 'A trial has no uses to consume.' }
      const res = await send(consumeRequest({ ...target, token, count }))
      const r = readUseResponse(res.status, res.body, res.retryAfter)
      if (r.ok) return r
      if (removesLicense(r.code, r.revokesLocalLicense)) await clearLicense()
      await keepIfExpired(r, token)
      return failure(r)
    },

    /** Releases the license on this device or installation and removes it locally. */
    deactivate,
  }
}

export type LicenseClient = ReturnType<typeof createLicenseClient>
