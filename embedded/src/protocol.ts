import { errorMessage, parseRetryAfter } from './errors.js'
import type { Fingerprint, LicensePayload } from './token.js'

// Request descriptions and response reading for the client API (/api/client/v2). No I/O here: hosts send the requests
// with whatever they have (fetch, a synchronous call, or a fire-and-callback API such as YouTrack's postAsync).

export interface HttpRequestDescription {
  method: 'POST'
  url: string
  headers: Record<string, string>
  /** JSON text. */
  body: string
}

export interface Target {
  /** e.g. https://api.licenserail.com */
  apiUrl: string
  product: string
  fingerprint: Fingerprint
}

/** Header that makes the server rate-limit per installation instead of per IP (apps inside a host share its IPs). */
export const INSTALLATION_HEADER = 'LicenseRail-Installation'

function url(apiUrl: string, path: string) {
  return apiUrl.replace(/\/+$/, '') + '/api/client/v2' + path
}

function headers(fingerprint: Fingerprint): Record<string, string> {
  const h: Record<string, string> = { 'Content-Type': 'application/json' }
  if (fingerprint.os) h[INSTALLATION_HEADER] = `${fingerprint.os}:${fingerprint.machineId}`.slice(0, 128)
  return h
}

/**
 * The device clock sent as `clientTime` (UTC, ISO 8601); the server refuses requests whose clock is too far from its own.
 * Undefined means now; null leaves it out, and so does an invalid Date or a string that isn't a date.
 */
export type ClientTime = Date | string | null | undefined

function clientTime(t: ClientTime): string | undefined {
  if (t === null) return undefined
  if (typeof t === 'string') return isNaN(Date.parse(t)) ? undefined : t
  const d = t instanceof Date ? t : t === undefined ? new Date() : null
  return d && !isNaN(d.getTime()) ? d.toISOString() : undefined
}

function clean<T extends object>(o: T): T {
  const out = {} as T
  for (const k of Object.keys(o) as (keyof T)[]) if (o[k] !== undefined && o[k] !== null) out[k] = o[k]
  return out
}

export interface ActivateOptions extends Target {
  /**
   * The license key. Omit it when the host adds `Authorization: Bearer <key>` itself (YouTrack: the key is a secret setting
   * that only `connection.bearerAuth(ctx.settings.licenseKey)` can send).
   */
  licenseKey?: string
  /** Send the key as `Authorization: Bearer` instead of in the body (default true). */
  keyInHeader?: boolean
  machineName?: string
  appVersion?: string
  /** The public key built into the app: the server refuses a key of the other environment (wrong_environment) before it takes a seat. */
  publicKeyPem?: string
  /** The host's current number of users (checked against the license's host user limit). */
  hostUsers?: number
  /** Floating license: check out a lease instead of activating. */
  floating?: boolean
  /** Default: now. */
  clientTime?: ClientTime
}

/** The base64 between the PEM lines, without anything around them; undefined (not sent) when there is none. */
function publicKeyText(pem?: string): string | undefined {
  return /-----BEGIN PUBLIC KEY-----([A-Za-z0-9+/=\s]+)-----END PUBLIC KEY-----/.exec(pem ?? '')?.[1].replace(/\s+/g, '')
}

export function activateRequest(o: ActivateOptions): HttpRequestDescription {
  const h = headers(o.fingerprint)
  const inHeader = o.keyInHeader !== false
  if (o.licenseKey && inHeader) h.Authorization = `Bearer ${o.licenseKey}`
  return {
    method: 'POST',
    url: url(o.apiUrl, o.floating ? '/floating/checkout' : '/activate'),
    headers: h,
    body: JSON.stringify(clean({
      product: o.product, fingerprint: o.fingerprint, licenseKey: inHeader ? undefined : o.licenseKey,
      publicKey: publicKeyText(o.publicKeyPem),
      machineName: o.machineName, appVersion: o.appVersion, hostUsers: o.hostUsers, clientTime: clientTime(o.clientTime),
    })),
  }
}

export interface RefreshOptions extends Target {
  token: string
  appVersion?: string
  hostUsers?: number
  anomalies?: string[]
  floating?: boolean
  /** Default: now. */
  clientTime?: ClientTime
}

export function refreshRequest(o: RefreshOptions): HttpRequestDescription {
  return {
    method: 'POST',
    url: url(o.apiUrl, o.floating ? '/floating/heartbeat' : '/refresh'),
    headers: headers(o.fingerprint),
    // appVersion is a required field of the refresh request (null allowed).
    body: JSON.stringify({ ...clean({ token: o.token, fingerprint: o.fingerprint, anomalies: o.anomalies, hostUsers: o.hostUsers, clientTime: clientTime(o.clientTime) }), appVersion: o.appVersion ?? null }),
  }
}

export function deactivateRequest(o: Target & { token: string; floating?: boolean }): HttpRequestDescription {
  return {
    method: 'POST',
    url: url(o.apiUrl, o.floating ? '/floating/release' : '/deactivate'),
    headers: headers(o.fingerprint),
    body: JSON.stringify({ token: o.token, fingerprint: o.fingerprint }),
  }
}

export interface BorrowOptions extends Target {
  /** The checked-out floating token. */
  token: string
  /** Whole hours to keep the seat offline (up to the license's maxBorrowHours). */
  hours: number
  appVersion?: string
  /** Default: now. */
  clientTime?: ClientTime
}

/**
 * Floating: keeps the checked-out seat for offline use for `hours`. The answer is a token (readResponse). Return the seat early
 * with deactivateRequest({ ..., floating: true }).
 */
export function borrowRequest(o: BorrowOptions): HttpRequestDescription {
  return {
    method: 'POST',
    url: url(o.apiUrl, '/floating/borrow'),
    headers: headers(o.fingerprint),
    body: JSON.stringify({ ...clean({ token: o.token, fingerprint: o.fingerprint, hours: o.hours, clientTime: clientTime(o.clientTime) }), appVersion: o.appVersion ?? null }),
  }
}

export interface ConsumeOptions extends Target {
  token: string
  /** Uses to consume (a whole number, at least 1). */
  count: number
}

/** Licenses with a use limit: consumes `count` uses. Read the answer with readUseResponse. */
export function consumeRequest(o: ConsumeOptions): HttpRequestDescription {
  return {
    method: 'POST',
    url: url(o.apiUrl, '/use'),
    headers: headers(o.fingerprint),
    body: JSON.stringify({ token: o.token, fingerprint: o.fingerprint, count: o.count }),
  }
}

/**
 * The host installation a trial is for. The server asks it for its id before a trial starts (YouTrack: the uuid that
 * /api/config returns at baseUrls), so it must be reachable from the internet; otherwise the vendor gives a trial key.
 */
export interface TrialHost {
  instanceId: string
  baseUrls?: string[]
}

export interface TrialOptions extends Target {
  /** The environment's signing key id (public; shown with the public key in the dashboard). */
  keyId: string
  /** Required for apps inside a host (fingerprint made with installationFingerprint from the same instance id). */
  host?: TrialHost
  machineName?: string
  appVersion?: string
  hostUsers?: number
  /** Default: now. */
  clientTime?: ClientTime
}

export function trialRequest(o: TrialOptions): HttpRequestDescription {
  return {
    method: 'POST',
    url: url(o.apiUrl, '/trial'),
    headers: headers(o.fingerprint),
    body: JSON.stringify(clean({
      keyId: o.keyId, product: o.product, fingerprint: o.fingerprint, machineName: o.machineName, appVersion: o.appVersion, hostUsers: o.hostUsers,
      host: o.host, clientTime: clientTime(o.clientTime),
    })),
  }
}

/**
 * Codes on which the local license must be removed; on all others (network errors, 402, 429, 5xx) the app keeps it.
 * license_expired isn't one: the server keeps the device activated, so the license stays, counts as Expired and is refreshed
 * again until it is renewed.
 */
export const REVOKING_CODES: readonly string[] = [
  'license_not_found', 'activation_revoked', 'wrong_machine', 'invalid_token', 'license_revoked',
]

export type ClientResponse =
  | { ok: true; token: string }
  | { ok: true; token: null }   // 204 (deactivate)
  | ErrorResponse

/**
 * A refusal or failure. `code` is the server's code, or `network` when there was no answer from the license server; `message`
 * is the server's message or the fallback text for the code (ERROR_MESSAGES). `retryAfterSeconds`: the Retry-After header (429).
 */
export type ErrorResponse = { ok: false; code: string; message: string; revokesLocalLicense: boolean; retryLater: boolean; retryAfterSeconds?: number }

type ResponseBody = { token?: unknown; code?: unknown; message?: unknown; uses?: unknown; maxUses?: unknown } | null

function parseBody(bodyText: string | null | undefined): ResponseBody {
  try { return bodyText ? JSON.parse(bodyText) : null } catch { return null }
}

/**
 * Reads a client API response. `status` 0 means the request failed before any response (network error, timeout). `retryAfter`
 * is the response's Retry-After header when the host can read it (sent with 429); it becomes `retryAfterSeconds`.
 */
export function readResponse(status: number, bodyText: string | null | undefined, retryAfter?: string | number | null): ClientResponse {
  const body = parseBody(bodyText)
  if (status >= 200 && status < 300) {
    if (status === 204) return { ok: true, token: null }
    // Anything else without a token isn't our server's answer (a captive portal, a proxy): an error, so nothing is removed.
    if (body && typeof body.token === 'string') return { ok: true, token: body.token }
  }
  return errorResponse(status, body, retryAfter)
}

export type UseResponse =
  | { ok: true; uses: number | null; maxUses: number | null }
  | ErrorResponse

/** Reads the answer to consumeRequest: the license's use counter after the use, or an error (use_limit_reached when used up). */
export function readUseResponse(status: number, bodyText: string | null | undefined, retryAfter?: string | number | null): UseResponse {
  const body = parseBody(bodyText)
  if (status >= 200 && status < 300 && body && (typeof body.uses === 'number' || typeof body.maxUses === 'number'))
    return { ok: true, uses: typeof body.uses === 'number' ? body.uses : null, maxUses: typeof body.maxUses === 'number' ? body.maxUses : null }
  return errorResponse(status, body, retryAfter)
}

function errorResponse(status: number, body: ResponseBody, retryAfter?: string | number | null): ErrorResponse {
  // No code: the request failed (status 0) or the answer wasn't the license server's (a captive portal, a proxy): `network`.
  const code = body && typeof body.code === 'string' && body.code ? body.code : 'network'
  const message = errorMessage(code, body && typeof body.message === 'string' ? body.message : null)
  const seconds = parseRetryAfter(retryAfter)
  return {
    ok: false, code, message,
    revokesLocalLicense: REVOKING_CODES.indexOf(code) >= 0,
    retryLater: status === 0 || status === 429 || status === 402 || status >= 500,
    ...(seconds !== undefined ? { retryAfterSeconds: seconds } : {}),
  }
}

/** When the token wants to be refreshed (null for trials, which are never refreshed). */
export function refreshDueAt(payload: LicensePayload): Date | null {
  if (payload.trial === true) return null
  return new Date(payload.refreshAfter)
}
