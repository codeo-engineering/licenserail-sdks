import { createHash, createHmac, createPublicKey, timingSafeEqual, verify as cryptoVerify, type KeyObject } from 'node:crypto'

/** Hashed device components; raw hardware values never leave the device. */
export interface Fingerprint {
  machineId: string
  diskId: string
  hostName: string
  boardId: string
  /** windows, macos, linux, android or ios. */
  os?: string | null
}

/** Device matching: 'default' (board id + one other, or 2 of 3), 'strict' (every registered part) or 'loose' (any one part). */
export type MatchingStrategy = 'default' | 'strict' | 'loose'

/** The signed license content (token payload). v2 fields are optional. */
export interface LicensePayload {
  licenseId: string
  activationId: string
  licenseKey: string
  product: string
  customer: string
  kind: 'full' | 'trial' | string
  expiresAt: string | null
  issuedAt: string
  refreshAfter: string
  offlineUntil: string
  fingerprint: Fingerprint
  suspended: boolean
  environmentId?: string
  test?: boolean
  entitlements?: string[]
  metadata?: Record<string, unknown>
  floating?: boolean
  leaseExpiresAt?: string
  /** Device matching applied offline: 'strict' or 'loose'; absent = default. */
  matching?: MatchingStrategy | string
  /** The newest app version this license may run; absent = any. */
  maxAppVersion?: string
  /** The license has expired but its strategy keeps it working (maintain or allow); expiresAt is then absent. */
  expired?: boolean
  /** The license expired and works until this time (grace); expiresAt is the same moment. */
  graceUntil?: string
  /** Floating: the seat is borrowed for offline use until this time. */
  borrowedUntil?: string
  /** Use counting: the license's limit, and the uses when the token was issued. */
  maxUses?: number
  uses?: number
  /** More devices are active than the license's seats (overdraft). */
  overage?: boolean
  /** The license's own expiry, for display (absent/null = perpetual); never enforced (the offline check uses expiresAt). */
  licenseExpiresAt?: string | null
  /** A keyless trial: valid until expiresAt, never refreshed. */
  trial?: boolean
}

export type LicenseStatus =
  | 'Valid'
  | 'Missing'
  | 'InvalidSignature'
  | 'WrongProduct'
  | 'WrongMachine'
  | 'Expired'
  | 'OfflineTooLong'
  | 'ClockTampered'
  | 'Unverified'
  | 'Suspended'
  /** The app is newer than the license's maxAppVersion. */
  | 'AppVersionNotAllowed'

export const UNAVAILABLE = 'none'
/** The clock going back slightly during NTP sync is normal. */
export const CLOCK_TOLERANCE_MS = 10 * 60 * 1000
/** The device clock may lag the server; a token "from the future" by less than this is accepted. */
export const ISSUED_AT_TOLERANCE_MS = 24 * 60 * 60 * 1000

/**
 * Error codes on which the local license is deleted; on any other error (network, 402…) it is kept. license_expired isn't one:
 * the server keeps the device activated, so the license stays, is reported Expired and is refreshed again until it is renewed.
 */
export const REVOKING_CODES = new Set([
  'license_not_found', 'activation_revoked', 'wrong_machine', 'invalid_token', 'license_revoked',
])

/** The `code` values the client API returns (`ActivationResult.errorCode`, `UseResult.errorCode`). */
export const ERROR_CODES = {
  badRequest: 'bad_request',
  /** Returned by the SDK without a request: there is no license on this device (borrow, consume). */
  noLicense: 'no_license',
  network: 'network',
  licenseNotFound: 'license_not_found',
  wrongProduct: 'wrong_product',
  /** The key and the public key in the app are from different environments (Test and Live). */
  wrongEnvironment: 'wrong_environment',
  licenseSuspended: 'license_suspended',
  licenseExpired: 'license_expired',
  licenseRevoked: 'license_revoked',
  licenseInUse: 'license_in_use',
  activationRevoked: 'activation_revoked',
  wrongMachine: 'wrong_machine',
  invalidToken: 'invalid_token',
  seatLimitReached: 'seat_limit_reached',
  leaseExpired: 'lease_expired',
  tenantSuspended: 'tenant_suspended',
  insufficientBalance: 'insufficient_balance',
  rateLimited: 'rate_limited',
  deviceNotIdentified: 'device_not_identified',
  trialUnavailable: 'trial_unavailable',
  trialEnded: 'trial_ended',
  /** The vendor blocked the address the request came from. */
  ipBlocked: 'ip_blocked',
  /** This device used up the license's lifetime deactivations; only the vendor can free the seat. */
  deactivationLimitReached: 'deactivation_limit_reached',
  /** The vendor banned this device from the license. */
  deviceBanned: 'device_banned',
  /** Too many failed activations: new devices are locked until the vendor unlocks the license. */
  licenseLocked: 'license_locked',
  /** The device clock is too far from the server's. */
  clockOffset: 'clock_offset',
  /** The app version is older than the product's minimum or newer than the license's maximum. */
  appVersionNotAllowed: 'app_version_not_allowed',
  /** The license can't be used from this country or network. */
  locationNotAllowed: 'location_not_allowed',
  /** Borrowing is off for the license, or more hours were asked than it allows. */
  borrowNotAllowed: 'borrow_not_allowed',
  /** A seat was just released by another device and can't be taken yet. */
  seatCoolingDown: 'seat_cooling_down',
  /** All uses of the license are used up. */
  useLimitReached: 'use_limit_reached',
  /** The product doesn't allow new activations or trials on virtual machines. */
  virtualMachineNotAllowed: 'virtual_machine_not_allowed',
  /** The host (e.g. a YouTrack instance) has more users than the license allows, and the vendor chose to block. */
  hostUserLimitExceeded: 'host_user_limit_exceeded',
  /** The host installation couldn't be confirmed, so a keyless trial can't start. */
  trialHostUnverified: 'trial_host_unverified',
  /** The product's customer portal is off. */
  portalDisabled: 'portal_disabled',
} as const

export type ErrorCode = (typeof ERROR_CODES)[keyof typeof ERROR_CODES]

/**
 * The English fallback message for every error code, the same in every LicenseRail SDK (test-vectors/error-messages.json). The
 * server's own message is shown when the response has one; these are used only when it is missing.
 */
export const ERROR_MESSAGES: Readonly<Record<ErrorCode, string>> = {
  license_not_found: 'The license key was not found.',
  wrong_product: 'This license key is not for this product.',
  wrong_environment: "This license key doesn't work with this build of the app: one is for testing, the other for release. Contact your software vendor.",
  license_suspended: 'The license has been suspended.',
  license_expired: 'The license has expired.',
  license_in_use: 'The license is already in use on another device.',
  activation_revoked: 'The license was removed from this device.',
  wrong_machine: 'The license belongs to another device.',
  invalid_token: 'The license file is invalid. Activate it again.',
  bad_request: 'The request was incomplete or invalid.',
  license_revoked: 'The license has been revoked.',
  seat_limit_reached: 'The license is already in use on its maximum number of devices.',
  lease_expired: 'The floating license lease has expired.',
  tenant_suspended: "This software can't be licensed right now. Contact your software vendor.",
  insufficient_balance: "This software can't be activated right now. Contact your software vendor.",
  rate_limited: 'Too many requests. Try again later.',
  device_not_identified: "This device can't be identified, so a license can't be activated on it.",
  host_user_limit_exceeded: 'This installation has more users than the license allows. Contact your software vendor.',
  trial_unavailable: 'This software has no trial. Contact your software vendor.',
  trial_host_unverified: "This installation couldn't be confirmed, so a trial can't start. Contact your software vendor.",
  ip_blocked: 'Requests from this network are blocked.',
  deactivation_limit_reached: "This license can't be removed from more devices. Contact your software vendor.",
  device_banned: 'This device is not allowed to use the license.',
  license_locked: 'The license is locked after too many activation attempts. Contact your software vendor.',
  clock_offset: "This device's date or time is wrong. Correct it and try again.",
  app_version_not_allowed: "This license doesn't cover this version of the app.",
  location_not_allowed: "The license can't be used from this location or network.",
  portal_disabled: 'The customer portal is turned off. Contact your software vendor.',
  borrow_not_allowed: "This license can't be borrowed for offline use.",
  seat_cooling_down: 'A seat was released recently. Try again in a few minutes.',
  use_limit_reached: 'All uses of this license are used up.',
  virtual_machine_not_allowed: "The license can't be used on a virtual machine.",
  trial_ended: 'The trial has ended.',
  network: 'Could not connect to the license server.',
  no_license: 'There is no license on this device.',
}

/** The server's message when it sent one, otherwise the fallback text for `code` ("Server error." for an unknown code). */
export function errorMessage(code: string | null | undefined, serverMessage?: string | null): string {
  if (serverMessage) return serverMessage
  return code && Object.prototype.hasOwnProperty.call(ERROR_MESSAGES, code) ? ERROR_MESSAGES[code as ErrorCode] : 'Server error.'
}

function fromBase64Url(text: string): Buffer {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) throw new Error('invalid base64url')
  return Buffer.from(text, 'base64url')
}

export function importPublicKey(pem: string): KeyObject {
  return createPublicKey({ key: pem, format: 'pem' })
}

/**
 * Verifies `base64url(json).base64url(signature)` (ECDSA P-256 / SHA-256, IEEE P1363 r||s) over the ASCII bytes of the encoded
 * body and returns the payload, or null if the signature or format is invalid.
 */
export function verifyToken(token: string, publicKey: KeyObject | string): LicensePayload | null {
  if (!token || typeof token !== 'string') return null
  const parts = token.trim().split('.')
  if (parts.length !== 2) return null
  try {
    const key = typeof publicKey === 'string' ? importPublicKey(publicKey) : publicKey
    const signature = fromBase64Url(parts[1])
    if (signature.length !== 64) return null
    const ok = cryptoVerify('sha256', Buffer.from(parts[0], 'ascii'), { key, dsaEncoding: 'ieee-p1363' }, signature)
    if (!ok) return null
    const payload = JSON.parse(fromBase64Url(parts[0]).toString('utf8')) as LicensePayload
    return payload && typeof payload === 'object' && payload.fingerprint ? payload : null
  } catch {
    return null
  }
}

/**
 * component = hex(SHA256(vendor + ":" + product + ":" + part + ":" + upper(trim(raw)))); blank → "none".
 * `vendor` is the organization ID from the dashboard (ten_...); it never changes, so device identities stay stable.
 */
export function hashComponent(vendor: string, product: string, part: 'machine' | 'disk' | 'host' | 'board', raw: string | null | undefined): string {
  if (raw == null || raw.trim() === '') return UNAVAILABLE
  return createHash('sha256').update(`${vendor}:${product}:${part}:${raw.trim().toUpperCase()}`, 'utf8').digest('hex')
}

/** Host platforms whose installations are licensed like devices (an app inside YouTrack, not a computer). */
export const HOST_PLATFORMS: readonly string[] = ['youtrack']

const available = (v: string | null | undefined): v is string => !!v && v !== UNAVAILABLE
const same = (a: string | null | undefined, b: string | null | undefined) => available(a) && a === b
const isHostInstallation = (f: Fingerprint) => !!f.os && HOST_PLATFORMS.includes(f.os.toLowerCase())

/**
 * Whether `presented` is the device `registered` was issued for (call on the registered fingerprint). `strategy` is the token's
 * `matching` field: default (board id + one other part, or 2 of 3 without a board id), 'strict' (every part the registered device
 * has) or 'loose' (any one part). When both sides name an operating system it must be the same; host installations always
 * match exactly (same platform and id).
 */
export function fingerprintMatches(registered: Fingerprint, presented: Fingerprint, strategy?: MatchingStrategy | string | null): boolean {
  if (isHostInstallation(registered) || isHostInstallation(presented))
    return (registered.os ?? '').toLowerCase() === (presented.os ?? '').toLowerCase() && same(registered.machineId, presented.machineId)
  if (registered.os && presented.os && registered.os.toLowerCase() !== presented.os.toLowerCase()) return false
  if (strategy === 'strict' || strategy === 'loose') {
    const parts: [string, string][] = [
      [registered.machineId, presented.machineId], [registered.diskId, presented.diskId],
      [registered.hostName, presented.hostName], [registered.boardId, presented.boardId],
    ]
    const mine = parts.filter(([r]) => available(r))
    return strategy === 'strict' ? mine.length > 0 && mine.every(([r, p]) => same(r, p)) : mine.some(([r, p]) => same(r, p))
  }
  let matches = 0
  if (same(registered.machineId, presented.machineId)) matches++
  if (same(registered.diskId, presented.diskId)) matches++
  if (same(registered.hostName, presented.hostName)) matches++
  return available(registered.boardId) ? same(registered.boardId, presented.boardId) && matches >= 1 : matches >= 2
}

/**
 * Whitespace as .NET's char.IsWhiteSpace sees it (the server trims with it): U+0009-U+000D, U+0085 and the Unicode Zs, Zl and Zp
 * characters. Not String.prototype.trim(): that also strips U+FEFF, which .NET keeps.
 */
const DOTNET_WHITESPACE = '\u0009-\u000D\u0020\u0085\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000'
const EDGE_WHITESPACE = new RegExp(`^[${DOTNET_WHITESPACE}]+|[${DOTNET_WHITESPACE}]+$`, 'g')

/** Trims the .NET whitespace set from both ends, like the server's string.Trim(). */
function trimVersion(v: string): string {
  return v.replace(EDGE_WHITESPACE, '')
}

const INT32_MAX = 2147483647

/** A part is a run of ASCII digits; the server parses it as a signed 32-bit integer, so one above 2147483647 counts as 0. */
function versionPart(p: string): number {
  const digits = p.replace(/^0+(?=[0-9])/, '')
  if (digits.length > 10) return 0
  const n = Number(digits)
  return n > INT32_MAX ? 0 : n
}

function versionParts(v: string): number[] {
  const core = /^[0-9.]*/.exec(trimVersion(v).replace(/^[vV]+/, ''))![0]
  return core.split('.').filter((p) => p !== '').map(versionPart)
}

/** A version the server compares: after trimming whitespace, 1 to 50 characters and the first is an ASCII digit. */
export function isVersion(v: string | null | undefined): v is string {
  if (typeof v !== 'string') return false
  const t = trimVersion(v)   // the limit counts UTF-16 code units, like .NET's string.Length
  return t.length > 0 && t.length <= 50 && /^[0-9]/.test(t)
}

/**
 * "1.10.2" > "1.9"; a leading v/V is ignored; missing parts are 0; anything after the leading run of ASCII digits and dots
 * (-beta, +build) is ignored; a part above 2147483647 counts as 0. Same as the server (test-vectors/versions.json).
 */
export function compareVersions(a: string, b: string): number {
  const x = versionParts(a)
  const y = versionParts(b)
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0)
    if (d !== 0) return d < 0 ? -1 : 1
  }
  return 0
}

/** Whether `appVersion` may run under a license limited to `maxAppVersion` (unknown or missing versions aren't refused). */
export function appVersionAllowed(maxAppVersion: string | null | undefined, appVersion: string | null | undefined): boolean {
  return !isVersion(maxAppVersion) || !isVersion(appVersion) || compareVersions(appVersion, maxAppVersion) <= 0
}

/**
 * Offline check, identical in every SDK (see the shared test vectors). `appVersion` (optional) is checked against the token's
 * `maxAppVersion`. Grace (`graceUntil`) and expired-but-kept licenses (`expired: true`) need nothing extra: the server sets
 * `expiresAt` to the end of grace, or leaves it out.
 */
export function evaluate(
  payload: LicensePayload | null, product: string, machine: Fingerprint, now: Date, lastSeen: Date | null, appVersion?: string | null,
): LicenseStatus {
  if (!payload) return 'InvalidSignature'
  if (payload.product.toLowerCase() !== product.toLowerCase()) return 'WrongProduct'
  if (!fingerprintMatches(payload.fingerprint, machine, payload.matching)) return 'WrongMachine'
  if (payload.suspended) return 'Suspended'
  if (!appVersionAllowed(payload.maxAppVersion, appVersion)) return 'AppVersionNotAllowed'
  if (!lastSeen) return 'Unverified'
  const t = now.getTime()
  if (t + ISSUED_AT_TOLERANCE_MS < Date.parse(payload.issuedAt) || t + CLOCK_TOLERANCE_MS < lastSeen.getTime()) return 'ClockTampered'
  if (payload.expiresAt && t >= Date.parse(payload.expiresAt)) return 'Expired'
  if (t >= Date.parse(payload.offlineUntil)) return 'OfflineTooLong'
  return 'Valid'
}

/** Tamper-evident "last run" record: `{epochMs}.{hmac}` keyed to the product and device. */
export function encodeRunHistory(at: Date, vendor: string, product: string, machine: Fingerprint): string {
  const ms = String(at.getTime())
  return `${ms}.${historyMac(ms, vendor, product, machine)}`
}

export function decodeRunHistory(value: string | null | undefined, vendor: string, product: string, machine: Fingerprint): Date | null {
  const parts = value?.trim().split('.')
  if (!parts || parts.length !== 2 || !/^\d{1,15}$/.test(parts[0])) return null
  const expected = Buffer.from(historyMac(parts[0], vendor, product, machine))
  const actual = Buffer.from(parts[1])
  if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) return null
  return new Date(Number(parts[0]))
}

function historyMac(ms: string, vendor: string, product: string, machine: Fingerprint): string {
  const key = createHash('sha256').update(`${vendor}:run-history:${product}:${machine.machineId}:${machine.boardId}`).digest()
  return createHmac('sha256', key).update(ms).digest('hex').slice(0, 32).toUpperCase()
}
