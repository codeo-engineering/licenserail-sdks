import { fingerprintMatches } from './fingerprint.js'
import type { Fingerprint, LicensePayload } from './token.js'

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

const CLOCK_TOLERANCE_MS = 10 * 60 * 1000
const ISSUED_AT_TOLERANCE_MS = 24 * 60 * 60 * 1000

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
  const core = (/^[0-9.]*/.exec(trimVersion(v).replace(/^[vV]+/, '')) as RegExpExecArray)[0]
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
    const d = (i < x.length ? x[i] : 0) - (i < y.length ? y[i] : 0)
    if (d !== 0) return d < 0 ? -1 : 1
  }
  return 0
}

/** Whether `appVersion` may run under a license limited to `maxAppVersion` (unknown or missing versions aren't refused). */
export function appVersionAllowed(maxAppVersion: string | null | undefined, appVersion: string | null | undefined): boolean {
  return !isVersion(maxAppVersion) || !isVersion(appVersion) || compareVersions(appVersion, maxAppVersion) <= 0
}

/**
 * The offline check, identical in every SDK (shared test vectors). `lastSeen` is the last time the app ran with this license;
 * without one the license is Unverified until the next online check. `appVersion` (optional) is checked against the token's
 * `maxAppVersion`; the token's `matching` is applied to the device. Grace (`graceUntil`) and expired-but-kept licenses
 * (`expired: true`) need nothing extra: the server sets `expiresAt` to the end of grace, or leaves it out.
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

/** What an app needs to show and gate features, read from a verified payload. */
export interface LicenseSummary {
  /** A keyless trial: the token says `trial: true`. A keyed license of kind "trial" is an ordinary license. */
  isTrial: boolean
  isTest: boolean
  /** What the offline check enforces (end of grace; null when perpetual or when the strategy keeps the license working). */
  expiresAt: Date | null
  /** The license's own expiry, for showing to the user (null = perpetual); never enforced. */
  licenseExpiresAt: Date | null
  entitlements: string[]
  metadata: Record<string, unknown>
  maxHostUsers: number | null
  hostUserPolicy: string | null
  /** True when the server flagged the host user limit (policy "warn"), or `hostUsers` is above the limit. */
  hostUsersOverLimit: boolean
  /** Device matching applied offline: 'default', 'strict' or 'loose'. */
  matching: string
  /** The newest app version this license may run; null = any. */
  maxAppVersion: string | null
  /** The license has expired but keeps working (expiration strategy maintain or allow): show a renewal notice. */
  expired: boolean
  /** The license expired and works until graceUntil (grace period). */
  inGrace: boolean
  graceUntil: Date | null
  /** Floating: the seat is borrowed for offline use until this time. */
  borrowedUntil: Date | null
  /** Use counting: the license's limit, and the uses when the token was issued. */
  maxUses: number | null
  uses: number | null
  /** More devices or installations are active than the license's seats (overdraft). */
  overage: boolean
}

export function summarize(payload: LicensePayload, hostUsers?: number | null): LicenseSummary {
  const max = typeof payload.maxHostUsers === 'number' ? payload.maxHostUsers : null
  return {
    isTrial: payload.trial === true,
    isTest: payload.test === true,
    expiresAt: payload.expiresAt ? new Date(payload.expiresAt) : null,
    licenseExpiresAt: payload.licenseExpiresAt ? new Date(payload.licenseExpiresAt) : null,
    entitlements: payload.entitlements ?? [],
    metadata: payload.metadata ?? {},
    maxHostUsers: max,
    hostUserPolicy: max === null ? null : (payload.hostUserPolicy ?? 'block'),
    hostUsersOverLimit: payload.hostUsersExceeded === true || (max !== null && typeof hostUsers === 'number' && hostUsers > max),
    matching: typeof payload.matching === 'string' ? payload.matching : 'default',
    maxAppVersion: typeof payload.maxAppVersion === 'string' ? payload.maxAppVersion : null,
    expired: payload.expired === true,
    inGrace: !!payload.graceUntil,
    graceUntil: payload.graceUntil ? new Date(payload.graceUntil) : null,
    borrowedUntil: payload.borrowedUntil ? new Date(payload.borrowedUntil) : null,
    maxUses: typeof payload.maxUses === 'number' ? payload.maxUses : null,
    uses: typeof payload.uses === 'number' ? payload.uses : null,
    overage: payload.overage === true,
  }
}

export const hasFeature = (payload: LicensePayload, code: string) => (payload.entitlements ?? []).indexOf(code) >= 0
