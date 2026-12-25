import { createHash, type KeyObject } from 'node:crypto'
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { homedir, hostname, platform } from 'node:os'
import { join } from 'node:path'
import {
  decodeRunHistory,
  encodeRunHistory,
  ERROR_CODES,
  errorMessage,
  evaluate,
  fingerprintMatches,
  importPublicKey,
  REVOKING_CODES,
  verifyToken,
  type Fingerprint,
  type LicensePayload,
  type LicenseStatus,
} from './core.js'
import { collectFingerprint } from './fingerprint.js'
import { detectVirtualMachine, isVirtualMachine as detectVirtualMachineSync } from './vm.js'

export interface LicenseClientOptions {
  /** Base URL of the licensing service, e.g. https://api.licenserail.com */
  serverUrl: string
  /** The product code from the dashboard. */
  product: string
  /** Your organization ID from the dashboard (ten_...; part of every device identity). */
  vendor: string
  /** The environment's public key (PEM); verifies license files offline. */
  publicKeyPem: string
  /** The environment's signing key id (public, shown with the public key); needed only for startTrial(). */
  keyId?: string
  /** Where the license file and run history live; default: a per-user folder. */
  storageDir?: string
  /** The app's version: sent to the server and checked offline against the license's maxAppVersion. */
  appVersion?: string
  /** Refresh online on every check() (default false: only when the token says it is due). */
  refreshOnStartup?: boolean
  /** Request timeout in milliseconds (default 10 s). */
  timeoutMs?: number
  /** Overrides device fingerprinting (tests, custom hardware ids); `includeDiskId` and `includeBoardId` then have no effect. */
  fingerprint?: () => Fingerprint
  /** Overrides the clock (tests). */
  now?: () => Date
  /** Overrides fetch (tests, proxies). */
  fetch?: typeof fetch
  machineName?: string
  /** Overrides virtual machine detection: a fixed answer, or your own detector (it may return a promise; null = not detected). */
  virtualMachine?: boolean | (() => boolean | null | Promise<boolean | null>)
  /** Detect virtual machines and containers and send the result (default true). false: `virtualMachine` is not sent. */
  detectVirtualMachine?: boolean
  /**
   * Send the computer's host name as the device name when the app passes none (default true). false: no device name is sent
   * unless the app passes one (`machineName` here or in `activate()`), and the dashboard shows a new device as "Unknown" (a
   * device already registered keeps the name it had).
   */
  sendMachineName?: boolean
  /**
   * Read the disk (system volume) identifier into the fingerprint (default true). false: it is not read (no command runs and no
   * file is read for it) and "none" is sent instead. Decide before you ship: turning the board ID off on a device that is already
   * activated (or turning either one off under the strict matching strategy) makes it stop matching (`wrong_machine`); deactivate
   * first, then activate again. With the disk ID off and no board ID (`includeBoardId` false too, or one the device can't read,
   * e.g. Linux without root), the device is identified only by machine ID and host name; if either is missing, activation fails
   * with `device_not_identified`. No effect with a custom `fingerprint`.
   */
  includeDiskId?: boolean
  /**
   * Collect the board (SMBIOS / platform UUID) identifier into the fingerprint (default true). false: it isn't collected or sent
   * (on macOS the system query that gives the serial number also returns it, and the SDK discards it) and "none" is sent instead.
   * Decide before you ship: turning the board ID off on a device that is already activated (or turning either one off under the
   * strict matching strategy) makes it stop matching (`wrong_machine`); deactivate first, then activate again. With the disk ID
   * off too, the device is identified only by machine ID and host name (see `includeDiskId`). No effect with a custom `fingerprint`.
   */
  includeBoardId?: boolean
  /** Don't write the "Test license" warning (default false: written once per process with console.warn, to stderr). */
  suppressTestLicenseWarning?: boolean
}

export interface ActivationResult {
  success: boolean
  errorCode?: string
  message: string
  /** On rate_limited (429): the seconds the server asked to wait (its Retry-After header). */
  retryAfterSeconds?: number
}

/** Result of consume(): the license's use counter after the use, or why it was refused. */
export interface UseResult {
  success: boolean
  uses?: number
  maxUses?: number
  errorCode?: string
  message: string
  /** On rate_limited (429): the seconds the server asked to wait (its Retry-After header). */
  retryAfterSeconds?: number
}

export interface CheckResult {
  status: LicenseStatus
  valid: boolean
  license: License | null
}

const notIdentified: ActivationResult = {
  success: false, errorCode: 'device_not_identified', message: "This device can't be identified, so a license can't be activated on it.",
}
const offline = (message = 'Could not connect to the license server.'): ActivationResult => ({ success: false, errorCode: ERROR_CODES.network, message })

/** Read-only view of the current license. */
export class License {
  constructor(readonly payload: LicensePayload) {}
  get key() { return this.payload.licenseKey }
  get customer() { return this.payload.customer }
  get kind() { return this.payload.kind }
  /**
   * What the offline check enforces: the end of grace when the license has grace days; null when perpetual or when the expiration
   * strategy keeps the license working after expiry. Show licenseExpiresAt to the user instead.
   */
  get expiresAt(): Date | null { return this.payload.expiresAt ? new Date(this.payload.expiresAt) : null }
  /** The license's own expiry, for showing to the user (null = perpetual); never enforced. */
  get licenseExpiresAt(): Date | null { return this.payload.licenseExpiresAt ? new Date(this.payload.licenseExpiresAt) : null }
  get offlineUntil(): Date { return new Date(this.payload.offlineUntil) }
  get isTest() { return this.payload.test === true }
  get isFloating() { return this.payload.floating === true }
  get features(): string[] { return this.payload.entitlements ?? [] }
  get metadata(): Record<string, unknown> { return this.payload.metadata ?? {} }
  hasFeature(code: string): boolean { return this.features.includes(code) }
  /**
   * A keyless trial (startTrial()): the token says `trial: true`. A keyed license of kind "trial" is an ordinary license (see
   * `kind`): it refreshes and deactivates on the server.
   */
  get isTrial() { return this.payload.trial === true }
  /** Device matching applied offline: 'default', 'strict' or 'loose'. */
  get matching(): string { return this.payload.matching ?? 'default' }
  /** The newest app version this license may run; null = any. */
  get maxAppVersion(): string | null { return this.payload.maxAppVersion ?? null }
  /** The license has expired but keeps working (expiration strategy maintain or allow); show a renewal notice. */
  get isExpired() { return this.payload.expired === true }
  /** The license expired and works until graceUntil (grace period). */
  get isInGrace() { return !!this.payload.graceUntil }
  get graceUntil(): Date | null { return this.payload.graceUntil ? new Date(this.payload.graceUntil) : null }
  /** Floating: the seat is borrowed for offline use until this time. */
  get borrowedUntil(): Date | null { return this.payload.borrowedUntil ? new Date(this.payload.borrowedUntil) : null }
  get isBorrowed() { return !!this.payload.borrowedUntil }
  /** Use counting: the license's limit, and the uses when the token was issued. */
  get maxUses(): number | null { return this.payload.maxUses ?? null }
  get uses(): number | null { return this.payload.uses ?? null }
  /** More devices are active than the license's seats (overdraft). */
  get isOverage() { return this.payload.overage === true }
}

const messages: Record<LicenseStatus, string> = {
  Valid: 'The license is valid.',
  Missing: 'No license is activated on this device.',
  InvalidSignature: 'The license file is invalid. Activate it again.',
  WrongProduct: 'The license is for another product.',
  WrongMachine: 'The license belongs to another device.',
  Expired: 'The license has expired.',
  OfflineTooLong: 'Connect to the internet to verify the license.',
  ClockTampered: "The device's clock looks wrong. Correct it and connect to the internet.",
  Unverified: 'Connect to the internet to verify the license.',
  Suspended: 'The license has been suspended.',
  AppVersionNotAllowed: 'This version of the app is newer than the license covers. Contact your software vendor to upgrade.',
}

type Reply = {
  ok: boolean; status: number; token?: string; json?: Record<string, unknown>; error?: { code: string; message: string }; retryAfterSeconds?: number
}

/** A refused request as a result: the server's code and message (or the fallback text), and Retry-After when it was sent. */
function refused(r: Reply): ActivationResult & UseResult {
  return {
    success: false, errorCode: r.error?.code, message: r.error?.message ?? `Server error (${r.status}).`,
    ...(r.retryAfterSeconds !== undefined ? { retryAfterSeconds: r.retryAfterSeconds } : {}),
  }
}

/**
 * The licensing client for a vendor's app: offline verification on every start, online refresh when due, activation,
 * deactivation, keyless trials, floating leases (with borrowing) and use counting. Never put an API key in client code; this
 * class needs only the public key.
 */
export class LicenseClient {
  private readonly options: Required<Pick<LicenseClientOptions, 'serverUrl' | 'vendor' | 'product' | 'timeoutMs'>> & LicenseClientOptions
  private readonly key: KeyObject
  private readonly dir: string
  private fp: Fingerprint | null = null
  private heartbeat: ReturnType<typeof setInterval> | null = null
  /** The token the server last refused with license_expired, and when: kept, but Expired until a fresh token replaces it. */
  private expired: { token: string; at: number } | null = null
  /** The last message from the server (e.g. why a license was removed). */
  lastServerMessage: string | null = null
  /**
   * Why the last refresh (also the one check() makes) failed: the server's code, or `network` when the server couldn't be
   * reached; null after a successful refresh.
   */
  lastErrorCode: string | null = null

  constructor(options: LicenseClientOptions) {
    if (!options.serverUrl || !options.vendor || !options.product || !options.publicKeyPem)
      throw new Error('serverUrl, vendor, product and publicKeyPem are required.')
    this.options = { timeoutMs: 10_000, ...options, serverUrl: options.serverUrl.replace(/\/+$/, '') }
    this.key = importPublicKey(options.publicKeyPem)
    this.dir = options.storageDir ?? defaultStorageDir(options.product)
  }

  private now(): Date { return this.options.now?.() ?? new Date() }
  /** The device clock (UTC, ISO 8601) sent as `clientTime`; the server refuses requests whose clock is too far off. */
  private clientTime(): string { return this.now().toISOString() }
  private fingerprint(): Fingerprint { return (this.fp ??= this.options.fingerprint?.() ??
    collectFingerprint(this.options.vendor, this.options.product, { includeDiskId: this.options.includeDiskId, includeBoardId: this.options.includeBoardId })) }
  /** Whether a license for this device would match it again; if not, activating would only use up a seat. */
  private identified(): boolean { return fingerprintMatches(this.fingerprint(), this.fingerprint()) }
  private get tokenPath() { return join(this.dir, 'license.lic') }
  private get historyPath() { return join(this.dir, 'license.seen') }
  private get expiredPath() { return join(this.dir, 'license.expired') }

  /**
   * What requests carry as `virtualMachine`: null (not sent) when detection is off (and no answer is set) or couldn't tell. The
   * probe runs once per process without blocking (a child process with a 5-second limit); requests await the cached result.
   */
  private async virtualMachineField(): Promise<boolean | null> {
    const o = this.options.virtualMachine
    if (typeof o === 'boolean') return o
    try {
      if (typeof o === 'function') return (await o()) ?? null
      return this.options.detectVirtualMachine === false ? null : await detectVirtualMachine()
    } catch {
      return null
    }
  }

  /**
   * Starts virtual machine detection in the background and returns at once, so the first activate, checkout or trial doesn't
   * wait for it. Optional: without it the probe starts at the first activate, checkout or trial (which then waits for it, at
   * most the 5-second probe limit). It never runs at app start or in the constructor. Runs once per process; does nothing when
   * detection is off or the `virtualMachine` option gives the answer.
   */
  warmUpVirtualMachineDetection(): void {
    if (this.options.virtualMachine !== undefined || this.options.detectVirtualMachine === false) return
    void detectVirtualMachine().catch(() => null)
  }

  /**
   * Whether the app runs in a virtual machine or container (best effort): the `virtualMachine` option if set, otherwise
   * detected (false when detection is off or failed). Sent with activations, floating checkouts and trials.
   */
  async isVirtualMachineAsync(): Promise<boolean> { return (await this.virtualMachineField()) === true }

  /**
   * Synchronous form of isVirtualMachineAsync(). Never starts a second probe: returns the cached result once detection has
   * finished, and false while the asynchronous probe is still running. Blocks only before the first detection has started (up
   * to 5 seconds, once per process). A custom detector that returns a promise counts as false here.
   * @deprecated Use isVirtualMachineAsync().
   */
  isVirtualMachine(): boolean {
    const o = this.options.virtualMachine
    if (typeof o === 'boolean') return o
    if (typeof o === 'function') { const v = o(); return v === true }
    return this.options.detectVirtualMachine === false ? false : detectVirtualMachineSync()
  }

  /** The current license after the last check, or null. */
  get license(): License | null {
    const p = this.readPayload()
    return p ? new License(p) : null
  }

  /** Offline evaluation only (no network). */
  evaluateLocal(): CheckResult {
    const token = this.read(this.tokenPath)
    if (!token) return { status: 'Missing', valid: false, license: null }
    const payload = verifyToken(token, this.key)
    const lastSeen = decodeRunHistory(this.read(this.historyPath), this.options.vendor, this.options.product, this.fingerprint())
    const now = this.now()
    if (!this.expired) {
      const at = this.storedExpiredAnswer(token)
      if (at !== null) this.expired = { token, at }   // refused as expired before this process started
    }
    let status = evaluate(payload, this.options.product, this.fingerprint(), now, lastSeen, this.options.appVersion)
    if (status === 'Valid' && token === this.expired?.token) status = 'Expired'   // the server said license_expired: valid after a renewal
    if ((status === 'Valid' || status === 'Expired' || status === 'OfflineTooLong') && (!lastSeen || now > lastSeen))
      this.write(this.historyPath, encodeRunHistory(now, this.options.vendor, this.options.product, this.fingerprint()))
    if (payload?.test && !this.options.suppressTestLicenseWarning && !warnedTest) {
      warnedTest = true
      console.warn('[licenserail] Test license: not for production use.')
    }
    return { status, valid: status === 'Valid', license: payload ? new License(payload) : null }
  }

  /** Call on startup: evaluates offline and refreshes online when due or when only the server can clear the state. */
  async check(): Promise<CheckResult> {
    let result = this.evaluateLocal()
    if (result.license?.payload.trial === true) return result   // trials are never refreshed; startTrial() asks again
    const due = result.valid && (this.options.refreshOnStartup || this.now() >= new Date(result.license!.payload.refreshAfter))
    if (this.expiredAndAskedRecently(result)) return result   // license_expired: asked again at most hourly
    if (due || ['Expired', 'Suspended', 'OfflineTooLong', 'ClockTampered', 'Unverified', 'AppVersionNotAllowed'].includes(result.status)) {
      try {
        await this.refresh(result.status === 'ClockTampered' ? ['clock_rollback'] : result.status === 'Unverified' ? ['history_missing'] : undefined)
      } catch {
        this.lastErrorCode = ERROR_CODES.network   // offline: the local result stands until offlineUntil
      }
      result = this.evaluateLocal()
    }
    return result
  }

  /** The device name to send: the app's own, else the host name unless `sendMachineName` is false (then left out). */
  private machineName(name?: string): string | undefined {
    return name ?? this.options.machineName ?? (this.options.sendMachineName === false ? undefined : hostname())
  }

  private async activationBody(licenseKey: string, machineName?: string) {
    const virtualMachine = await this.virtualMachineField()
    return {
      licenseKey: licenseKey.trim(), product: this.options.product, fingerprint: this.fingerprint(),
      machineName: this.machineName(machineName), appVersion: this.options.appVersion ?? null,
      virtualMachine, clientTime: this.clientTime(),
      // With it the server refuses a key of the other environment (Test or Live) before it takes a seat.
      publicKey: this.key.export({ type: 'spki', format: 'der' }).toString('base64'),
    }
  }

  /** Activates `licenseKey` on this device (or checks out a floating lease if the license is floating). */
  async activate(licenseKey: string, machineName?: string): Promise<ActivationResult> {
    if (!licenseKey?.trim()) return { success: false, errorCode: 'bad_request', message: 'Enter the license key.' }
    if (!this.identified()) return notIdentified
    const body = await this.activationBody(licenseKey, machineName)
    let r = await this.post('/api/client/v2/activate', body).catch(() => null)
    if (r && !r.ok && r.error?.code === 'bad_request' && /floating/i.test(r.error.message)) r = await this.post('/api/client/v2/floating/checkout', body).catch(() => null)
    if (!r) return offline()
    if (!r.ok) return refused(r)
    if (!this.saveIfValid(r.token!)) return { success: false, errorCode: 'invalid_token', message: 'The server returned an invalid license.' }
    const result = this.evaluateLocal()
    if (result.license?.isFloating) this.startHeartbeat()
    return result.valid ? { success: true, message: 'The license has been activated.' } : { success: false, errorCode: result.status, message: messages[result.status] }
  }

  /** Checks out a floating seat and keeps it alive with heartbeats until release(). */
  async checkout(licenseKey: string): Promise<ActivationResult> {
    if (!this.identified()) return notIdentified
    const r = await this.post('/api/client/v2/floating/checkout', await this.activationBody(licenseKey)).catch(() => null)
    if (!r) return offline()
    if (!r.ok) return refused(r)
    // As in activate(): a token this app's public key doesn't verify (a key of the other environment) is no license.
    if (!this.saveIfValid(r.token!)) return { success: false, errorCode: 'invalid_token', message: 'The server returned an invalid license.' }
    this.startHeartbeat()
    const result = this.evaluateLocal()
    return result.valid ? { success: true, message: 'Floating license checked out.' } : { success: false, errorCode: result.status, message: messages[result.status] }
  }

  /**
   * Starts this device's keyless trial, or gets the running one back (the server keeps one trial per device and product). Needs
   * the `keyId` option. The trial token is stored and checked like a license (kind "trial"); it is never refreshed.
   */
  async startTrial(): Promise<ActivationResult> {
    if (!this.options.keyId) return { success: false, errorCode: 'bad_request', message: "Set keyId (the environment's signing key id) to start trials." }
    if (!this.identified()) return { ...notIdentified, message: "This device can't be identified, so a trial can't start on it." }
    const virtualMachine = await this.virtualMachineField()
    const r = await this.post('/api/client/v2/trial', {
      keyId: this.options.keyId, product: this.options.product, fingerprint: this.fingerprint(),
      machineName: this.machineName(), appVersion: this.options.appVersion ?? null,
      virtualMachine, clientTime: this.clientTime(),
    }).catch(() => null)
    if (!r) return offline()
    if (!r.ok) return refused(r)
    if (!this.saveIfValid(r.token!)) return { success: false, errorCode: 'invalid_token', message: 'The server returned an invalid license.' }
    const result = this.evaluateLocal()
    return result.valid ? { success: true, message: 'The trial has started.' } : { success: false, errorCode: result.status, message: messages[result.status] }
  }

  /**
   * Floating: keeps this device's seat for offline use for `hours` (up to the license's limit). Return it early with
   * returnBorrow() (the same as release()). Refused without a request with `no_license` when there is no license and
   * `borrow_not_allowed` when it isn't a checked-out floating license; a keyless trial gets `bad_request` (it is never sent to the
   * server). The license file is removed only on a revoking code or lease_expired; other refusals keep it.
   */
  async borrow(hours: number): Promise<ActivationResult> {
    if (!Number.isInteger(hours) || hours < 1) return { success: false, errorCode: 'bad_request', message: 'Borrow for a whole number of hours (at least 1).' }
    const token = this.read(this.tokenPath)
    if (!token) return { success: false, errorCode: ERROR_CODES.noLicense, message: 'There is no license on this device.' }
    const payload = verifyToken(token, this.key)
    if (payload?.trial === true) return { success: false, errorCode: 'bad_request', message: "A trial can't be borrowed." }
    if (payload?.floating !== true)
      return { success: false, errorCode: ERROR_CODES.borrowNotAllowed, message: 'Only a checked-out floating license can be borrowed.' }
    const r = await this.post('/api/client/v2/floating/borrow', {
      token, fingerprint: this.fingerprint(), hours, appVersion: this.options.appVersion ?? null, clientTime: this.clientTime(),
    }).catch(() => null)
    if (!r) return offline('Borrowing a license needs an internet connection.')
    if (!r.ok) {
      if (removesLicense(r)) {
        this.stopHeartbeat()
        this.clear()
        this.lastServerMessage = r.error!.message
      }
      this.keepIfExpired(r, token)
      return refused(r)
    }
    if (!this.saveIfValid(r.token!)) return { success: false, errorCode: 'invalid_token', message: 'The server returned an invalid license.' }
    const result = this.evaluateLocal()
    return result.valid
      ? { success: true, message: `The license is borrowed until ${result.license?.borrowedUntil?.toISOString() ?? '?'}.` }
      : { success: false, errorCode: result.status, message: messages[result.status] }
  }

  /**
   * Licenses with a use limit: consumes `count` uses on the server; refused with use_limit_reached when they are used up. A count
   * below 1 is refused with `bad_request` and no license with `no_license`, both without a request; so is a keyless trial
   * (`bad_request`: it is never sent to the server). The license file is removed only on a revoking code or lease_expired; any
   * other refusal keeps it.
   */
  async consume(count = 1): Promise<UseResult> {
    if (!Number.isInteger(count) || count < 1) return { success: false, errorCode: 'bad_request', message: 'Consume a whole number of uses (at least 1).' }
    const token = this.read(this.tokenPath)
    if (!token) return { success: false, errorCode: ERROR_CODES.noLicense, message: 'There is no license on this device.' }
    if (verifyToken(token, this.key)?.trial === true) return { success: false, errorCode: 'bad_request', message: 'A trial has no uses to consume.' }
    const r = await this.post('/api/client/v2/use', { token, fingerprint: this.fingerprint(), count }).catch(() => null)
    if (!r) return { success: false, errorCode: ERROR_CODES.network, message: 'Could not connect to the license server.' }
    if (!r.ok) {
      if (removesLicense(r)) {
        this.stopHeartbeat()
        this.clear()
        this.lastServerMessage = r.error!.message
      }
      this.keepIfExpired(r, token)
      return refused(r)
    }
    const uses = typeof r.json?.uses === 'number' ? r.json.uses : undefined
    const maxUses = typeof r.json?.maxUses === 'number' ? r.json.maxUses : undefined
    return { success: true, uses, maxUses, message: `${uses} of ${maxUses} uses.` }
  }

  /** Releases a floating seat (also returns a borrowed seat early). */
  async release(): Promise<ActivationResult> {
    this.stopHeartbeat()
    return this.deactivate()
  }

  /**
   * Returns a borrowed floating seat early (releases the seat of a floating license). On a node-locked license or a keyless trial
   * it returns `borrow_not_allowed` without a request, so it can never use up a deactivation. Without a license it succeeds.
   */
  async returnBorrow(): Promise<ActivationResult> {
    const token = this.read(this.tokenPath)
    if (!token) return { success: true, message: 'There is no license on this device.' }
    const payload = verifyToken(token, this.key)
    if (payload?.floating !== true || payload.trial === true)
      return { success: false, errorCode: ERROR_CODES.borrowNotAllowed, message: 'Only a floating license can be borrowed and returned.' }
    return this.release()
  }

  /** Removes the license from this device and frees its seat on the server. */
  async deactivate(): Promise<ActivationResult> {
    this.stopHeartbeat()
    const token = this.read(this.tokenPath)
    if (!token) return { success: true, message: 'There is no license on this device.' }
    const payload = verifyToken(token, this.key)
    if (payload?.trial === true) {
      this.clear()   // a trial has no seat to free
      return { success: true, message: 'The license has been removed from this device.' }
    }
    const floating = payload?.floating === true
    const r = await this.post(floating ? '/api/client/v2/floating/release' : '/api/client/v2/deactivate', { token, fingerprint: this.fingerprint() }).catch(() => null)
    if (!r) return offline('Removing the license needs an internet connection.')
    if (!r.ok && !(r.error && REVOKING_CODES.has(r.error.code)))
      return refused(r)
    this.clear()
    return r.ok || r.error?.code !== 'wrong_machine'
      ? { success: true, message: 'The license has been removed from this device.' }
      : { success: false, errorCode: 'wrong_machine', message: r.error!.message }
  }

  /** Asks the server for a fresh token now (floating licenses: a heartbeat). A keyless trial is never sent: it stays as it is. */
  async refresh(anomalies?: string[]): Promise<void> {
    const token = this.read(this.tokenPath)
    if (!token) return
    const payload = verifyToken(token, this.key)
    if (payload?.trial === true) return
    const floating = payload?.floating === true
    const r = await this.post(floating ? '/api/client/v2/floating/heartbeat' : '/api/client/v2/refresh',
      { token, fingerprint: this.fingerprint(), appVersion: this.options.appVersion ?? null, anomalies: anomalies ?? null, clientTime: this.clientTime() })
    this.lastErrorCode = r.ok ? null : r.error?.code ?? ERROR_CODES.network   // no code: not the license server's answer
    if (r.ok) {
      this.saveIfValid(r.token!)
      // A suspension comes as a signed token, not an error: name it, so the app can say why (both were empty), and clear
      // an older message once the license is fine again (it stayed after a successful refresh).
      const suspended = verifyToken(r.token!, this.key)?.suspended === true
      this.lastErrorCode = suspended ? ERROR_CODES.licenseSuspended : null
      this.lastServerMessage = suspended ? errorMessage(ERROR_CODES.licenseSuspended) : null
    } else if (removesLicense(r)) {
      this.clear()
      this.lastServerMessage = r.error!.message
    } else if (r.error) {
      this.lastServerMessage = r.error.message   // e.g. clock_offset or app_version_not_allowed: the license stays
      this.keepIfExpired(r, token)
    }
  }

  /**
   * license_expired keeps the license (the device stays activated on the server) but marks this token Expired, so the app is
   * told and the next check refreshes again; a renewal is picked up by that refresh without entering the key.
   */
  private keepIfExpired(r: Reply, token: string): void {
    if (r.error?.code !== ERROR_CODES.licenseExpired) return
    this.expired = { token, at: this.now().getTime() }
    this.lastServerMessage = r.error.message
    // Kept next to the license, so a restart doesn't turn the refused token Valid again until refreshAfter (2026-12-04).
    this.write(this.expiredPath, JSON.stringify({ token: tokenHash(token), at: Math.floor(this.expired.at / 1000) }))
  }

  /** When the stored token was refused with license_expired (ms), from license.expired; null for another token. */
  private storedExpiredAnswer(token: string): number | null {
    try {
      const raw = this.read(this.expiredPath)
      if (!raw) return null
      const d = JSON.parse(raw)
      return d?.token === tokenHash(token) && Number.isInteger(d.at) ? d.at * 1000 : null
    } catch {
      return null
    }
  }

  /**
   * Expired after a license_expired answer for this very token less than EXPIRED_RETRY_MS ago: check() doesn't ask the server
   * again yet. A fresh token (refresh, activation) ends it; refresh() itself is never held back.
   */
  private expiredAndAskedRecently(result: CheckResult): boolean {
    return result.status === 'Expired' && !!this.expired && this.expired.token === this.read(this.tokenPath)
      && this.now().getTime() - this.expired.at < EXPIRED_RETRY_MS
  }

  /** A user-facing sentence for a status. */
  message(status: LicenseStatus): string {
    return status === 'Missing' && this.lastServerMessage ? this.lastServerMessage : messages[status]
  }

  private startHeartbeat() {
    this.stopHeartbeat()
    const payload = this.readPayload()
    if (!payload?.floating) return
    const half = Math.max(30_000, (Date.parse(payload.offlineUntil) - Date.parse(payload.issuedAt)) / 2)
    this.heartbeat = setInterval(() => void this.refresh().catch(() => undefined), half)
    this.heartbeat.unref?.()
  }

  private stopHeartbeat() {
    if (this.heartbeat) clearInterval(this.heartbeat)
    this.heartbeat = null
  }

  private async post(path: string, body: unknown): Promise<Reply> {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), this.options.timeoutMs)
    try {
      const res = await (this.options.fetch ?? fetch)(this.options.serverUrl + path, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), signal: controller.signal,
      })
      const text = await res.text()
      const json = text ? JSON.parse(text) : {}
      if (res.ok) return { ok: true, status: res.status, token: json.token, json }
      const retryAfter = /^\s*\d+\s*$/.test(res.headers?.get?.('retry-after') ?? '') ? parseInt(res.headers.get('retry-after')!, 10) : undefined
      return {
        ok: false, status: res.status,
        // A refusal without a message gets the fallback text for its code.
        error: typeof json.code === 'string' && json.code ? { code: json.code, message: errorMessage(json.code, typeof json.message === 'string' ? json.message : null) } : undefined,
        ...(retryAfter !== undefined ? { retryAfterSeconds: retryAfter } : {}),
      }
    } finally {
      clearTimeout(timer)
    }
  }

  private saveIfValid(token: string): boolean {
    const payload = verifyToken(token, this.key)
    if (!payload || payload.product.toLowerCase() !== this.options.product.toLowerCase()) return false
    this.write(this.tokenPath, token)
    this.write(this.historyPath, encodeRunHistory(this.now(), this.options.vendor, this.options.product, this.fingerprint()))
    return true
  }

  private readPayload(): LicensePayload | null {
    const token = this.read(this.tokenPath)
    return token ? verifyToken(token, this.key) : null
  }

  private clear() {
    for (const p of [this.tokenPath, this.expiredPath]) rmSync(p, { force: true })
  }

  private read(path: string): string | null {
    try { return readFileSync(path, 'utf8').trim() || null } catch { return null }
  }

  // Only this user can read the files (the license key is in them): the folder 0700, each file written 0600 to a new name and
  // moved into place, so an existing file's wider mode, or a link planted under its name, is replaced rather than followed.
  private write(path: string, value: string) {
    mkdirSync(this.dir, { recursive: true, mode: 0o700 })
    const temp = path + '.' + process.pid + '.' + Math.random().toString(36).slice(2) + '.tmp'
    try {
      writeFileSync(temp, value, { encoding: 'utf8', mode: 0o600, flag: 'wx' })
      renameSync(temp, path)
    } catch (e) {
      rmSync(temp, { force: true })
      throw e
    }
  }
}

/** The one rule (refresh, consume, borrow) for removing the local license: a revoking code or lease_expired. */
/** After license_expired, check() asks the server again at most this often (until a fresh token arrives). */
const EXPIRED_RETRY_MS = 60 * 60 * 1000

/** The test-license warning is written once per process. */
let warnedTest = false

function tokenHash(token: string): string { return createHash('sha256').update(token, 'utf8').digest('hex') }

function removesLicense(r: Reply): boolean {
  return !!r.error && (REVOKING_CODES.has(r.error.code) || r.error.code === 'lease_expired')
}

function defaultStorageDir(product: string): string {
  const base = platform() === 'win32'
    ? process.env.LOCALAPPDATA ?? join(homedir(), 'AppData', 'Local')
    : platform() === 'darwin'
      ? join(homedir(), 'Library', 'Application Support')
      : process.env.XDG_DATA_HOME ?? join(homedir(), '.local', 'share')
  return join(base, 'licenserail', product)
}
