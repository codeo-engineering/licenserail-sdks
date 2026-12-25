// The error codes the license server returns, and the English fallback message for each (the same text in every LicenseRail
// SDK). The server's own message is shown when the response has one; these are used only when it is missing.

/** Fallback message for each server error code, plus the SDK's own codes (`network`, `no_license`). */
export const ERROR_MESSAGES: Readonly<Record<string, string>> = {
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
  /** Returned by the SDK: the license server couldn't be reached, or the answer wasn't the license server's. */
  network: 'Could not connect to the license server.',
  /** Returned by the SDK without a request: there is no license on this device (borrow, consume). */
  no_license: 'There is no license on this device.',
}

/** The server's message when it sent one, otherwise the fallback text for `code` ("Server error." for an unknown code). */
export function errorMessage(code: string | null | undefined, serverMessage?: string | null): string {
  if (serverMessage) return serverMessage
  return (code && Object.prototype.hasOwnProperty.call(ERROR_MESSAGES, code) ? ERROR_MESSAGES[code] : undefined) ?? 'Server error.'
}

/** Seconds from a Retry-After header (delay-seconds form, as the license server sends it on 429); undefined otherwise. */
export function parseRetryAfter(value: string | number | null | undefined): number | undefined {
  if (typeof value === 'number') return Number.isFinite(value) && value >= 0 ? Math.floor(value) : undefined
  if (typeof value !== 'string' || !/^\s*\d+\s*$/.test(value)) return undefined
  return parseInt(value, 10)
}
