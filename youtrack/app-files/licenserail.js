// LicenseRail for YouTrack apps: license checks for your own handlers, plus the async functions that talk to the license
// server. Readable on purpose (JetBrains Marketplace rule: verify signed license data in readable code).
//
//   const licenserail = require('./licenserail');
//   exports.httpHandler = {
//     endpoints: [{ method: 'GET', path: 'report', handle(ctx) {
//       const license = licenserail.check(ctx);
//       if (!license.valid) { ctx.response.statusCode = 402; ctx.response.json({ error: 'license_required' }); return; }
//       ...
//     } }],
//     asyncFunctions: licenserail.asyncFunctions,   // lets check() schedule the daily refresh
//   };

const core = require('./licenserail-core');
const config = require('./licenserail-config');

const PROPERTY = {
  token: 'licenserailToken',
  lastSeen: 'licenserailLastSeen',
  installation: 'licenserailInstallation',
  baseUrls: 'licenserailBaseUrls',
  state: 'licenserailState',
};
const PLATFORM = 'youtrack';
const REFRESH = 'licenserailRefresh';
const RESPONSE = 'licenserailResponse';
const RELEASED = 'licenserailReleased';
const USED = 'licenserailUsed';
const LAST_SEEN_WRITE_MS = 60 * 60 * 1000;   // store "last run" at most hourly: few writes, enough for the clock check
const VERSION_RETRY_MS = 5 * 60 * 1000;      // AppVersionNotAllowed: refresh at once, but not more often than every 5 minutes
const EXPIRED_RETRY_MS = 60 * 60 * 1000;     // Expired: the license stays and is refreshed again at most hourly until renewed

function props(ctx) {
  return ctx.globalStorage.extensionProperties;
}

function readState(ctx) {
  try { return JSON.parse(props(ctx)[PROPERTY.state] || '{}'); } catch (e) { return {}; }
}

function writeState(ctx, change) {
  const next = Object.assign(readState(ctx), change);
  props(ctx)[PROPERTY.state] = JSON.stringify(next);
  return next;
}

/** The YouTrack instance's number of users (for licenses priced per user), or undefined if not available. */
function hostUsers() {
  try { return require('@jetbrains/youtrack-scripting-api/license').licenseInfo.currentUserCount; } catch (e) { return undefined; }
}

function installationId(ctx) {
  return props(ctx)[PROPERTY.installation] || null;
}

function fingerprint(ctx) {
  const id = installationId(ctx);
  return id ? core.installationFingerprint(config.vendor, config.product, PLATFORM, id) : null;
}

function target(ctx) {
  return { apiUrl: config.apiUrl, product: config.product, fingerprint: fingerprint(ctx) };
}

/**
 * Sends a request description with YouTrack's async HTTP (required for Marketplace apps). The response arrives later in the
 * named async function. With `withKey`, the license key from the secret setting goes in `Authorization: Bearer`.
 */
function send(ctx, request, callback, withKey) {
  const http = require('@jetbrains/youtrack-scripting-api/http');
  const connection = new http.Connection(config.apiUrl.replace(/\/+$/, ''), null, 20000);
  Object.keys(request.headers).forEach(function (name) { connection.addHeader(name, request.headers[name]); });
  if (withKey) connection.bearerAuth(ctx.settings.licenseKey);
  const path = request.url.substring(config.apiUrl.replace(/\/+$/, '').length);
  connection.postAsync(path, {}, request.body, callback);
}

/**
 * The license, checked offline from app storage (no network). `valid` is true for a valid license or trial.
 * Schedules the daily refresh when the token asks for it (needs `asyncFunctions: licenserail.asyncFunctions` in the
 * calling handler). When the app version is refused offline (AppVersionNotAllowed: the app was updated past the token's
 * maxAppVersion) it schedules a refresh at once (at most every 5 minutes), so an app updated before the license expires gets a
 * new cap without waiting a day. An Expired license is refreshed too, at most hourly: after license_expired the license stays
 * (the server keeps the installation activated), its status is Expired, and a renewal is picked up without the key. A keyless
 * trial is never refreshed.
 */
function check(ctx) {
  return inspect(ctx, true);
}

function inspect(ctx, scheduleRefresh) {
  const token = props(ctx)[PROPERTY.token];
  const fp = fingerprint(ctx);
  if (!token || !fp) return { valid: false, status: 'Missing', summary: null };
  const payload = core.verifyToken(token, config.publicKeyPem);
  const seenText = props(ctx)[PROPERTY.lastSeen];
  const lastSeen = seenText ? new Date(Number(seenText)) : null;
  const now = new Date();
  // The app version is checked against the license's maxAppVersion; the token's matching and expiry flags are applied too.
  let status = core.evaluate(payload, config.product, fp, now, lastSeen, config.appVersion);
  const state = readState(ctx);
  // The server said license_expired (kept as lastError until a fresh token clears it): not valid until a renewal.
  const serverExpired = !!state.lastError && state.lastError.code === 'license_expired';
  if (status === 'Valid' && serverExpired) status = 'Expired';
  if (status === 'Valid' && (!lastSeen || now.getTime() - lastSeen.getTime() > LAST_SEEN_WRITE_MS)) props(ctx)[PROPERTY.lastSeen] = String(now.getTime());
  if (payload) {
    const due = core.refreshDueAt(payload);   // null for a keyless trial: never refreshed
    const versionRefused = status === 'AppVersionNotAllowed' && due !== null && !versionRefreshedRecently(ctx, now);
    const expired = status === 'Expired';
    const expiredWaits = expired && serverExpired && happenedWithin(state.lastAttemptAt, now, EXPIRED_RETRY_MS);
    if (scheduleRefresh && due && !expiredWaits && (due.getTime() <= now.getTime() || versionRefused || expired)
        && typeof ctx.invokeAsync === 'function') {
      try {
        ctx.invokeAsync(REFRESH, 0, 'licenserail-refresh');
        if (versionRefused) writeState(ctx, { versionRefreshAt: now.toISOString() });
      } catch (e) { /* the calling handler doesn't declare the async functions */ }
    }
  }
  return { valid: status === 'Valid', status: status, summary: payload ? core.summarize(payload, hostUsers()) : null };
}

/** Whether a refused version already scheduled a refresh in the last few minutes (so it isn't sent on every check). */
function versionRefreshedRecently(ctx, now) {
  return happenedWithin(readState(ctx).versionRefreshAt, now, VERSION_RETRY_MS);
}

/** Whether the stored time (ISO text) lies within the last `ms` milliseconds. */
function happenedWithin(isoTime, now, ms) {
  const at = Date.parse(isoTime || '');
  return !isNaN(at) && now.getTime() - at >= 0 && now.getTime() - at < ms;
}

/** Feature flag from the license (entitlements set in LicenseRail). */
function hasFeature(ctx, code) {
  const license = inspect(ctx, false);
  return license.valid && license.summary.entitlements.indexOf(code) >= 0;
}

/** Addresses like https://acme.youtrack.cloud (scheme and host only), at most three. */
function cleanBaseUrls(baseUrls) {
  return (Array.isArray(baseUrls) ? baseUrls : [])
    .filter(function (u) { return typeof u === 'string' && /^https?:\/\/[^\s/]+$/.test(u); }).slice(0, 3);
}

/**
 * Remembers this YouTrack instance's id (read by the admin page from /api/config) and the addresses the page was opened from,
 * which a trial started later from the app's own code uses.
 */
function setInstallation(ctx, id, baseUrls) {
  if (typeof id !== 'string' || !/^[A-Za-z0-9-]{8,64}$/.test(id)) throw new Error('Invalid installation id.');
  if (props(ctx)[PROPERTY.installation] !== id) props(ctx)[PROPERTY.installation] = id;
  const urls = cleanBaseUrls(baseUrls);
  if (urls.length && props(ctx)[PROPERTY.baseUrls] !== urls.join(' ')) props(ctx)[PROPERTY.baseUrls] = urls.join(' ');
}

function common(ctx) {
  return { machineName: 'YouTrack', appVersion: config.appVersion, hostUsers: hostUsers() };
}

function activate(ctx) {
  const t = target(ctx);
  if (!t.fingerprint) throw new Error('Open the license page once so the app knows this YouTrack instance.');
  writeState(ctx, { pending: 'activate', lastAttemptAt: new Date().toISOString() });
  send(ctx, core.activateRequest(Object.assign(t, common(ctx), { publicKeyPem: config.publicKeyPem })), RESPONSE, true);
}

/**
 * Starts the keyless trial. LicenseRail asks this YouTrack instance for its id at its address before the trial starts, so the
 * instance must be reachable from the internet. Without baseUrls the addresses remembered from the License page are used.
 */
function startTrial(ctx, baseUrls) {
  const t = target(ctx);
  if (!t.fingerprint) throw new Error('Open the license page once so the app knows this YouTrack instance.');
  let urls = cleanBaseUrls(baseUrls);
  if (!urls.length) urls = cleanBaseUrls(String(props(ctx)[PROPERTY.baseUrls] || '').split(' '));
  writeState(ctx, { pending: 'trial', lastAttemptAt: new Date().toISOString() });
  send(ctx, core.trialRequest(Object.assign(t, common(ctx), {
    keyId: config.keyId, host: { instanceId: installationId(ctx), baseUrls: urls },
  })), RESPONSE, false);
}

function refresh(ctx) {
  const token = props(ctx)[PROPERTY.token];
  const t = target(ctx);
  if (!token || !t.fingerprint) return false;
  const payload = core.verifyToken(token, config.publicKeyPem);
  if (!payload || payload.trial === true) return false;   // only keyless trials (trial: true) are never refreshed
  writeState(ctx, { pending: 'refresh', lastAttemptAt: new Date().toISOString() });
  send(ctx, core.refreshRequest(Object.assign(t, { token: token, appVersion: config.appVersion, hostUsers: hostUsers(), floating: payload.floating === true })), RESPONSE, false);
  return true;
}

function deactivate(ctx) {
  const token = props(ctx)[PROPERTY.token];
  const t = target(ctx);
  const payload = token ? core.verifyToken(token, config.publicKeyPem) : null;
  if (!token || !t.fingerprint || !payload || payload.trial === true) {
    props(ctx)[PROPERTY.token] = null;
    writeState(ctx, { pending: null, lastError: null });
    return false;
  }
  writeState(ctx, { pending: 'deactivate', lastAttemptAt: new Date().toISOString() });
  send(ctx, core.deactivateRequest(Object.assign(t, { token: token, floating: payload.floating === true })), RELEASED, false);
  return true;
}

/**
 * Licenses with a use limit: consumes `count` uses (default 1) on the license server. Like refresh, the answer arrives later:
 * `status(ctx)` then shows `uses` / `maxUses`, or `lastError` (`use_limit_reached` when they are used up). Returns false
 * without a request when the count is not a whole number of at least 1 (`bad_request`) or there is no license
 * (`no_license`), or when it is a keyless trial (`bad_request`: a trial is never sent to the server); the reason is stored as
 * `lastError`. The license is removed only on a revoking code or lease_expired (the same rule as refresh); license_expired
 * keeps it, with the status Expired until a refresh brings a renewed token.
 */
function consume(ctx, count) {
  const n = count === undefined ? 1 : count;
  if (typeof n !== 'number' || n < 1 || Math.floor(n) !== n) {
    writeState(ctx, { lastError: { code: 'bad_request', message: 'Consume a whole number of uses (at least 1).' } });
    return false;
  }
  const token = props(ctx)[PROPERTY.token];
  const t = target(ctx);
  if (!token || !t.fingerprint) {
    writeState(ctx, { lastError: { code: 'no_license', message: 'There is no license on this YouTrack instance.' } });
    return false;
  }
  const payload = core.verifyToken(token, config.publicKeyPem);
  if (payload && payload.trial === true) {
    writeState(ctx, { lastError: { code: 'bad_request', message: 'A trial has no uses to consume.' } });
    return false;
  }
  writeState(ctx, { pending: 'consume', lastAttemptAt: new Date().toISOString() });
  send(ctx, core.consumeRequest(Object.assign(t, { token: token, count: n })), USED, false);
  return true;
}

/**
 * Returns a borrowed floating seat early (releases the seat; the answer arrives later, like deactivate). On a node-locked license
 * or a keyless trial it sends nothing, stores `borrow_not_allowed` as `lastError` and returns false, so it can never use up a
 * deactivation. Without a license there is nothing to return: it succeeds (returns true, clears `lastError`) and sends nothing,
 * like the other SDKs.
 */
function returnBorrow(ctx) {
  const token = props(ctx)[PROPERTY.token];
  if (!token) {
    writeState(ctx, { lastError: null });
    return true;
  }
  const payload = core.verifyToken(token, config.publicKeyPem);
  if (!payload || payload.floating !== true || payload.trial === true) {
    writeState(ctx, { lastError: { code: 'borrow_not_allowed', message: 'Only a floating license can be borrowed and returned.' } });
    return false;
  }
  return deactivate(ctx);
}

/** The one rule (refresh, consume, borrow) for removing the local license: a revoking code or lease_expired. */
function removesLicense(r) {
  return r.revokesLocalLicense || r.code === 'lease_expired';
}

/** Admin page data: never the token or the key. */
function status(ctx) {
  const license = inspect(ctx, false);
  const state = readState(ctx);
  const s = license.summary;
  return {
    status: license.status,
    valid: license.valid,
    isTrial: s ? s.isTrial : false,
    isTest: s ? s.isTest : false,
    // What the offline check enforces (end of grace; null when the strategy keeps the license working after expiry).
    expiresAt: s && s.expiresAt ? s.expiresAt.toISOString() : null,
    // The license's own expiry, for showing to the admin (null = perpetual); never enforced.
    licenseExpiresAt: s && s.licenseExpiresAt ? s.licenseExpiresAt.toISOString() : null,
    entitlements: s ? s.entitlements : [],
    hostUsers: hostUsers() === undefined ? null : hostUsers(),
    maxHostUsers: s ? s.maxHostUsers : null,
    hostUsersOverLimit: s ? s.hostUsersOverLimit : false,
    expired: s ? s.expired : false,
    inGrace: s ? s.inGrace : false,
    graceUntil: s && s.graceUntil ? s.graceUntil.toISOString() : null,
    maxAppVersion: s ? s.maxAppVersion : null,
    appVersion: config.appVersion || null,
    // After consume() the server's latest counter; otherwise the counter when the token was issued.
    maxUses: typeof state.maxUses === 'number' ? state.maxUses : (s ? s.maxUses : null),
    uses: typeof state.uses === 'number' ? state.uses : (s ? s.uses : null),
    installationKnown: !!installationId(ctx),
    keyConfigured: !!ctx.settings.licenseKey,
    pending: state.pending || null,
    lastAttemptAt: state.lastAttemptAt || null,
    lastError: state.lastError || null,
  };
}

function responseOf(ctx) {
  const r = ctx.response;
  if (!r) return { status: 0, body: '' };
  return { status: r.code || 0, body: typeof r.body === 'string' ? r.body : (r.response || '') };
}

const asyncFunctions = {};

asyncFunctions[REFRESH] = function (ctx) {
  refresh(ctx);
};

asyncFunctions[RESPONSE] = function (ctx) {
  const res = responseOf(ctx);
  const r = core.readResponse(res.status, res.body);
  if (r.ok && r.token) {
    if (!core.verifyToken(r.token, config.publicKeyPem)) {
      writeState(ctx, { pending: null, lastError: { code: 'invalid_token', message: 'The license server returned a token that does not verify.' } });
      return;
    }
    props(ctx)[PROPERTY.token] = r.token;
    props(ctx)[PROPERTY.lastSeen] = String(Date.now());
    // The new token carries the current use counter.
    writeState(ctx, { pending: null, lastError: null, lastSuccessAt: new Date().toISOString(), uses: null, maxUses: null });
    return;
  }
  if (!r.ok) {
    if (removesLicense(r)) props(ctx)[PROPERTY.token] = null;
    writeState(ctx, { pending: null, lastError: { code: r.code, message: r.message } });
  }
};

asyncFunctions[RELEASED] = function (ctx) {
  const res = responseOf(ctx);
  const r = core.readResponse(res.status, res.body);
  if (r.ok || r.revokesLocalLicense) {
    props(ctx)[PROPERTY.token] = null;
    writeState(ctx, { pending: null, lastError: null });
  } else {
    writeState(ctx, { pending: null, lastError: { code: r.code, message: r.message } });
  }
};

asyncFunctions[USED] = function (ctx) {
  const res = responseOf(ctx);
  const r = core.readUseResponse(res.status, res.body);
  if (r.ok) {
    writeState(ctx, { pending: null, lastError: null, lastSuccessAt: new Date().toISOString(), uses: r.uses, maxUses: r.maxUses });
    return;
  }
  if (removesLicense(r)) props(ctx)[PROPERTY.token] = null;   // any other refusal keeps the license
  writeState(ctx, { pending: null, lastError: { code: r.code, message: r.message } });
};

module.exports = {
  check: check,
  hasFeature: hasFeature,
  setInstallation: setInstallation,
  activate: activate,
  startTrial: startTrial,
  refresh: refresh,
  deactivate: deactivate,
  consume: consume,
  returnBorrow: returnBorrow,
  status: status,
  asyncFunctions: asyncFunctions,
};
