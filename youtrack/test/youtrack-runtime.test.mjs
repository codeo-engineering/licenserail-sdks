import { strict as assert } from 'node:assert'
import { execFileSync } from 'node:child_process'
import { generateKeyPairSync, sign } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import Module from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

// Runs the app files the way YouTrack does (CommonJS, require of '@jetbrains/youtrack-scripting-api/*') against a fake
// runtime: async HTTP calls are captured and their responses delivered to the named async functions.

const root = fileURLToPath(new URL('..', import.meta.url))
const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
const pem = publicKey.export({ type: 'spki', format: 'pem' })
const VENDOR = 'ten_0123456789abcdef0123456789abcdef'
const UUID = 'c0368d08-878f-4f47-b836-724248d8f7e8'

// The example app with LicenseRail added by the CLI, in a temp folder.
const app = mkdtempSync(join(tmpdir(), 'lr-yt-'))
for (const f of readdirSync(join(root, 'example'))) writeFileSync(join(app, f), readFileSync(join(root, 'example', f)))
writeFileSync(join(app, 'key.pem'), pem)
execFileSync(process.execPath, [join(root, 'bin', 'licenserail-youtrack.mjs'), 'add', app, '--vendor', VENDOR, '--product', 'yt-app',
  '--key-id', 'kid-1', '--public-key', join(app, 'key.pem'), '--api-url', 'https://api.example'], { encoding: 'utf8' })

// Fake YouTrack scripting API.
const calls = []
const licenseInfo = { currentUserCount: 12, maxUserCount: 25, licenseUsername: 'acme', isCloud: true }
class Connection {
  constructor(url) { this.url = url; this.headers = {}; this.bearer = null }
  addHeader(name, value) { this.headers[name] = value; return this }
  bearerAuth(token) { this.bearer = token; return this }
  postAsync(uri, query, payload, callback) { calls.push({ base: this.url, uri, payload, callback, headers: this.headers, bearer: this.bearer }) }
}
const fakes = {
  '@jetbrains/youtrack-scripting-api/http': { Connection },
  '@jetbrains/youtrack-scripting-api/license': { licenseInfo },
}
const resolve = Module._resolveFilename
Module._resolveFilename = function (request, ...rest) { return fakes[request] ? request : resolve.call(this, request, ...rest) }
for (const [name, exports] of Object.entries(fakes)) Module._cache[name] = { id: name, filename: name, loaded: true, exports }

const requireApp = createRequire(join(app, 'manifest.json'))
const handler = requireApp('./licenserail-license.js').httpHandler
const report = requireApp('./report.js').httpHandler
const lr = requireApp('./licenserail.js')

const SECRET = { secretReference: true }   // scripts never see the key, only an opaque reference
const storage = {}
function ctx(extra = {}) {
  const response = { statusCode: 200, body: null, json(o) { this.body = o } }
  return {
    globalStorage: { extensionProperties: storage }, settings: { licenseKey: SECRET },
    currentUser: { hasPermission: (key) => key === 'ADMIN_UPDATE_APP' }, request: { json: () => ({ installationId: UUID }) },
    response, invoked: [], invokeAsync(name, delay, key) { this.invoked.push({ name, delay, key }) }, ...extra,
  }
}
const writeState = (change) => { storage.licenserailState = JSON.stringify({ ...JSON.parse(storage.licenserailState || '{}'), ...change }) }
const endpoint = (path, method) => handler.endpoints.find((e) => e.path === path && e.method === method)
const b64url = (b) => Buffer.from(b).toString('base64url')
function token(over = {}) {
  const now = Date.now()
  const payload = {
    licenseId: 'l', activationId: 'a', licenseKey: 'K', product: 'yt-app', customer: 'Çağrı Yazılım A.Ş.', kind: 'full', expiresAt: null,
    issuedAt: new Date(now).toISOString(), refreshAfter: new Date(now + 86400000).toISOString(),
    offlineUntil: new Date(now + 30 * 86400000).toISOString(), fingerprint: JSON.parse(calls.at(-1).payload).fingerprint, suspended: false,
    entitlements: ['advanced-reports'], ...over,
  }
  const body = b64url(JSON.stringify(payload))
  return `${body}.${b64url(sign('sha256', Buffer.from(body), { key: privateKey, dsaEncoding: 'ieee-p1363' }))}`
}
function deliver(code, body) {
  const call = calls.at(-1)
  const c = ctx({ response: { code, body: typeof body === 'string' ? body : JSON.stringify(body) } })
  handler.asyncFunctions[call.callback](c)
}

test('the CLI merged settings, storage, the License page and the minimum version', () => {
  const settings = JSON.parse(readFileSync(join(app, 'settings.json'), 'utf8'))
  assert.equal(settings.properties.licenseKey.format, 'secret')
  const ext = JSON.parse(readFileSync(join(app, 'entity-extensions.json'), 'utf8'))
  assert.ok(ext.entityTypeExtensions.find((e) => e.entityType === 'AppGlobalStorage').properties.licenserailToken)
  const manifest = JSON.parse(readFileSync(join(app, 'manifest.json'), 'utf8'))
  assert.equal(manifest.widgets.filter((w) => w.key === 'licenserail-license').length, 1)
  assert.equal(manifest.minYouTrackVersion, '2026.2')
  assert.ok(readFileSync(join(app, 'licenserail-config.js'), 'utf8').includes('BEGIN PUBLIC KEY'))
})

test('a feature is refused without a license', () => {
  const c = ctx()
  report.endpoints[0].handle(c)
  assert.equal(c.response.statusCode, 402)
  assert.equal(c.response.body.status, 'Missing')
})

test('activation sends the key as a secret header, the installation and the user count; the response stores the token', () => {
  const c = ctx()
  endpoint('activate', 'POST').handle(c)
  assert.equal(c.response.statusCode, 202)
  const call = calls.at(-1)
  assert.equal(call.base + call.uri, 'https://api.example/api/client/v2/activate')
  assert.equal(call.bearer, SECRET)
  const body = JSON.parse(call.payload)
  assert.equal(body.fingerprint.os, 'youtrack')
  assert.equal(body.hostUsers, 12)
  assert.match(body.publicKey, /^[A-Za-z0-9+/]{122}==$/)   // a P-256 key: 91 bytes
  assert.equal(body.licenseKey, undefined)
  assert.ok(Math.abs(Date.parse(body.clientTime) - Date.now()) < 60_000)   // the server checks the clock
  assert.ok(call.headers['LicenseRail-Installation'].startsWith('youtrack:'))
  assert.equal(c.response.body.pending, 'activate')

  deliver(200, { token: token() })
  const status = ctx()
  endpoint('status', 'GET').handle(status)
  assert.equal(status.response.body.status, 'Valid')
  assert.equal(status.response.body.pending, null)
  assert.equal(JSON.stringify(status.response.body).includes('licenseKey'), false)

  const feature = ctx()
  report.endpoints[0].handle(feature)
  assert.deepEqual(feature.response.body, { message: 'Licensed feature', trial: false, advanced: true })
})

test('a due refresh is scheduled once from any handler and keeps the license on network errors', () => {
  deliver(200, { token: token({ refreshAfter: new Date(Date.now() - 1000).toISOString() }) })
  const c = ctx()
  report.endpoints[0].handle(c)
  assert.deepEqual(c.invoked, [{ name: 'licenserailRefresh', delay: 0, key: 'licenserail-refresh' }])
  report.asyncFunctions.licenserailRefresh(ctx())
  assert.equal(calls.at(-1).uri, '/api/client/v2/refresh')
  assert.equal(calls.at(-1).bearer, null)
  deliver(0, '')
  const after = ctx()
  endpoint('status', 'GET').handle(after)
  assert.equal(after.response.body.valid, true)
  assert.equal(after.response.body.lastError.code, 'network')
  assert.equal(after.response.body.lastError.message, 'Could not connect to the license server.')
})

test('license rules: maxAppVersion refuses a newer app, expired and grace licenses keep working and are shown', () => {
  report.asyncFunctions.licenserailRefresh(ctx())
  assert.ok(JSON.parse(calls.at(-1).payload).clientTime)
  deliver(200, { token: token({ maxAppVersion: '0.9' }) })   // the example app is 1.0.0
  const tooNew = ctx()
  endpoint('status', 'GET').handle(tooNew)
  assert.equal(tooNew.response.body.status, 'AppVersionNotAllowed')
  assert.equal(tooNew.response.body.maxAppVersion, '0.9')
  // The app was updated past the cap: check() refreshes at once (not after refreshAfter), and not again on every check.
  const refused = ctx()
  assert.equal(lr.check(refused).valid, false)
  assert.deepEqual(refused.invoked, [{ name: 'licenserailRefresh', delay: 0, key: 'licenserail-refresh' }])
  const again = ctx()
  lr.check(again)
  assert.deepEqual(again.invoked, [])
  report.asyncFunctions.licenserailRefresh(ctx())
  assert.equal(calls.at(-1).uri, '/api/client/v2/refresh')
  deliver(200, { token: token({ maxAppVersion: '1.0.0' }) })
  assert.equal(lr.check(ctx()).valid, true)

  const graceUntil = new Date(Date.now() + 3 * 86400000).toISOString()
  deliver(200, { token: token({ expired: true, maxUses: 50, uses: 4 }) })
  const kept = ctx()
  endpoint('status', 'GET').handle(kept)
  assert.deepEqual([kept.response.body.valid, kept.response.body.expired, kept.response.body.maxUses, kept.response.body.uses], [true, true, 50, 4])
  deliver(200, { token: token({ expiresAt: graceUntil, graceUntil }) })
  const grace = ctx()
  endpoint('status', 'GET').handle(grace)
  assert.deepEqual([grace.response.body.valid, grace.response.body.inGrace, grace.response.body.graceUntil], [true, true, graceUntil])

  // licenseExpiresAt: the license's own date for the admin, not enforced (allow strategy after expiry: no expiresAt)
  const ended = new Date(Date.now() - 2 * 86400000).toISOString()
  deliver(200, { token: token({ expired: true, licenseExpiresAt: ended }) })
  const shown = ctx()
  endpoint('status', 'GET').handle(shown)
  assert.deepEqual([shown.response.body.valid, shown.response.body.expiresAt, shown.response.body.licenseExpiresAt], [true, null, ended])
})

test('consume: uses are counted on the server; refusals without a request; only revoking codes remove the license', () => {
  deliver(200, { token: token({ maxUses: 50, uses: 4 }) })
  const before = calls.length
  assert.equal(lr.consume(ctx(), 0), false)
  assert.equal(lr.consume(ctx(), 1.5), false)
  assert.equal(calls.length, before)   // nothing sent
  const refused = ctx()
  endpoint('status', 'GET').handle(refused)
  assert.equal(refused.response.body.lastError.code, 'bad_request')

  assert.equal(lr.consume(ctx(), 3), true)
  const call = calls.at(-1)
  assert.equal(call.base + call.uri, 'https://api.example/api/client/v2/use')
  assert.equal(call.bearer, null)
  assert.ok(call.headers['LicenseRail-Installation'].startsWith('youtrack:'))
  const body = JSON.parse(call.payload)
  assert.equal(body.count, 3)
  assert.ok(body.token)
  assert.equal(body.fingerprint.os, 'youtrack')
  assert.equal(call.callback, 'licenserailUsed')
  deliver(200, { uses: 7, maxUses: 50 })
  const used = ctx()
  endpoint('status', 'GET').handle(used)
  assert.deepEqual([used.response.body.uses, used.response.body.maxUses, used.response.body.lastError, used.response.body.pending], [7, 50, null, null])

  assert.equal(lr.consume(ctx()), true)
  assert.equal(JSON.parse(calls.at(-1).payload).count, 1)
  deliver(403, { code: 'use_limit_reached', message: 'All uses of this license are used up.' })
  const limit = ctx()
  endpoint('status', 'GET').handle(limit)
  assert.equal(limit.response.body.valid, true)   // kept
  assert.equal(limit.response.body.lastError.code, 'use_limit_reached')

  // returnBorrow on a node-locked license: nothing sent, the license stays
  lr.consume(ctx(), 0)   // leaves a lastError
  const sentBefore = calls.length
  assert.equal(lr.returnBorrow(ctx()), false)
  assert.equal(calls.length, sentBefore)

  lr.consume(ctx())
  deliver(410, { code: 'lease_expired', message: 'The lease has expired.' })
  const expired = ctx()
  endpoint('status', 'GET').handle(expired)
  assert.equal(expired.response.body.status, 'Missing')   // lease_expired removes it, as in refresh
  lr.activate(ctx())
  deliver(200, { token: token({ maxUses: 50, uses: 4 }) })

  lr.consume(ctx())
  deliver(403, { code: 'license_revoked', message: 'The license has been revoked.' })
  const revoked = ctx()
  endpoint('status', 'GET').handle(revoked)
  assert.equal(revoked.response.body.status, 'Missing')
  assert.equal(lr.consume(ctx()), false)   // no license: nothing sent
  const none = ctx()
  endpoint('status', 'GET').handle(none)
  assert.equal(none.response.body.lastError.code, 'no_license')
  // returnBorrow without a license: nothing to return, success without a request, lastError cleared (like the other SDKs)
  const sentNone = calls.length
  assert.equal(lr.returnBorrow(ctx()), true)
  assert.equal(calls.length, sentNone)
  const cleared = ctx()
  endpoint('status', 'GET').handle(cleared)
  assert.equal(cleared.response.body.lastError, null)

  // Get the license back for the next test.
  lr.activate(ctx())
  deliver(200, { token: token() })
  const back = ctx()
  endpoint('status', 'GET').handle(back)
  assert.equal(back.response.body.uses, null)   // the token's counter again
})

test('license_expired keeps the license, reports Expired, retries at most hourly and picks up a renewal', () => {
  const expiredReply = { code: 'license_expired', message: 'The license has expired.' }
  // Expired by its own date and due: check() schedules the refresh.
  deliver(200, { token: token({ expiresAt: new Date(Date.now() - 1000).toISOString(), refreshAfter: new Date(Date.now() - 2000).toISOString() }) })
  const first = ctx()
  assert.equal(lr.check(first).status, 'Expired')
  assert.deepEqual(first.invoked, [{ name: 'licenserailRefresh', delay: 0, key: 'licenserail-refresh' }])
  report.asyncFunctions.licenserailRefresh(ctx())
  assert.equal(calls.at(-1).uri, '/api/client/v2/refresh')
  deliver(403, expiredReply)
  const kept = ctx()
  endpoint('status', 'GET').handle(kept)
  assert.deepEqual([kept.response.body.status, kept.response.body.valid, kept.response.body.lastError.code], ['Expired', false, 'license_expired'])
  const again = ctx()
  lr.check(again)
  assert.deepEqual(again.invoked, [])   // just tried: not on every check
  writeState({ lastAttemptAt: new Date(Date.now() - 2 * 3600000).toISOString() })
  const later = ctx()
  lr.check(later)
  assert.deepEqual(later.invoked, [{ name: 'licenserailRefresh', delay: 0, key: 'licenserail-refresh' }])   // an hour later: asked again
  report.asyncFunctions.licenserailRefresh(ctx())
  deliver(200, { token: token() })   // the vendor renewed
  assert.equal(lr.check(ctx()).valid, true)

  // A token that is valid by its own dates: the server's license_expired still counts until a fresh token arrives.
  deliver(200, { token: token({ refreshAfter: new Date(Date.now() - 1000).toISOString() }) })
  report.asyncFunctions.licenserailRefresh(ctx())
  deliver(403, expiredReply)
  assert.equal(lr.check(ctx()).status, 'Expired')
  lr.consume(ctx())
  deliver(403, expiredReply)   // consume keeps it too
  assert.equal(lr.check(ctx()).status, 'Expired')
  report.asyncFunctions.licenserailRefresh(ctx())
  deliver(200, { token: token() })
  assert.equal(lr.check(ctx()).valid, true)
})

test('a revoked license is removed; a trial uses the key id and no key', () => {
  report.asyncFunctions.licenserailRefresh(ctx())
  deliver(403, { code: 'license_revoked', message: 'The license has been revoked.' })
  const s = ctx()
  endpoint('status', 'GET').handle(s)
  assert.equal(s.response.body.status, 'Missing')

  endpoint('trial', 'POST').handle(ctx({ request: { json: () => ({ installationId: UUID, baseUrls: ['https://acme.youtrack.cloud', 'javascript:x', 7] }) } }))
  const call = calls.at(-1)
  assert.equal(call.uri, '/api/client/v2/trial')
  assert.equal(call.bearer, null)
  const sent = JSON.parse(call.payload)
  assert.equal(sent.keyId, 'kid-1')
  // The server checks this instance at the address the admin page was opened from.
  assert.deepEqual(sent.host, { instanceId: UUID, baseUrls: ['https://acme.youtrack.cloud'] })
  // Started later from the app's own code (no address given): the address remembered from the License page is used.
  lr.startTrial(ctx())
  assert.deepEqual(JSON.parse(calls.at(-1).payload).host, { instanceId: UUID, baseUrls: ['https://acme.youtrack.cloud'] })
  deliver(200, { token: token({ kind: 'trial', trial: true, licenseKey: '', expiresAt: new Date(Date.now() + 14 * 86400000).toISOString() }) })
  const feature = ctx()
  report.endpoints[0].handle(feature)
  assert.equal(feature.response.body.trial, true)

  // A keyless trial is never sent to the server: consume is refused locally, refresh doesn't run.
  const before = calls.length
  assert.equal(lr.returnBorrow(ctx()), false)
  const notFloating = ctx()
  endpoint('status', 'GET').handle(notFloating)
  assert.equal(notFloating.response.body.lastError.code, 'borrow_not_allowed')
  assert.equal(lr.consume(ctx()), false)
  assert.equal(lr.refresh(ctx()), false)
  assert.equal(calls.length, before)
  const trialState = ctx()
  endpoint('status', 'GET').handle(trialState)
  assert.deepEqual([trialState.response.body.isTrial, trialState.response.body.valid, trialState.response.body.lastError.code], [true, true, 'bad_request'])
  deliver(200, { token: token({ kind: 'trial', trial: true, licenseKey: '', maxAppVersion: '0.9', expiresAt: new Date(Date.now() + 14 * 86400000).toISOString() }) })
  const trialTooNew = ctx()
  assert.equal(lr.check(trialTooNew).status, 'AppVersionNotAllowed')
  assert.deepEqual(trialTooNew.invoked, [])   // a keyless trial is never refreshed
  deliver(200, { token: token({ kind: 'trial', trial: true, licenseKey: '', expiresAt: new Date(Date.now() + 14 * 86400000).toISOString() }) })
})

test('only administrators reach the license endpoints, and a bad installation id is refused', () => {
  const c = ctx({ currentUser: { hasPermission: () => false } })
  endpoint('status', 'GET').handle(c)
  assert.equal(c.response.statusCode, 403)
  const bad = ctx({ request: { json: () => ({ installationId: '../../x' }) } })
  endpoint('activate', 'POST').handle(bad)
  assert.equal(bad.response.statusCode, 400)
})

test('the bundled core loads without web or Node globals (YouTrack backend)', () => {
  const script = `
    for (const g of ['TextEncoder','TextDecoder','atob','btoa','Buffer','crypto','fetch']) Object.defineProperty(globalThis, g, { value: undefined, configurable: true });
    const core = require(${JSON.stringify(join(app, 'licenserail-core.js'))});
    const fp = core.installationFingerprint('${VENDOR}', 'yt-app', 'youtrack', '${UUID}');
    process.stdout.write(fp.os + ':' + fp.machineId.length);
  `
  assert.equal(execFileSync(process.execPath, ['-e', script], { encoding: 'utf8' }), 'youtrack:64')
})

test('versions (shared vectors) in the bundled core: .NET whitespace trimming, U+FEFF kept, UTF-16 length', () => {
  const core = requireApp('./licenserail-core.js')
  const v = JSON.parse(readFileSync(join(root, '..', 'test-vectors', 'versions.json'), 'utf8'))
  for (const c of v.isVersion) assert.equal(core.isVersion(c.version), c.valid, `isVersion ${JSON.stringify(c.version)}`)
  for (const c of v.compare) assert.equal(Math.sign(core.compareVersions(c.a, c.b)), c.sign, `compare ${c.a} ${c.b}`)
})

test('error codes (shared vectors) in the bundled core: every server code has the shared fallback message', () => {
  const core = requireApp('./licenserail-core.js')
  const v = JSON.parse(readFileSync(join(root, '..', 'test-vectors', 'error-messages.json'), 'utf8'))
  assert.deepEqual({ ...core.ERROR_MESSAGES }, { ...v.serverCodes, ...v.clientCodes })
  for (const [code, text] of Object.entries(v.serverCodes)) {
    assert.equal(core.readResponse(403, JSON.stringify({ code })).message, text, code)
    assert.equal(core.readResponse(403, JSON.stringify({ code, message: 'Server text.' })).message, 'Server text.')
  }
  assert.equal(core.errorMessage('something_new'), v.unknownMessage)
})

test('a refusal without a message shows the fallback text', () => {
  report.asyncFunctions.licenserailRefresh(ctx())
  deliver(403, { code: 'host_user_limit_exceeded' })
  const after = ctx()
  endpoint('status', 'GET').handle(after)
  assert.deepEqual(after.response.body.lastError,
    { code: 'host_user_limit_exceeded', message: 'This installation has more users than the license allows. Contact your software vendor.' })
})
