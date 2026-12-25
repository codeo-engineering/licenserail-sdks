import { strict as assert } from 'node:assert'
import { generateKeyPairSync, sign } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  appVersionAllowed, compareVersions, createLicenseClient, evaluate, fingerprintMatches, installationFingerprint, refreshRequest, summarize, trialRequest,
  activateRequest, borrowRequest, consumeRequest, deactivateRequest, isVersion, readUseResponse, readResponse, ERROR_MESSAGES, errorMessage,
} from '../dist/esm/index.js'

// License rules (license-rules.md) where the embedded core evaluates tokens and builds requests.

const load = (name) => JSON.parse(readFileSync(new URL(`../../test-vectors/${name}`, import.meta.url), 'utf8'))

const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
const pem = publicKey.export({ type: 'spki', format: 'pem' })
const b64url = (b) => Buffer.from(b).toString('base64url')
function token(payload) {
  const body = b64url(JSON.stringify(payload))
  return `${body}.${b64url(sign('sha256', Buffer.from(body), { key: privateKey, dsaEncoding: 'ieee-p1363' }))}`
}

const fp = installationFingerprint('ten_x', 'yt-app', 'youtrack', 'uuid-1')
const t0 = new Date('2026-12-01T10:00:00Z')
const at = (hours) => new Date(t0.getTime() + hours * 3600_000)
const base = (over = {}) => ({
  licenseId: 'l', activationId: 'a', licenseKey: 'K', product: 'yt-app', customer: 'Acme', kind: 'full', expiresAt: null,
  issuedAt: t0.toISOString(), refreshAfter: at(24).toISOString(), offlineUntil: at(30 * 24).toISOString(), fingerprint: fp, suspended: false, ...over,
})

test('match strategies (shared vectors)', () => {
  for (const c of load('match-strategies.json').cases) assert.equal(fingerprintMatches(c.registered, c.presented, c.strategy), c.matches, c.name)
})

test("the token's matching: computers follow it, installations always match exactly", () => {
  const pc = { machineId: 'm', diskId: 'd', hostName: 'h', boardId: 'b', os: 'windows' }
  const changed = { ...pc, machineId: 'x', diskId: 'y' }
  assert.equal(evaluate(base({ fingerprint: pc }), 'yt-app', changed, t0, t0), 'Valid')
  assert.equal(evaluate(base({ fingerprint: pc, matching: 'strict' }), 'yt-app', changed, t0, t0), 'WrongMachine')
  assert.equal(evaluate(base({ fingerprint: pc, matching: 'loose' }), 'yt-app', { ...changed, boardId: 'z' }, t0, t0), 'Valid')
  const other = installationFingerprint('ten_x', 'yt-app', 'youtrack', 'uuid-2')
  assert.equal(evaluate(base({ matching: 'loose' }), 'yt-app', other, t0, t0), 'WrongMachine')
})

test('versions (shared vectors)', () => {
  const v = load('versions.json')
  for (const c of v.isVersion) assert.equal(isVersion(c.version), c.valid, `isVersion ${JSON.stringify(c.version)}`)
  for (const c of v.compare) assert.equal(Math.sign(compareVersions(c.a, c.b)), c.sign, `compare ${c.a} ${c.b}`)
})

test('versions and maxAppVersion', () => {
  assert.equal(compareVersions('1.10.2', '1.9'), 1)
  assert.equal(compareVersions('2.0', '2.0.0'), 0)
  assert.equal(compareVersions('v3.1-beta', '3.1'), 0)
  assert.equal(compareVersions('3.1.0+build5', '3.2'), -1)
  assert.equal(appVersionAllowed('2.3', 'nightly'), true)
  const p = base({ maxAppVersion: '2.3' })
  assert.equal(evaluate(p, 'yt-app', fp, t0, t0, '2.3.0'), 'Valid')
  assert.equal(evaluate(p, 'yt-app', fp, t0, t0, '2.10'), 'AppVersionNotAllowed')
  assert.equal(evaluate(p, 'yt-app', fp, t0, t0), 'Valid')
})

test('expired, grace, borrowing, uses and overage in the summary', () => {
  const kept = base({ expired: true })
  assert.equal(evaluate(kept, 'yt-app', fp, at(240), t0), 'Valid')
  assert.equal(summarize(kept).expired, true)
  const grace = base({ expiresAt: at(120).toISOString(), graceUntil: at(120).toISOString() })
  assert.equal(evaluate(grace, 'yt-app', fp, at(119), t0), 'Valid')
  assert.equal(evaluate(grace, 'yt-app', fp, at(120), t0), 'Expired')
  assert.equal(summarize(grace).inGrace, true)
  assert.deepEqual(summarize(grace).graceUntil, at(120))
  const s = summarize(base({ borrowedUntil: at(48).toISOString(), maxUses: 100, uses: 7, overage: true, matching: 'strict', maxAppVersion: '2' }))
  assert.deepEqual([s.borrowedUntil, s.maxUses, s.uses, s.overage, s.matching, s.maxAppVersion], [at(48), 100, 7, true, 'strict', '2'])
  const plain = summarize(base())
  assert.deepEqual([plain.matching, plain.expired, plain.inGrace, plain.maxUses, plain.borrowedUntil], ['default', false, false, null, null])
})

test('activation sends the base64 of the public key, whatever is around it', () => {
  const sent = (publicKeyPem) => JSON.parse(activateRequest({ apiUrl: 'x', product: 'app', fingerprint: fp, publicKeyPem }).body).publicKey
  const key = '-----BEGIN PUBLIC KEY-----\nAB+/\nCD==\n-----END PUBLIC KEY-----\n'
  assert.equal(sent(key), 'AB+/CD==')
  assert.equal(sent(key.replaceAll('\n', '\r\n')), 'AB+/CD==')
  assert.equal(sent(key.replaceAll('\n', '')), 'AB+/CD==')
  assert.equal(sent('Anahtar: \ufffd\n' + key + 'end'), 'AB+/CD==')
  assert.equal(sent(undefined), undefined)
  assert.equal(sent('no key'), undefined)
})

test('requests carry clientTime: given, now by default, left out with null', () => {
  const common = { apiUrl: 'x', product: 'p', fingerprint: fp }
  assert.equal(JSON.parse(activateRequest({ ...common, clientTime: t0 }).body).clientTime, t0.toISOString())
  assert.equal(JSON.parse(refreshRequest({ ...common, token: 't', clientTime: t0 }).body).clientTime, t0.toISOString())
  assert.equal(JSON.parse(trialRequest({ ...common, keyId: 'k', clientTime: '2026-12-01T10:00:00.000Z' }).body).clientTime, '2026-12-01T10:00:00.000Z')
  assert.equal('clientTime' in JSON.parse(activateRequest({ ...common, clientTime: null }).body), false)
  assert.ok(JSON.parse(trialRequest({ ...common, keyId: 'k' }).body).clientTime)
  // invalid input is left out instead of throwing
  assert.equal('clientTime' in JSON.parse(activateRequest({ ...common, clientTime: new Date('nope') }).body), false)
  assert.equal('clientTime' in JSON.parse(refreshRequest({ ...common, token: 't', clientTime: 'yesterday-ish' }).body), false)
  assert.equal('clientTime' in JSON.parse(borrowRequest({ ...common, token: 't', hours: 2, clientTime: new Date(NaN) }).body), false)
})

test('borrow and consume request builders', () => {
  const common = { apiUrl: 'https://api.example/', product: 'p', fingerprint: fp }
  const b = borrowRequest({ ...common, token: 'tok', hours: 24, appVersion: '1.2', clientTime: t0 })
  assert.equal(b.url, 'https://api.example/api/client/v2/floating/borrow')
  assert.equal(b.method, 'POST')
  assert.ok(b.headers['LicenseRail-Installation'])
  assert.deepEqual(JSON.parse(b.body), { token: 'tok', fingerprint: fp, hours: 24, clientTime: t0.toISOString(), appVersion: '1.2' })
  const c = consumeRequest({ ...common, token: 'tok', count: 3 })
  assert.equal(c.url, 'https://api.example/api/client/v2/use')
  assert.deepEqual(JSON.parse(c.body), { token: 'tok', fingerprint: fp, count: 3 })
  assert.equal(deactivateRequest({ ...common, token: 'tok', floating: true }).url, 'https://api.example/api/client/v2/floating/release')
  assert.deepEqual(readUseResponse(200, '{"uses":3,"maxUses":10}'), { ok: true, uses: 3, maxUses: 10 })
  const limit = readUseResponse(403, '{"code":"use_limit_reached","message":"Used up."}')
  assert.deepEqual([limit.ok, limit.code, limit.revokesLocalLicense], [false, 'use_limit_reached', false])
  assert.equal(readUseResponse(403, '{"code":"license_revoked","message":"x"}').revokesLocalLicense, true)
  assert.equal(readUseResponse(200, '<html>portal</html>').ok, false)
})

function harness(replies, over = {}) {
  const m = new Map()
  const storage = { get: (k) => m.get(k) ?? null, set: (k, v) => void m.set(k, v), remove: (k) => void m.delete(k) }
  const sent = []
  const client = createLicenseClient({
    apiUrl: 'x', publicKeyPem: pem, product: 'yt-app', fingerprint: fp, storage, now: () => t0, appVersion: '2.0.0',
    transport: async (r) => { sent.push({ url: r.url, body: JSON.parse(r.body) }); return replies.shift() }, ...over,
  })
  return { client, sent, m }
}
const ok = (p) => ({ status: 200, body: JSON.stringify({ token: token(p) }) })

test('client: consume and borrow', async () => {
  const h = harness([ok(base({ maxUses: 10 })), { status: 200, body: '{"uses":3,"maxUses":10}' },
    { status: 403, body: '{"code":"use_limit_reached","message":"Used up."}' }, { status: 403, body: '{"code":"license_revoked","message":"Revoked."}' }])
  assert.deepEqual(await h.client.consume(), { ok: false, code: 'no_license', message: 'There is no license on this device.' })
  assert.equal((await h.client.borrow(4)).code, 'no_license')
  await h.client.activate('KEY')
  assert.equal((await h.client.consume(0)).code, 'bad_request')
  assert.equal((await h.client.consume(1.5)).code, 'bad_request')
  assert.equal((await h.client.borrow(4)).code, 'borrow_not_allowed')   // not floating
  assert.equal(h.sent.length, 1)                                         // none of these were sent
  assert.deepEqual(await h.client.consume(3), { ok: true, uses: 3, maxUses: 10 })
  assert.deepEqual(h.sent[1].body.count, 3)
  assert.equal((await h.client.consume()).code, 'use_limit_reached')
  assert.equal((await h.client.state()).status, 'Valid')                // kept
  assert.equal((await h.client.consume()).code, 'license_revoked')
  assert.equal((await h.client.state()).status, 'Missing')              // removed

  const lease = base({ floating: true })
  const f = harness([ok(lease), { status: 400, body: '{"code":"borrow_not_allowed","message":"Up to 24 hours."}' },
    ok({ ...lease, borrowedUntil: at(24).toISOString(), offlineUntil: at(24).toISOString() }), { status: 204, body: '' }])
  await f.client.activate('KEY', true)
  assert.equal((await f.client.borrow(0)).code, 'bad_request')
  const refused = await f.client.borrow(48)
  assert.equal(refused.code, 'borrow_not_allowed')
  assert.equal(refused.state.status, 'Valid')                           // the lease stays
  const borrowed = await f.client.borrow(24)
  assert.equal(borrowed.ok, true)
  assert.deepEqual(borrowed.state.summary.borrowedUntil, at(24))
  assert.equal(f.sent[2].url, 'x/api/client/v2/floating/borrow')
  assert.equal(f.sent[2].body.hours, 24)
  assert.equal(f.sent[2].body.clientTime, t0.toISOString())
  const { returnBorrow } = f.client                                     // works detached too
  assert.equal((await returnBorrow()).ok, true)
  assert.equal(f.sent[3].url, 'x/api/client/v2/floating/release')
  assert.equal((await f.client.state()).status, 'Missing')
})

test('client: a keyless trial is never sent to the server', async () => {
  const end = at(14 * 24).toISOString()
  const h = harness([ok(base({ kind: 'trial', trial: true, licenseKey: '', expiresAt: end, refreshAfter: end, offlineUntil: end }))])
  await h.client.startTrial('kid')
  assert.equal((await h.client.consume()).code, 'bad_request')
  assert.equal((await h.client.borrow(4)).code, 'bad_request')
  const refreshed = await h.client.refresh(true)                       // not even with force
  assert.equal(refreshed.ok, true)
  assert.equal(refreshed.state.summary.isTrial, true)
  assert.equal(h.sent.length, 1)
})

test('client: refresh, consume and borrow remove the license on a revoking code or lease_expired', async () => {
  const lease = base({ floating: true })
  const expired = { status: 410, body: '{"code":"lease_expired","message":"Expired."}' }
  const h = harness([ok(lease), expired])
  await h.client.activate('KEY', true)
  assert.equal((await h.client.borrow(8)).state.status, 'Missing')
  const c = harness([ok(base({ maxUses: 5 })), expired])
  await c.client.activate('KEY')
  await c.client.consume()
  assert.equal((await c.client.state()).status, 'Missing')
  const r = harness([ok(base()), expired])
  await r.client.activate('KEY')
  assert.equal((await r.client.refresh(true)).state.status, 'Missing')
})

test('client: license_expired keeps the license, reports Expired and a renewal is picked up by the next refresh', async () => {
  const expired = { status: 403, body: '{"code":"license_expired","message":"The license has expired."}' }
  const renewed = ok(base({ issuedAt: at(48).toISOString(), expiresAt: at(400 * 24).toISOString(), refreshAfter: at(72).toISOString(), offlineUntil: at(32 * 24).toISOString() }))
  let now = t0
  const h = harness([ok(base({ expiresAt: at(24).toISOString() })), expired, renewed], { now: () => now })
  await h.client.activate('KEY')
  now = at(48)   // expired offline and due for a refresh
  const r = await h.client.refresh()
  assert.deepEqual([r.ok, r.code, r.state.status, r.state.payload !== null], [false, 'license_expired', 'Expired', true])   // kept
  assert.equal(h.sent[1].url, 'x/api/client/v2/refresh')
  now = at(49)   // an hour later
  assert.equal((await h.client.refresh()).state.status, 'Valid')   // the vendor renewed: valid again without the key
  assert.equal(h.sent.length, 3)

  // a token that hasn't expired by its own date: the server's answer counts, and every refresh asks again
  let later = t0
  const v = harness([ok(base({ maxUses: 5 })), expired, expired, renewed, expired], { now: () => later })
  await v.client.activate('KEY')
  later = at(48)
  assert.equal((await v.client.refresh()).state.status, 'Expired')
  assert.equal((await v.client.state()).status, 'Expired')
  later = at(49)
  assert.equal((await v.client.refresh()).state.status, 'Expired')   // asked again an hour later
  later = at(50)
  assert.equal((await v.client.refresh()).state.status, 'Valid')
  assert.equal((await v.client.consume()).code, 'license_expired')     // consume keeps it too
  assert.equal((await v.client.state()).status, 'Expired')
  assert.equal(v.sent.length, 5)
})

test('client: after license_expired, refresh() asks at most hourly unless forced; activate() is never held back', async () => {
  const expired = { status: 403, body: '{"code":"license_expired","message":"The license has expired."}' }
  let now = t0
  const h = harness([ok(base({ expiresAt: at(24).toISOString() })), expired, expired, expired,
    ok(base({ issuedAt: at(49).toISOString(), refreshAfter: at(72).toISOString(), offlineUntil: at(32 * 24).toISOString() }))], { now: () => now })
  await h.client.activate('KEY')
  now = at(48)
  assert.equal((await h.client.refresh()).code, 'license_expired')
  now = new Date(at(49).getTime() - 60_000)
  const held = await h.client.refresh()
  assert.deepEqual([held.ok, held.state.status, h.sent.length], [true, 'Expired', 2])   // within the hour: no request
  now = at(49)
  assert.equal((await h.client.refresh()).code, 'license_expired')
  assert.equal(h.sent.length, 3)                                                       // an hour later: asked again
  assert.equal((await h.client.refresh(true)).code, 'license_expired')                // force is never held back
  assert.equal((await h.client.activate('KEY')).state.status, 'Valid')
  assert.equal(h.sent.length, 5)
})

test('client: license_expired survives a restart', async () => {
  // The refused token is still locally valid: a restart used to turn it Valid again until refreshAfter.
  const expired = { status: 403, body: '{"code":"license_expired","message":"The license has expired."}' }
  const replies = [ok(base()), expired, expired, ok(base({ issuedAt: at(48).toISOString(), refreshAfter: at(72).toISOString(), offlineUntil: at(32 * 24).toISOString() }))]
  let now = t0
  const h = harness(replies, { now: () => now })
  await h.client.activate('KEY')
  now = at(48)
  assert.equal((await h.client.refresh()).state.status, 'Expired')
  // a new process on the same storage
  const restart = () => harness(replies, { now: () => now, storage: { get: (k) => h.m.get(k) ?? null, set: (k, v) => void h.m.set(k, v), remove: (k) => void h.m.delete(k) } })
  const r = restart()
  assert.equal((await r.client.state()).status, 'Expired')
  const held = await r.client.refresh()
  assert.deepEqual([held.ok, held.state.status, r.sent.length], [true, 'Expired', 0])   // within the hour: no request from the new process either
  now = at(49)
  assert.equal((await r.client.refresh()).code, 'license_expired')                     // asked again
  assert.equal(r.sent.length, 1)
  now = at(50)
  assert.equal((await r.client.refresh()).state.status, 'Valid')                       // renewed: the fresh token ends it
  assert.equal((await restart().client.state()).status, 'Valid')
})

test('client: returnBorrow only for a floating license', async () => {
  const h = harness([ok(base())])
  assert.equal((await h.client.returnBorrow()).ok, true)                // no license
  await h.client.activate('KEY')                                        // node-locked
  const r = await h.client.returnBorrow()
  assert.equal(r.ok, false)
  assert.equal(r.code, 'borrow_not_allowed')
  assert.equal(r.state.status, 'Valid')
  const end = at(14 * 24).toISOString()
  const t = harness([ok(base({ kind: 'trial', trial: true, licenseKey: '', expiresAt: end, refreshAfter: end, offlineUntil: end }))])
  await t.client.startTrial('kid')
  assert.equal((await t.client.returnBorrow()).code, 'borrow_not_allowed')
  assert.equal(h.sent.length + t.sent.length, 2)                        // only the activation and the trial
})

test('licenseExpiresAt is in the summary and never enforced', () => {
  const p = base({ expired: true, licenseExpiresAt: at(-72).toISOString() })
  assert.equal(evaluate(p, 'yt-app', fp, t0, t0), 'Valid')
  assert.equal(summarize(p).expiresAt, null)
  assert.deepEqual(summarize(p).licenseExpiresAt, at(-72))
  assert.equal(summarize(base()).licenseExpiresAt, null)
})

test('client: a keyed license of kind trial is an ordinary license', async () => {
  const keyed = base({ kind: 'trial', expiresAt: at(30 * 24).toISOString() })   // no trial: true
  assert.equal(summarize(keyed).isTrial, false)
  const h = harness([ok(keyed), ok(keyed), { status: 204, body: '' }], { now: () => at(48) })
  await h.client.activate('KEY')
  await h.client.refresh()
  assert.equal(h.sent[1].url, 'x/api/client/v2/refresh')
  await h.client.deactivate()
  assert.equal(h.sent[2].url, 'x/api/client/v2/deactivate')
})

test('client: sends its clock and checks maxAppVersion against appVersion', async () => {
  const m = new Map()
  const storage = { get: (k) => m.get(k) ?? null, set: (k, v) => void m.set(k, v), remove: (k) => void m.delete(k) }
  const sent = []
  const replies = [
    { status: 200, body: JSON.stringify({ token: token(base({ maxAppVersion: '1.9' })) }) },
    { status: 200, body: JSON.stringify({ token: token(base({ maxAppVersion: '2.1', expired: true })) }) },
  ]
  const client = createLicenseClient({
    apiUrl: 'x', publicKeyPem: pem, product: 'yt-app', fingerprint: fp, storage, now: () => t0, appVersion: '2.0.0',
    transport: async (r) => { sent.push(JSON.parse(r.body)); return replies.shift() },
  })
  const tooNew = await client.activate('KEY')
  assert.equal(sent[0].clientTime, t0.toISOString())
  assert.equal(tooNew.state.status, 'AppVersionNotAllowed')
  const ok = await client.refresh(true)
  assert.equal(sent[1].clientTime, t0.toISOString())
  assert.equal(ok.state.status, 'Valid')
  assert.equal(ok.state.summary.expired, true)
})

test('error codes: every server code has the shared fallback message (shared vectors)', () => {
  const v = load('error-messages.json')
  assert.equal(Object.keys(v.serverCodes).length, 33)
  assert.deepEqual({ ...ERROR_MESSAGES }, { ...v.serverCodes, ...v.clientCodes })
  for (const [code, text] of Object.entries(v.serverCodes)) {
    assert.equal(errorMessage(code), text, code)
    assert.equal(errorMessage(code, 'From the server.'), 'From the server.', code)   // the server's message wins
    const r = readResponse(403, JSON.stringify({ code }))                              // no message: the fallback text
    assert.equal(r.code, code)
    assert.equal(r.message, text, code)
    assert.equal(readResponse(403, JSON.stringify({ code, message: 'Server text.' })).message, 'Server text.')
  }
  assert.equal(errorMessage('something_new'), v.unknownMessage)
  assert.equal(errorMessage('toString'), v.unknownMessage)
  assert.equal(readResponse(403, '{"code":"something_new"}').message, v.unknownMessage)
})

test('error codes: no answer from the license server is network', () => {
  const v = load('error-messages.json')
  for (const [status, body] of [[0, ''], [502, '<html>'], [200, '<html>captive portal</html>'], [500, '{}']]) {
    const r = readResponse(status, body)
    assert.equal(r.code, 'network', `${status} ${body}`)
    assert.equal(r.message, v.clientCodes.network)
  }
  assert.equal(readUseResponse(0, '').code, 'network')
})

test('rate limits: Retry-After becomes retryAfterSeconds', async () => {
  const limited = '{"code":"rate_limited","message":"Slow down."}'
  assert.equal(readResponse(429, limited, '30').retryAfterSeconds, 30)
  assert.equal(readResponse(429, limited, 12).retryAfterSeconds, 12)
  assert.equal('retryAfterSeconds' in readResponse(429, limited), false)
  assert.equal('retryAfterSeconds' in readResponse(429, limited, 'Wed, 21 Oct 2026 07:28:00 GMT'), false)
  assert.equal(readUseResponse(429, limited, '5').retryAfterSeconds, 5)

  const m = new Map()
  const storage = { get: (k) => m.get(k) ?? null, set: (k, v) => void m.set(k, v), remove: (k) => void m.delete(k) }
  const client = createLicenseClient({
    apiUrl: 'x', publicKeyPem: pem, product: 'yt-app', fingerprint: fp, storage, now: () => t0,
    transport: async () => ({ status: 429, body: limited, retryAfter: '42' }),
  })
  const r = await client.activate('KEY')
  assert.equal(r.ok, false)
  assert.equal(r.code, 'rate_limited')
  assert.equal(r.retryAfterSeconds, 42)

  // The built-in fetch transport reads the header.
  const saved = globalThis.fetch
  globalThis.fetch = async () => new Response(limited, { status: 429, headers: { 'Retry-After': '7' } })
  try {
    const viaFetch = createLicenseClient({ apiUrl: 'https://api.example', publicKeyPem: pem, product: 'yt-app', fingerprint: fp, storage, now: () => t0 })
    assert.equal((await viaFetch.activate('KEY')).retryAfterSeconds, 7)
  } finally {
    globalThis.fetch = saved
  }
})
