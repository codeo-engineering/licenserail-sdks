import { strict as assert } from 'node:assert'
import { generateKeyPairSync, sign } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  appVersionAllowed, compareVersions, createLicenseClient, evaluate, fingerprintMatches, installationFingerprint, refreshRequest, summarize, trialRequest,
  activateRequest,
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

test('requests carry clientTime: given, now by default, left out with null', () => {
  const common = { apiUrl: 'x', product: 'p', fingerprint: fp }
  assert.equal(JSON.parse(activateRequest({ ...common, clientTime: t0 }).body).clientTime, t0.toISOString())
  assert.equal(JSON.parse(refreshRequest({ ...common, token: 't', clientTime: t0 }).body).clientTime, t0.toISOString())
  assert.equal(JSON.parse(trialRequest({ ...common, keyId: 'k', clientTime: '2026-12-01T10:00:00.000Z' }).body).clientTime, '2026-12-01T10:00:00.000Z')
  assert.equal('clientTime' in JSON.parse(activateRequest({ ...common, clientTime: null }).body), false)
  assert.ok(JSON.parse(trialRequest({ ...common, keyId: 'k' }).body).clientTime)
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
