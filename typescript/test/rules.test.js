import { strict as assert } from 'node:assert'
import { generateKeyPairSync, sign } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  appVersionAllowed, cgroupIsContainer, compareVersions, cpuInfoHasHypervisor, ERROR_CODES, evaluate, fingerprintMatches, isVirtualHardware,
  isVirtualMachine, License, LicenseClient, sysctlSaysVirtual,
} from '../dist/index.js'

// License rules (license-rules.md): matching strategies, app versions, expiry flags, VM detection and the new requests.

const load = (name) => JSON.parse(readFileSync(new URL(`../../test-vectors/${name}`, import.meta.url), 'utf8'))

const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
const pem = publicKey.export({ type: 'spki', format: 'pem' })
const b64url = (b) => Buffer.from(b).toString('base64url')
function token(payload) {
  const body = b64url(JSON.stringify(payload))
  return `${body}.${b64url(sign('sha256', Buffer.from(body), { key: privateKey, dsaEncoding: 'ieee-p1363' }))}`
}

const machine = { machineId: 'm', diskId: 'd', hostName: 'h', boardId: 'b', os: 'windows' }
const t0 = new Date('2026-12-01T10:00:00Z')
const at = (hours) => new Date(t0.getTime() + hours * 3600_000)
const payload = (over = {}) => ({
  licenseId: 'l', activationId: 'a', licenseKey: 'K', product: 'app', customer: 'Acme', kind: 'full', expiresAt: null,
  issuedAt: t0.toISOString(), refreshAfter: at(24).toISOString(), offlineUntil: at(30 * 24).toISOString(), fingerprint: machine,
  suspended: false, ...over,
})

test('match strategies (shared vectors)', () => {
  for (const c of load('match-strategies.json').cases) assert.equal(fingerprintMatches(c.registered, c.presented, c.strategy), c.matches, c.name)
})

test("the token's matching is applied offline", () => {
  const changed = { ...machine, machineId: 'x', diskId: 'y' }   // board + host name still match
  assert.equal(evaluate(payload(), 'app', changed, t0, t0), 'Valid')
  assert.equal(evaluate(payload({ matching: 'strict' }), 'app', changed, t0, t0), 'WrongMachine')
  assert.equal(evaluate(payload({ matching: 'loose' }), 'app', { ...machine, machineId: 'x', diskId: 'y', boardId: 'z' }, t0, t0), 'Valid')
})

test('version comparison like the server', () => {
  assert.equal(compareVersions('1.10.2', '1.9'), 1)
  assert.equal(compareVersions('2.0', '2.0.0'), 0)
  assert.equal(compareVersions('v3.1-beta', '3.1'), 0)
  assert.equal(compareVersions('3.1.0+build5', '3.2'), -1)
  assert.equal(appVersionAllowed('2.3', '2.3.0'), true)
  assert.equal(appVersionAllowed('2.3', '2.10'), false)
  assert.equal(appVersionAllowed('2.3', null), true)
  assert.equal(appVersionAllowed('2.3', 'nightly'), true)
  assert.equal(appVersionAllowed(undefined, '9.9'), true)
})

test('maxAppVersion, expired, grace and the license summary', () => {
  const p = payload({ maxAppVersion: '2.3' })
  assert.equal(evaluate(p, 'app', machine, t0, t0, '2.2.9'), 'Valid')
  assert.equal(evaluate(p, 'app', machine, t0, t0, '2.10'), 'AppVersionNotAllowed')
  assert.equal(evaluate(p, 'app', machine, t0, t0), 'Valid')

  const kept = payload({ expired: true })
  assert.equal(evaluate(kept, 'app', machine, at(240), t0), 'Valid')
  assert.equal(new License(kept).isExpired, true)

  const grace = payload({ expiresAt: at(120).toISOString(), graceUntil: at(120).toISOString() })
  assert.equal(evaluate(grace, 'app', machine, at(119), t0), 'Valid')
  assert.equal(evaluate(grace, 'app', machine, at(120), t0), 'Expired')
  assert.equal(new License(grace).isInGrace, true)
  assert.deepEqual(new License(grace).graceUntil, at(120))

  const l = new License(payload({ borrowedUntil: at(48).toISOString(), maxUses: 100, uses: 7, overage: true, matching: 'loose', maxAppVersion: '2' }))
  assert.deepEqual(l.borrowedUntil, at(48))
  assert.equal(l.isBorrowed, true)
  assert.deepEqual([l.maxUses, l.uses, l.isOverage, l.matching, l.maxAppVersion], [100, 7, true, 'loose', '2'])
  const plain = new License(payload())
  assert.deepEqual([plain.matching, plain.isExpired, plain.isInGrace, plain.maxUses, plain.borrowedUntil], ['default', false, false, null, null])
})

test('virtual machine detection parsers', () => {
  const vms = [
    ['VMware, Inc.', 'VMware Virtual Platform'], ['innotek GmbH', 'VirtualBox'], ['QEMU', 'Standard PC (Q35 + ICH9, 2009)'], ['Red Hat', 'KVM'],
    ['Xen', 'HVM domU'], ['Parallels International GmbH.', 'Parallels ARM Virtual Machine'], ['Microsoft Corporation', 'Virtual Machine'],
    ['Amazon EC2', 'm5.large'], ['Google', 'Google Compute Engine'],
  ]
  for (const [m, p] of vms) assert.equal(isVirtualHardware(m, p), true, `${m} / ${p}`)
  for (const [m, p] of [['Microsoft Corporation', 'Surface Laptop 5'], ['LENOVO', '20KVM00XUS'], ['Dell Inc.', 'XPS 15 9520'], [null, null]])
    assert.equal(isVirtualHardware(m, p), false, `${m} / ${p}`)
  assert.equal(cpuInfoHasHypervisor('processor\t: 0\nflags\t\t: fpu vme de pse tsc msr hypervisor lahf_lm\n'), true)
  assert.equal(cpuInfoHasHypervisor('processor\t: 0\nflags\t\t: fpu vme lahf_lm\nmodel name\t: hypervisor-free\n'), false)
  assert.equal(cgroupIsContainer('12:pids:/docker/3f1b2c\n'), true)
  assert.equal(cgroupIsContainer('11:cpuset:/kubepods/besteffort/pod1\n'), true)
  assert.equal(cgroupIsContainer('0::/init.scope\n'), false)
  assert.equal(sysctlSaysVirtual('1\n'), true)
  assert.equal(sysctlSaysVirtual('0\n'), false)
  assert.equal(typeof isVirtualMachine(), 'boolean')   // runs on this machine without throwing
})

test('error codes include the license rule codes', () => {
  for (const code of ['deactivation_limit_reached', 'device_banned', 'license_locked', 'clock_offset', 'app_version_not_allowed', 'location_not_allowed',
    'borrow_not_allowed', 'seat_cooling_down', 'use_limit_reached', 'virtual_machine_not_allowed', 'ip_blocked'])
    assert.ok(Object.values(ERROR_CODES).includes(code), code)
})

// ------------------------------------------------------------------ requests

function harness(options = {}) {
  let now = t0
  const dir = mkdtempSync(join(tmpdir(), 'lr-ts-'))
  const sent = []
  const replies = []
  const fetch = async (url, init) => {
    sent.push({ path: new URL(url).pathname, body: JSON.parse(init.body) })
    const r = replies.shift()
    return { ok: r.status >= 200 && r.status < 300, status: r.status, text: async () => r.body }
  }
  const client = new LicenseClient({
    serverUrl: 'https://api.example', vendor: 'ten_x', product: 'app', publicKeyPem: pem, storageDir: dir, appVersion: '2.0.0',
    machineName: 'PC', keyId: 'kid-1', fingerprint: () => machine, now: () => now, fetch, virtualMachine: () => true, ...options,
  })
  return {
    client, sent,
    reply: (p) => replies.push({ status: 200, body: JSON.stringify({ token: token(p) }) }),
    replyRaw: (status, body) => replies.push({ status, body }),
    setNow: (d) => { now = d },
    done: () => rmSync(dir, { recursive: true, force: true }),
  }
}

test('activate and refresh send virtualMachine and clientTime', async () => {
  const h = harness()
  h.reply(payload())
  assert.equal((await h.client.activate('KEY')).success, true)
  assert.equal(h.sent[0].path, '/api/client/v2/activate')
  assert.equal(h.sent[0].body.virtualMachine, true)
  assert.equal(h.sent[0].body.clientTime, t0.toISOString())
  assert.equal(h.client.isVirtualMachine(), true)
  h.reply(payload())
  await h.client.refresh()
  assert.equal(h.sent[1].path, '/api/client/v2/refresh')
  assert.equal(h.sent[1].body.clientTime, t0.toISOString())
  h.done()
})

test('virtual machine override and detection off', async () => {
  const fixed = harness({ virtualMachine: false })
  fixed.reply(payload())
  await fixed.client.activate('KEY')
  assert.equal(fixed.sent[0].body.virtualMachine, false)
  fixed.done()
  const off = harness({ virtualMachine: undefined, detectVirtualMachine: false })
  off.reply(payload())
  await off.client.activate('KEY')
  assert.equal(off.sent[0].body.virtualMachine, null)
  assert.equal(off.client.isVirtualMachine(), false)
  off.done()
})

test('startTrial: request, stored like a license, never refreshed', async () => {
  const h = harness()
  const end = at(14 * 24).toISOString()
  h.reply(payload({ kind: 'trial', trial: true, licenseKey: '', expiresAt: end, refreshAfter: end, offlineUntil: end }))
  const r = await h.client.startTrial()
  assert.equal(r.success, true, r.message)
  assert.equal(h.sent[0].path, '/api/client/v2/trial')
  assert.deepEqual(h.sent[0].body, {
    keyId: 'kid-1', product: 'app', fingerprint: machine, machineName: 'PC', appVersion: '2.0.0', virtualMachine: true, clientTime: t0.toISOString(),
  })
  const state = await h.client.check()
  assert.equal(state.valid, true)
  assert.equal(state.license.isTrial, true)
  h.setNow(at(15 * 24))
  assert.equal((await h.client.check()).status, 'Expired')
  assert.equal(h.sent.length, 1)
  h.done()

  const noKey = harness({ keyId: undefined })
  assert.equal((await noKey.client.startTrial()).errorCode, 'bad_request')
  assert.equal(noKey.sent.length, 0)
  noKey.done()

  const vm = harness()
  vm.replyRaw(403, '{"code":"virtual_machine_not_allowed","message":"No trials on virtual machines."}')
  assert.deepEqual(await vm.client.startTrial(), { success: false, errorCode: 'virtual_machine_not_allowed', message: 'No trials on virtual machines.' })
  vm.done()
})

test('floating: checkout, heartbeat, borrow, return early', async () => {
  const h = harness()
  const lease = payload({ floating: true, offlineUntil: at(1).toISOString(), leaseExpiresAt: at(1).toISOString() })
  h.replyRaw(400, '{"code":"bad_request","message":"This license is floating; check out a lease."}')
  h.reply(lease)
  assert.equal((await h.client.activate('KEY')).success, true)
  assert.equal(h.sent[1].path, '/api/client/v2/floating/checkout')
  assert.equal(h.sent[1].body.virtualMachine, true)
  assert.equal(h.sent[1].body.clientTime, t0.toISOString())

  h.reply(lease)
  await h.client.refresh()
  assert.equal(h.sent[2].path, '/api/client/v2/floating/heartbeat')
  assert.equal(h.sent[2].body.clientTime, t0.toISOString())

  h.reply({ ...lease, borrowedUntil: at(72).toISOString(), offlineUntil: at(72).toISOString(), leaseExpiresAt: at(72).toISOString() })
  const borrowed = await h.client.borrow(72)
  assert.equal(borrowed.success, true, borrowed.message)
  assert.equal(h.sent[3].path, '/api/client/v2/floating/borrow')
  const { token: sentToken, ...rest } = h.sent[3].body
  assert.ok(sentToken)
  assert.deepEqual(rest, { fingerprint: machine, hours: 72, appVersion: '2.0.0', clientTime: t0.toISOString() })
  assert.deepEqual(h.client.license.borrowedUntil, at(72))
  h.setNow(at(48))
  assert.equal(h.client.evaluateLocal().valid, true)   // offline, still borrowed

  h.replyRaw(204, '')
  assert.equal((await h.client.release()).success, true)
  assert.equal(h.sent[4].path, '/api/client/v2/floating/release')
  h.done()
})

test('borrow refusals keep the lease', async () => {
  const h = harness()
  assert.equal((await h.client.borrow(8)).errorCode, 'borrow_not_allowed')   // nothing checked out
  h.reply(payload({ floating: true }))
  await h.client.activate('KEY')
  h.replyRaw(400, '{"code":"borrow_not_allowed","message":"Up to 24 hours."}')
  assert.equal((await h.client.borrow(48)).errorCode, 'borrow_not_allowed')
  assert.equal(h.client.evaluateLocal().valid, true)
  await h.client.release().catch(() => undefined)
  h.done()
})

test('consume: uses and use_limit_reached', async () => {
  const h = harness()
  h.reply(payload({ maxUses: 10, uses: 0 }))
  await h.client.activate('KEY')
  h.replyRaw(200, '{"uses":3,"maxUses":10}')
  const used = await h.client.consume(3)
  assert.deepEqual([used.success, used.uses, used.maxUses], [true, 3, 10])
  assert.equal(h.sent[1].path, '/api/client/v2/use')
  assert.equal(h.sent[1].body.count, 3)
  assert.deepEqual(h.sent[1].body.fingerprint, machine)
  assert.ok(h.sent[1].body.token)
  h.replyRaw(403, '{"code":"use_limit_reached","message":"All uses of this license are used up."}')
  const refused = await h.client.consume()
  assert.equal(refused.success, false)
  assert.equal(refused.errorCode, 'use_limit_reached')
  assert.equal(h.sent[2].body.count, 1)
  assert.equal(h.client.evaluateLocal().valid, true)
  h.done()
})

test('an app newer than the license is refused offline; new error codes reach the app', async () => {
  const h = harness()   // app 2.0.0
  h.reply(payload({ maxAppVersion: '1.9' }))
  const r = await h.client.activate('KEY')
  assert.equal(r.success, false)
  assert.equal(r.errorCode, 'AppVersionNotAllowed')
  h.done()

  for (const code of ['deactivation_limit_reached', 'device_banned', 'license_locked', 'clock_offset', 'location_not_allowed', 'seat_cooling_down', 'ip_blocked']) {
    const e = harness()
    e.replyRaw(403, JSON.stringify({ code, message: 'Refused.' }))
    assert.deepEqual(await e.client.activate('KEY'), { success: false, errorCode: code, message: 'Refused.' })
    e.done()
  }

  const clock = harness()
  clock.reply(payload())
  await clock.client.activate('KEY')
  clock.replyRaw(403, '{"code":"clock_offset","message":"This computer\'s date or time is wrong."}')
  await clock.client.refresh()
  assert.equal(clock.client.evaluateLocal().valid, true)
  assert.equal(clock.client.lastServerMessage, "This computer's date or time is wrong.")
  clock.done()
})
