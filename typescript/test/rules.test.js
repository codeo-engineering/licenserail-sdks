import { strict as assert } from 'node:assert'
import { generateKeyPairSync, sign } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  appVersionAllowed, cgroupIsContainer, collectFingerprint, compareVersions, cpuInfoHasHypervisor, detectVirtualMachine, ERROR_CODES, ERROR_MESSAGES, errorMessage, evaluate, fingerprintMatches,
  isVersion, isVirtualHardware, isVirtualMachine, isWsl, License, LicenseClient, linuxIsVirtual, parseWindowsComputerSystem, sysctlSaysVirtual,
} from '../dist/index.js'
import { fingerprintSources } from '../dist/fingerprint.js'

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

test('versions (shared vectors)', () => {
  const v = load('versions.json')
  for (const c of v.isVersion) assert.equal(isVersion(c.version), c.valid, `isVersion ${JSON.stringify(c.version)}`)
  for (const c of v.compare) assert.equal(Math.sign(compareVersions(c.a, c.b)), c.sign, `compare ${c.a} ${c.b}`)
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
    ['QEMU', 'KVM Virtual Machine'], ['Bochs', 'Bochs'], ['FreeBSD', 'BHYVE'],
  ]
  for (const [m, p] of vms) assert.equal(isVirtualHardware(m, p), true, `${m} / ${p}`)
  for (const [m, p] of [['Microsoft Corporation', 'Surface Laptop 5'], ['LENOVO', '20KVM00XUS'], ['Dell Inc.', 'XPS 15 9520'], [null, null],
    ['Amazon EC2', 'm5.large'], ['Amazon EC2', 'm5.metal'], ['Google', 'Google Compute Engine'], ['DigitalOcean', 'Droplet'], ['Hetzner', 'vServer'],
    ['Dell Inc.', 'Virtual Machine'], ['Xenon Systems', 'Kvmax 3'], ['QEMUtech', 'VMwareless']])
    assert.equal(isVirtualHardware(m, p), false, `${m} / ${p}`)
  assert.equal(cpuInfoHasHypervisor('processor\t: 0\nflags\t\t: fpu vme de pse tsc msr hypervisor lahf_lm\n'), true)
  assert.equal(cpuInfoHasHypervisor('processor\t: 0\nflags\t\t: fpu vme lahf_lm\nmodel name\t: hypervisor-free\n'), false)
  assert.equal(cgroupIsContainer('12:pids:/docker/3f1b2c\n'), true)
  assert.equal(cgroupIsContainer('11:cpuset:/kubepods/besteffort/pod1\n'), true)
  assert.equal(cgroupIsContainer('0::/init.scope\n'), false)
  assert.equal(sysctlSaysVirtual('1\n'), true)
  assert.equal(sysctlSaysVirtual('0\n'), false)
  assert.equal(cgroupIsContainer('1:name=systemd:/lxc/ct101\n'), true)
})

test('virtual machine rules: WSL, Linux, Windows hosts and guests', () => {
  const cpu = 'processor\t: 0\nflags\t\t: fpu vme hypervisor lahf_lm\n'
  assert.equal(isWsl('5.15.167.4-microsoft-standard-WSL2\n'), true)
  assert.equal(isWsl('4.4.0-19041-Microsoft'), true)
  assert.equal(isWsl('6.8.0-45-generic'), false)
  assert.equal(linuxIsVirtual({ osrelease: '5.15.167.4-microsoft-standard-WSL2', cpuinfo: cpu, cgroup: '0::/' }), false)
  // a container on a WSL2 kernel (Docker Desktop) is a container
  assert.equal(linuxIsVirtual({ osrelease: '5.15.167.4-microsoft-standard-WSL2', cpuinfo: cpu, containerFile: true }), true)
  assert.equal(linuxIsVirtual({ osrelease: '5.15.167.4-microsoft-standard-WSL2', cpuinfo: cpu, cgroup: '0::/docker/x' }), true)
  assert.equal(linuxIsVirtual({ osrelease: '4.4.0-19041-Microsoft', cpuinfo: cpu }), false)
  assert.equal(linuxIsVirtual({ osrelease: '6.8.0-45-generic', cpuinfo: cpu }), true)
  assert.equal(linuxIsVirtual({ osrelease: '6.8.0-45-generic', sysVendor: 'QEMU', productName: 'Standard PC' }), true)
  assert.equal(linuxIsVirtual({ osrelease: '6.8.0-45-generic', sysVendor: 'Dell Inc.', productName: 'PowerEdge R650', containerFile: true }), true)
  assert.equal(linuxIsVirtual({ osrelease: '6.8.0-45-generic', sysVendor: 'Dell Inc.', productName: 'PowerEdge R650', cgroup: '0::/kubepods/pod1' }), true)
  assert.equal(linuxIsVirtual({ osrelease: '6.8.0-45-generic', sysVendor: 'Dell Inc.', productName: 'PowerEdge R650', cpuinfo: 'flags\t: fpu\n', cgroup: '0::/init.scope' }), false)
  assert.equal(linuxIsVirtual({ osrelease: '6.8.0-1015-aws', sysVendor: 'Amazon EC2', productName: 'm5.metal', cpuinfo: 'flags\t: fpu\n', cgroup: '0::/' }), false)

  assert.equal(parseWindowsComputerSystem('Microsoft Corporation\r\nVirtual Machine\r\n'), true)   // Hyper-V guest
  assert.equal(parseWindowsComputerSystem('VMware, Inc.\r\nVMware7,1\r\n'), true)
  assert.equal(parseWindowsComputerSystem('Microsoft Corporation\r\nSurface Pro 9\r\n'), false)   // Hyper-V host
  assert.equal(parseWindowsComputerSystem('LENOVO\r\n21CBCTO1WW\r\n'), false)                    // VBS host
  assert.equal(parseWindowsComputerSystem(''), null)                                             // probe failed
})

test('detection is asynchronous and cached', async () => {
  const first = detectVirtualMachine()
  assert.ok(first instanceof Promise)
  const started = Date.now()
  isVirtualMachine()   // while the async probe runs: no second probe, no blocking
  assert.ok(Date.now() - started < 1000)
  assert.equal(detectVirtualMachine(), first)
  const v = await first
  assert.ok(v === null || typeof v === 'boolean')
  assert.equal(isVirtualMachine(), v === true)   // the sync form reuses the cached answer
})

test('error codes include the license rule codes', () => {
  for (const code of ['deactivation_limit_reached', 'device_banned', 'license_locked', 'clock_offset', 'app_version_not_allowed', 'location_not_allowed',
    'borrow_not_allowed', 'seat_cooling_down', 'use_limit_reached', 'virtual_machine_not_allowed', 'ip_blocked'])
    assert.ok(Object.values(ERROR_CODES).includes(code), code)
})

test('error codes: every server code is known and has the shared fallback message (shared vectors)', () => {
  const v = load('error-messages.json')
  assert.equal(Object.keys(v.serverCodes).length, 33)
  const all = { ...v.serverCodes, ...v.clientCodes }
  assert.deepEqual(Object.values(ERROR_CODES).sort(), Object.keys(all).sort())
  assert.deepEqual({ ...ERROR_MESSAGES }, all)
  for (const [code, text] of Object.entries(all)) {
    assert.equal(errorMessage(code), text, code)
    assert.equal(errorMessage(code, 'From the server.'), 'From the server.', code)   // the server's message wins
  }
  assert.equal(errorMessage('something_new'), v.unknownMessage)
  assert.equal(errorMessage(undefined), v.unknownMessage)
  assert.equal(errorMessage('toString'), v.unknownMessage)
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
    return { ok: r.status >= 200 && r.status < 300, status: r.status, text: async () => r.body, headers: new Headers(r.headers ?? {}) }
  }
  const client = new LicenseClient({
    serverUrl: 'https://api.example', vendor: 'ten_x', product: 'app', publicKeyPem: pem, storageDir: dir, appVersion: '2.0.0',
    machineName: 'PC', keyId: 'kid-1', fingerprint: () => machine, now: () => now, fetch, virtualMachine: () => true, ...options,
  })
  return {
    client, sent, dir,
    reply: (p) => replies.push({ status: 200, body: JSON.stringify({ token: token(p) }) }),
    replyRaw: (status, body, headers) => replies.push({ status, body, headers }),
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
  assert.equal(h.sent[0].body.publicKey, pem.replace(/-----[^-]+-----|\s/g, ''))
  assert.equal(h.sent[0].body.clientTime, t0.toISOString())
  assert.equal(h.client.isVirtualMachine(), true)
  assert.equal(await h.client.isVirtualMachineAsync(), true)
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
  assert.equal(await off.client.isVirtualMachineAsync(), false)
  off.done()
  const later = harness({ virtualMachine: async () => true })   // an asynchronous detector is awaited
  later.reply(payload())
  await later.client.activate('KEY')
  assert.equal(later.sent[0].body.virtualMachine, true)
  later.done()
})

test('sendMachineName false: no host name in activate and trial; an app-given name is still sent', async () => {
  const end = at(14 * 24).toISOString()
  const trial = payload({ kind: 'trial', trial: true, licenseKey: '', expiresAt: end, refreshAfter: end, offlineUntil: end })
  const off = harness({ machineName: undefined, sendMachineName: false })
  off.reply(payload())
  await off.client.activate('KEY')
  assert.equal('machineName' in off.sent[0].body, false)   // checkout uses the same activation body
  off.done()
  const offTrial = harness({ machineName: undefined, sendMachineName: false })
  offTrial.reply(trial)
  await offTrial.client.startTrial()
  assert.equal('machineName' in offTrial.sent[0].body, false)
  offTrial.done()
  const named = harness({ machineName: undefined, sendMachineName: false })
  named.reply(payload())
  await named.client.activate('KEY', 'Front desk')
  assert.equal(named.sent[0].body.machineName, 'Front desk')
  named.done()
  const option = harness({ sendMachineName: false })   // machineName option 'PC'
  option.reply(trial)
  await option.client.startTrial()
  assert.equal(option.sent[0].body.machineName, 'PC')
  option.done()
  const byDefault = harness({ machineName: undefined })
  byDefault.reply(payload())
  await byDefault.client.activate('KEY')
  assert.equal(typeof byDefault.sent[0].body.machineName, 'string')
  byDefault.done()
})

/** Canned command output and files for each platform; records every command run and file read. */
function fakeSources(os) {
  const touched = []
  const outputs = {
    reg: '    MachineGuid    REG_SZ    abc-123',
    cmd: ' Volume Serial Number is ABCD-1234',
    powershell: '4C4C4544-0031-3510-8052-B4C04F333232',
    ioreg: '"IOPlatformSerialNumber" = "C02X"\n"IOPlatformUUID" = "4C4C4544-0031-3510-8052-B4C04F333232"',
    diskutil: 'Volume UUID: 1234ABCD-0000-1111-2222-333344445555',
    scutil: 'mac',
    blkid: '1234abcd-0000',
  }
  const files = {
    '/etc/machine-id': 'mid',
    '/proc/self/mountinfo': '36 35 98:0 / / rw - ext4 /dev/sda1 rw',
    '/sys/class/dmi/id/product_uuid': '4C4C4544-0031-3510-8052-B4C04F333232',
  }
  return {
    touched,
    sources: {
      run: (cmd) => { touched.push(cmd); return outputs[cmd] ?? null },
      readFirst: (...paths) => { touched.push(paths[0]); return files[paths[0]] ?? null },
      platform: () => os,
      hostname: () => 'host-1',
    },
  }
}

const DISK_OR_BOARD = ['cmd', 'diskutil', 'blkid', 'powershell', '/proc/self/mountinfo', '/sys/class/dmi/id/product_uuid']

/** Runs fn with the fingerprint sources replaced by fakeSources(os); returns fn's result and what was touched. */
async function withFakeSources(os, fn) {
  const saved = { ...fingerprintSources }
  const fake = fakeSources(os)
  Object.assign(fingerprintSources, fake.sources)
  try {
    return { result: await fn(), touched: fake.touched }
  } finally {
    Object.assign(fingerprintSources, saved)
  }
}

test('includeDiskId / includeBoardId false: those parts are not collected and sent as "none"', async () => {
  for (const os of ['win32', 'darwin', 'linux']) {
    const { result: all } = await withFakeSources(os, () => collectFingerprint('ten_x', 'app'))
    assert.notEqual(all.diskId, 'none', os)
    assert.notEqual(all.boardId, 'none', os)
    const { result: off, touched } = await withFakeSources(os, () => collectFingerprint('ten_x', 'app', { includeDiskId: false, includeBoardId: false }))
    assert.equal(off.diskId, 'none', os)
    assert.equal(off.boardId, 'none', os)
    assert.equal(off.machineId, all.machineId, os)
    assert.equal(off.hostName, all.hostName, os)
    assert.deepEqual(touched.filter((v) => DISK_OR_BOARD.includes(v)), [], os)   // no command or file just for them
    const { result: noBoard } = await withFakeSources(os, () => collectFingerprint('ten_x', 'app', { includeBoardId: false }))
    assert.deepEqual([noBoard.diskId, noBoard.boardId], [all.diskId, 'none'], os)
    const { result: noDisk } = await withFakeSources(os, () => collectFingerprint('ten_x', 'app', { includeDiskId: false, includeBoardId: true }))
    assert.deepEqual([noDisk.diskId, noDisk.boardId], ['none', all.boardId], os)
  }
})

test('the client passes includeDiskId / includeBoardId to fingerprint collection', async () => {
  const { result: body, touched } = await withFakeSources('linux', async () => {
    const h = harness({ fingerprint: undefined, includeDiskId: false, includeBoardId: false })
    h.reply(payload())
    await h.client.activate('KEY')
    h.done()
    return h.sent[0].body
  })
  assert.equal(body.fingerprint.diskId, 'none')
  assert.equal(body.fingerprint.boardId, 'none')
  assert.notEqual(body.fingerprint.machineId, 'none')
  assert.deepEqual(touched.filter((v) => DISK_OR_BOARD.includes(v)), [])
  const { result: onBody } = await withFakeSources('linux', async () => {
    const h = harness({ fingerprint: undefined })
    h.reply(payload())
    await h.client.activate('KEY')
    h.done()
    return h.sent[0].body
  })
  assert.notEqual(onBody.fingerprint.diskId, 'none')
  assert.notEqual(onBody.fingerprint.boardId, 'none')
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
  assert.equal((await h.client.borrow(8)).errorCode, 'no_license')   // nothing checked out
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

test('consume and borrow without a license or a count send nothing', async () => {
  const h = harness()
  assert.equal((await h.client.consume()).errorCode, 'no_license')
  assert.equal((await h.client.borrow(8)).errorCode, 'no_license')
  h.reply(payload())
  await h.client.activate('KEY')
  assert.equal((await h.client.consume(0)).errorCode, 'bad_request')
  assert.equal((await h.client.consume(-3)).errorCode, 'bad_request')
  assert.equal((await h.client.borrow(8)).errorCode, 'borrow_not_allowed')   // not floating
  assert.equal(h.sent.length, 1)
  h.done()
})

test('consume: a revoking code removes the license, others keep it', async () => {
  const h = harness()
  h.reply(payload({ maxUses: 10 }))
  await h.client.activate('KEY')
  h.replyRaw(429, '{"code":"rate_limited","message":"Slow down."}')
  await h.client.consume()
  assert.equal(h.client.evaluateLocal().valid, true)
  h.replyRaw(403, '{"code":"license_revoked","message":"Revoked."}')
  assert.equal((await h.client.consume()).errorCode, 'license_revoked')
  assert.equal(h.client.evaluateLocal().status, 'Missing')
  h.done()
})

test('returnBorrow releases the seat', async () => {
  const h = harness()
  h.reply(payload({ floating: true, borrowedUntil: at(24).toISOString(), offlineUntil: at(24).toISOString() }))
  await h.client.activate('KEY')
  h.replyRaw(204, '')
  assert.equal((await h.client.returnBorrow()).success, true)
  assert.equal(h.sent.at(-1).path, '/api/client/v2/floating/release')
  assert.equal(h.client.evaluateLocal().status, 'Missing')
  h.done()
})

test('a keyless trial is never sent to the server', async () => {
  const h = harness()
  const end = at(14 * 24).toISOString()
  h.reply(payload({ kind: 'trial', trial: true, licenseKey: '', expiresAt: end, refreshAfter: end, offlineUntil: end }))
  assert.equal((await h.client.startTrial()).success, true)
  const stored = readFileSync(join(h.dir, 'license.lic'), 'utf8')
  if (process.platform !== 'win32') {
    assert.equal(statSync(join(h.dir, 'license.lic')).mode & 0o777, 0o600)   // the license file: this user only (26007-312)
    assert.deepEqual(readdirSync(h.dir).filter((f) => f.endsWith('.tmp')), [])
  }
  assert.equal((await h.client.consume()).errorCode, 'bad_request')
  assert.equal((await h.client.borrow(8)).errorCode, 'bad_request')
  await h.client.refresh()
  assert.equal(h.sent.length, 1)   // only the trial request
  assert.equal(readFileSync(join(h.dir, 'license.lic'), 'utf8'), stored)   // unchanged
  assert.equal(h.client.evaluateLocal().valid, true)
  h.done()
})

test('borrow and consume: a revoking code or lease_expired removes the license', async () => {
  const h = harness()
  h.reply(payload({ floating: true }))
  await h.client.activate('KEY')
  h.replyRaw(400, '{"code":"borrow_not_allowed","message":"Up to 24 hours."}')
  await h.client.borrow(48)
  assert.equal(h.client.evaluateLocal().valid, true)   // kept
  h.replyRaw(410, '{"code":"lease_expired","message":"The lease expired."}')
  await h.client.borrow(8)
  assert.equal(h.client.evaluateLocal().status, 'Missing')   // as in refresh
  assert.equal((await h.client.borrow(0)).errorCode, 'bad_request')
  assert.equal(h.sent.length, 3)
  h.done()
  const c = harness()
  c.reply(payload({ maxUses: 10 }))
  await c.client.activate('KEY')
  c.replyRaw(410, '{"code":"lease_expired","message":"The lease expired."}')
  await c.client.consume()
  assert.equal(c.client.evaluateLocal().status, 'Missing')
  c.done()
})

test('returnBorrow only for a floating license', async () => {
  const h = harness()
  assert.equal((await h.client.returnBorrow()).success, true)   // no license
  h.reply(payload())   // node-locked
  await h.client.activate('KEY')
  assert.equal((await h.client.returnBorrow()).errorCode, 'borrow_not_allowed')
  assert.equal(h.client.evaluateLocal().valid, true)
  assert.equal(h.sent.length, 1)
  h.done()
  const t = harness()
  const end = at(14 * 24).toISOString()
  t.reply(payload({ kind: 'trial', trial: true, licenseKey: '', expiresAt: end, refreshAfter: end, offlineUntil: end }))
  await t.client.startTrial()
  assert.equal((await t.client.returnBorrow()).errorCode, 'borrow_not_allowed')
  assert.equal(t.client.evaluateLocal().valid, true)
  assert.equal(t.sent.length, 1)
  t.done()
})

test('licenseExpiresAt is shown, never enforced', () => {
  const p = payload({ expired: true, licenseExpiresAt: at(-72).toISOString() })   // allow strategy after expiry
  const l = new License(p)
  assert.equal(l.expiresAt, null)
  assert.deepEqual(l.licenseExpiresAt, at(-72))
  assert.equal(evaluate(p, 'app', machine, t0, t0), 'Valid')
  assert.equal(new License(payload()).licenseExpiresAt, null)
})

test('a keyed license of kind trial is an ordinary license', async () => {
  const h = harness()
  const keyed = payload({ kind: 'trial', expiresAt: at(30 * 24).toISOString() })   // no trial: true
  h.reply(keyed)
  await h.client.activate('KEY')
  assert.equal(h.client.license.isTrial, false)
  h.setNow(at(48))   // refresh is due
  h.reply(keyed)
  await h.client.check()
  assert.equal(h.sent.at(-1).path, '/api/client/v2/refresh')
  h.replyRaw(204, '')
  assert.equal((await h.client.deactivate()).success, true)
  assert.equal(h.sent.at(-1).path, '/api/client/v2/deactivate')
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

const licenseExpired = '{"code":"license_expired","message":"The license has expired."}'

test('license_expired keeps the license, reports Expired and a renewal is picked up by the next check', async () => {
  const h = harness()
  h.reply(payload({ expiresAt: at(24).toISOString() }))
  await h.client.activate('KEY')
  h.setNow(at(48))   // expired offline and due for a refresh
  h.replyRaw(403, licenseExpired)
  let r = await h.client.check()
  assert.equal(h.sent.at(-1).path, '/api/client/v2/refresh')
  assert.deepEqual([r.status, r.valid, r.license !== null], ['Expired', false, true])   // kept: the device is still activated
  assert.equal(h.client.lastServerMessage, 'The license has expired.')
  h.setNow(at(49))   // an hour later
  h.reply(payload({ issuedAt: at(48).toISOString(), expiresAt: at(400 * 24).toISOString(), refreshAfter: at(72).toISOString(), offlineUntil: at(32 * 24).toISOString() }))
  r = await h.client.check()   // the vendor renewed: valid again without the key
  assert.equal(r.valid, true)
  assert.equal(h.sent.length, 3)
  h.done()

  // a token that hasn't expired by its own date: the server's answer counts, and every check asks again
  const v = harness()
  v.reply(payload())
  await v.client.activate('KEY')
  v.setNow(at(48))
  v.replyRaw(403, licenseExpired)
  assert.equal((await v.client.check()).status, 'Expired')
  assert.equal(v.client.evaluateLocal().status, 'Expired')
  v.setNow(at(49))
  v.replyRaw(403, licenseExpired)
  assert.equal((await v.client.check()).status, 'Expired')
  assert.equal(v.sent.length, 3)
  v.setNow(at(50))
  v.reply(payload({ issuedAt: at(48).toISOString(), refreshAfter: at(72).toISOString(), offlineUntil: at(32 * 24).toISOString() }))
  assert.equal((await v.client.check()).valid, true)
  v.replyRaw(403, licenseExpired)   // consume keeps it too
  assert.equal((await v.client.consume()).errorCode, 'license_expired')
  assert.equal(v.client.evaluateLocal().status, 'Expired')
  v.done()
})

test('after license_expired, check() asks the server at most hourly; refresh() and activate() are never held back', async () => {
  const h = harness()
  h.reply(payload({ expiresAt: at(24).toISOString() }))
  await h.client.activate('KEY')
  h.setNow(at(48))
  h.replyRaw(403, licenseExpired)
  assert.equal((await h.client.check()).status, 'Expired')
  assert.equal(h.sent.length, 2)
  h.setNow(new Date(at(49).getTime() - 60_000))
  assert.equal((await h.client.check()).status, 'Expired')
  assert.equal(h.sent.length, 2)   // within the hour: no request
  h.setNow(at(49))
  h.replyRaw(403, licenseExpired)
  assert.equal((await h.client.check()).status, 'Expired')
  assert.equal(h.sent.length, 3)   // an hour later: asked again
  h.replyRaw(403, licenseExpired)
  await h.client.refresh()
  assert.equal(h.sent.length, 4)
  h.reply(payload({ issuedAt: at(49).toISOString(), expiresAt: at(400 * 24).toISOString(), refreshAfter: at(72).toISOString(), offlineUntil: at(32 * 24).toISOString() }))
  assert.equal((await h.client.activate('KEY')).success, true)
  assert.equal((await h.client.check()).valid, true)
  h.done()
})

test('license_expired survives a restart', async () => {
  // The refused token is still locally valid: a restart used to turn it Valid again until refreshAfter.
  const h = harness()
  h.reply(payload())
  await h.client.activate('KEY')
  h.setNow(at(48))
  h.replyRaw(403, licenseExpired)
  assert.equal((await h.client.check()).status, 'Expired')
  h.replyRaw(403, licenseExpired)
  h.reply(payload({ issuedAt: at(48).toISOString(), refreshAfter: at(72).toISOString(), offlineUntil: at(32 * 24).toISOString() }))
  const restarted = new LicenseClient(h.client['options'])   // a new process on the same storage
  assert.equal(restarted.evaluateLocal().status, 'Expired')
  assert.equal((await restarted.check()).status, 'Expired')
  assert.equal(h.sent.length, 2)   // within the hour: no request from the new process either
  h.setNow(at(49))
  assert.equal((await restarted.check()).status, 'Expired')   // asked again
  assert.equal(h.sent.length, 3)
  h.setNow(at(50))
  assert.equal((await restarted.check()).valid, true)   // renewed: the fresh token ends it
  assert.equal(new LicenseClient(h.client['options']).evaluateLocal().valid, true)
  h.done()
})

test('a check() that cannot reach the server says network until a refresh succeeds', async () => {
  let down = false
  const h = harness()
  h.reply(payload())
  await h.client.activate('KEY')
  h.setNow(at(48))   // due
  const real = h.client['options'].fetch
  h.client['options'].fetch = async (...a) => { if (down) throw new TypeError('fetch failed'); return real(...a) }   // a network error
  down = true
  const offline = await h.client.check()
  assert.equal(offline.valid, true)   // the result itself doesn't change
  assert.equal(h.client.lastErrorCode, 'network')
  down = false
  h.replyRaw(403, '{"code":"clock_offset","message":"Wrong time."}')
  await h.client.check()
  assert.equal(h.client.lastErrorCode, 'clock_offset')
  h.reply(payload({ issuedAt: at(48).toISOString(), refreshAfter: at(72).toISOString(), offlineUntil: at(32 * 24).toISOString() }))
  assert.equal((await h.client.check()).valid, true)
  assert.equal(h.client.lastErrorCode, null)
  h.done()
})

test('a suspension is named and cleared when resumed', async () => {
  const h = harness()
  h.reply(payload())
  await h.client.activate('KEY')
  h.reply(payload({ suspended: true }))   // a suspension comes as a signed token, not an error
  await h.client.refresh()
  assert.equal(h.client.evaluateLocal().status, 'Suspended')
  assert.equal(h.client.lastErrorCode, 'license_suspended')
  assert.equal(h.client.lastServerMessage, errorMessage('license_suspended'))
  h.reply(payload())
  await h.client.refresh()
  assert.equal(h.client.evaluateLocal().valid, true)
  assert.equal(h.client.lastErrorCode, null)
  assert.equal(h.client.lastServerMessage, null)
  h.done()
})

test('a refusal without a message gets the fallback text; Retry-After becomes retryAfterSeconds', async () => {
  const v = load('error-messages.json')
  const h = harness()
  for (const [code, text] of Object.entries(v.serverCodes)) {
    h.replyRaw(403, JSON.stringify({ code }))
    const r = await h.client.activate('KEY')
    assert.equal(r.errorCode, code)
    assert.equal(r.message, text, code)
  }
  h.replyRaw(403, JSON.stringify({ code: 'license_in_use', message: 'Server text.' }))
  assert.equal((await h.client.activate('KEY')).message, 'Server text.')
  h.replyRaw(403, JSON.stringify({ code: 'something_new' }))
  assert.equal((await h.client.activate('KEY')).message, v.unknownMessage)

  h.replyRaw(429, JSON.stringify({ code: 'rate_limited', message: 'Slow down.' }), { 'Retry-After': '30' })
  const limited = await h.client.activate('KEY')
  assert.equal(limited.errorCode, 'rate_limited')
  assert.equal(limited.retryAfterSeconds, 30)
  h.replyRaw(429, JSON.stringify({ code: 'rate_limited' }))
  const noHeader = await h.client.activate('KEY')
  assert.equal(noHeader.message, v.serverCodes.rate_limited)
  assert.equal('retryAfterSeconds' in noHeader, false)
  h.done()
})

// checkout() used to answer "checked out" for a token it couldn't verify and hadn't stored: a Test key in a Live build (26007-353).
test('checkout refuses a token signed with the key of another environment, like activate', async () => {
  const other = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const floating = payload({ floating: true, issuedAt: t0.toISOString() })
  const body = b64url(JSON.stringify(floating))
  const foreign = `${body}.${b64url(sign('sha256', Buffer.from(body), { key: other.privateKey, dsaEncoding: 'ieee-p1363' }))}`
  for (const [sent, expected] of [[foreign, { success: false, errorCode: 'invalid_token' }], [token(floating), { success: true, errorCode: undefined }]]) {
    const dir = mkdtempSync(join(tmpdir(), 'lr-ts-checkout-'))
    const client = new LicenseClient({
      serverUrl: 'https://api.example', vendor: 'ten_x', product: 'app', publicKeyPem: pem, storageDir: dir, fingerprint: () => machine,
      virtualMachine: false, now: () => t0, fetch: async () => new Response(JSON.stringify({ token: sent }), { status: 200 }),
    })
    for (const call of ['checkout', 'activate']) {
      const r = await client[call]('KEY')
      assert.deepEqual({ success: r.success, errorCode: r.errorCode }, expected, call)
      assert.equal(client.license !== null, expected.success, call)
    }
    client.stopHeartbeat()
    rmSync(dir, { recursive: true, force: true })
  }
})
