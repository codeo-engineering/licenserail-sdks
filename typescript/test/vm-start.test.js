import { strict as assert } from 'node:assert'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { generateKeyPairSync } from 'node:crypto'
import { detectVirtualMachine, LicenseClient } from '../dist/index.js'
import { virtualMachineDetectionStarted } from '../dist/vm.js'

// Its own file (its own process): the probe must not have started at import, construction or an offline check.

const pem = generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ type: 'spki', format: 'pem' })
const machine = { machineId: 'm', diskId: 'd', hostName: 'h', boardId: 'b', os: 'windows' }

test('the VM probe starts only at the warm-up (or the first activate, checkout or trial), never at app start', () => {
  const dir = mkdtempSync(join(tmpdir(), 'lr-ts-vm-'))
  const options = { serverUrl: 'https://api.example', vendor: 'ten_x', product: 'app', publicKeyPem: pem, storageDir: dir, fingerprint: () => machine }
  const client = new LicenseClient(options)
  client.evaluateLocal()
  assert.equal(virtualMachineDetectionStarted(), false)

  new LicenseClient({ ...options, detectVirtualMachine: false }).warmUpVirtualMachineDetection()   // detection off: nothing
  new LicenseClient({ ...options, virtualMachine: true }).warmUpVirtualMachineDetection()          // fixed answer: nothing
  new LicenseClient({ ...options, virtualMachine: () => false }).warmUpVirtualMachineDetection()   // own detector: nothing
  assert.equal(virtualMachineDetectionStarted(), false)

  const started = Date.now()
  client.warmUpVirtualMachineDetection()
  assert.ok(Date.now() - started < 1000)   // returns at once; the probe runs in the background
  assert.equal(virtualMachineDetectionStarted(), true)
  const probe = detectVirtualMachine()
  client.warmUpVirtualMachineDetection()   // once per process
  assert.equal(detectVirtualMachine(), probe)
  rmSync(dir, { recursive: true, force: true })
  return probe.then((v) => assert.ok(v === null || typeof v === 'boolean'))
})
