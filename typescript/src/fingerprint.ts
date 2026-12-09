import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { hostname, platform } from 'node:os'
import { hashComponent, type Fingerprint } from './core.js'

function run(cmd: string, args: string[]): string | null {
  try {
    return execFileSync(cmd, args, { encoding: 'utf8', timeout: 5000, windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] })
  } catch {
    return null
  }
}

function readFirst(...paths: string[]): string | null {
  for (const p of paths) {
    try {
      if (existsSync(p)) {
        const v = readFileSync(p, 'utf8').trim()
        if (v) return v
      }
    } catch {
      // not readable (often root-only)
    }
  }
  return null
}

/**
 * The commands, files, platform and host name fingerprint collection uses. Tests replace them to see what is run and read;
 * not exported from the package index, so not part of the public API.
 */
export const fingerprintSources = {
  run,
  readFirst,
  platform: (): string => platform(),
  hostname: (): string => hostname(),
}

/** SMBIOS placeholders some vendors ship instead of a real UUID. */
const placeholder = (v: string | null) =>
  !v || /^[0F-]+$/i.test(v.replace(/-/g, '')) || /^(03000200-0400-0500-0006-000700080009|FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF)$/i.test(v)

/**
 * Which optional identifiers to collect; a part left out isn't collected or sent (no command runs and no file is read just for it;
 * on macOS the system query that gives the serial number also returns the board ID, and it is discarded): "none" (UNAVAILABLE).
 */
export interface FingerprintOptions {
  /** Collect the disk identifier (default true; only false turns it off). */
  includeDiskId?: boolean
  /** Collect the board identifier (default true; only false turns it off). */
  includeBoardId?: boolean
}

type Parts = [string | null, string | null, string | null, string | null]

function windows(withDisk: boolean, withBoard: boolean): Parts {
  const { run, hostname } = fingerprintSources
  const reg = run('reg', ['query', 'HKLM\\SOFTWARE\\Microsoft\\Cryptography', '/v', 'MachineGuid', '/reg:64'])
  const machine = reg?.match(/MachineGuid\s+REG_SZ\s+(\S+)/i)?.[1] ?? null
  const vol = withDisk ? run('cmd', ['/c', 'vol', process.env.SystemDrive ?? 'C:']) : null
  const serial = vol?.match(/([0-9A-F]{4})-([0-9A-F]{4})/i)
  const disk = serial ? `${serial[1]}${serial[2]}`.toUpperCase() : null
  const uuidOut = withBoard ? run('powershell', ['-NoProfile', '-Command', '(Get-CimInstance Win32_ComputerSystemProduct).UUID'])?.trim() ?? null : null
  return [machine, disk, hostname(), placeholder(uuidOut) ? null : uuidOut]
}

function macos(withDisk: boolean, withBoard: boolean): Parts {
  const { run, hostname } = fingerprintSources
  // Also gives the machine id (serial number), so it runs with the board ID off too; the UUID in it is then discarded.
  const io = run('ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice']) ?? ''
  const platformUuid = withBoard ? io.match(/"IOPlatformUUID"\s*=\s*"([^"]+)"/)?.[1] ?? null : null
  const serial = io.match(/"IOPlatformSerialNumber"\s*=\s*"([^"]+)"/)?.[1] ?? null
  const diskInfo = withDisk ? run('diskutil', ['info', '/']) ?? '' : ''
  const volume = diskInfo.match(/Volume UUID:\s*([0-9A-F-]+)/i)?.[1] ?? null
  const host = run('scutil', ['--get', 'LocalHostName'])?.trim() || hostname()
  // machine = hardware serial (independent of the board UUID, so 2 signals remain), board = IOPlatformUUID.
  return [serial, volume, host, platformUuid]
}

function linux(withDisk: boolean, withBoard: boolean): Parts {
  const { run, readFirst, hostname } = fingerprintSources
  const machine = readFirst('/etc/machine-id', '/var/lib/dbus/machine-id')
  let disk: string | null = null
  const mounts = withDisk ? readFirst('/proc/self/mountinfo') : null
  const root = mounts?.split('\n').map((l) => l.split(' ')).find((f) => f[4] === '/')
  const device = root ? root[root.indexOf('-') + 2] : null
  if (device) {
    const out = run('blkid', ['-s', 'UUID', '-o', 'value', device])?.trim()
    disk = out || null
  }
  const board = withBoard ? readFirst('/sys/class/dmi/id/product_uuid') : null
  return [machine, disk, hostname(), placeholder(board) ? null : board]
}

/**
 * Collects and hashes the device fingerprint for `vendor` (organization ID) and `product` (Windows, macOS, Linux). With
 * `includeDiskId` / `includeBoardId` false that identifier isn't collected and "none" is sent instead (see FingerprintOptions and
 * LicenseClientOptions).
 */
export function collectFingerprint(vendor: string, product: string, options: FingerprintOptions = {}): Fingerprint {
  const p = fingerprintSources.platform()
  const os = p === 'win32' ? 'windows' : p === 'darwin' ? 'macos' : 'linux'
  const withDisk = options.includeDiskId !== false
  const withBoard = options.includeBoardId !== false
  const [m, d, h, b] = os === 'windows' ? windows(withDisk, withBoard) : os === 'macos' ? macos(withDisk, withBoard) : linux(withDisk, withBoard)
  return {
    machineId: hashComponent(vendor, product, 'machine', m),
    diskId: hashComponent(vendor, product, 'disk', d),
    hostName: hashComponent(vendor, product, 'host', h),
    boardId: hashComponent(vendor, product, 'board', b),
    os,
  }
}
