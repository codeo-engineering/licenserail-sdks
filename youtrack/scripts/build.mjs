// Builds dist/app-files: the files a YouTrack app copies in. licenserail-core.js is licenserail-embedded bundled into one
// readable CommonJS file (Marketplace rule: no obfuscation; plain bundling is fine).
import { build } from 'esbuild'
import { copyFileSync, existsSync, mkdirSync, readdirSync, rmdirSync, unlinkSync } from 'node:fs'
import { join } from 'node:path'

// Not cpSync/rmSync: Node 22's crash on Windows when the path has non-ASCII characters (e.g. the user's name).
function removeFolder(dir) {
  if (!existsSync(dir)) return
  for (const f of readdirSync(dir, { withFileTypes: true })) {
    if (f.isDirectory()) removeFolder(join(dir, f.name))
    else unlinkSync(join(dir, f.name))
  }
  rmdirSync(dir)
}

function copyFolder(from, to) {
  mkdirSync(to, { recursive: true })
  for (const f of readdirSync(from, { withFileTypes: true })) {
    if (f.isDirectory()) copyFolder(join(from, f.name), join(to, f.name))
    else copyFileSync(join(from, f.name), join(to, f.name))
  }
}

removeFolder('dist')
copyFolder('app-files', 'dist/app-files')
await build({
  entryPoints: ['../embedded/src/index.ts'],
  bundle: true,
  format: 'cjs',
  platform: 'neutral',
  target: 'es2020',
  minify: false,
  legalComments: 'inline',
  banner: { js: '// licenserail-embedded (MIT, Codeo Mühendislik ve Bilişim Teknolojileri Sanayi Ticaret Limited Şirketi), bundled for YouTrack apps. Do not edit; update with licenserail-youtrack.' },
  outfile: 'dist/app-files/licenserail-core.js',
})
console.log('dist/app-files ready')
