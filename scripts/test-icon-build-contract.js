const { strict: assert } = require('assert')
const { existsSync, readFileSync } = require('fs')
const { join, resolve } = require('path')
const { spawnSync } = require('child_process')

const root = resolve(__dirname, '..')
const electronRoot = join(root, 'src', 'electron')
const packagePath = join(electronRoot, 'package.json')
const builderPath = join(electronRoot, 'electron-builder.yml')
const buildExePath = join(root, 'build-exe.cmd')
const generatorPath = join(electronRoot, 'scripts', 'generate-icons.js')
const pngSignature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])

function assertBuildOrder(source, entries, label) {
  let previousIndex = -1
  for (const entry of entries) {
    const index = source.indexOf(entry)
    assert(index >= 0, `${label} is missing ${entry}`)
    assert(index > previousIndex, `${label} runs ${entry} out of order`)
    previousIndex = index
  }
}

function readPngDimensions(path) {
  const image = readFileSync(path)
  assert(image.subarray(0, pngSignature.length).equals(pngSignature), `${path} is not a PNG`)
  assert.equal(image.toString('ascii', 12, 16), 'IHDR', `${path} does not begin with IHDR`)
  return { width: image.readUInt32BE(16), height: image.readUInt32BE(20) }
}

function readIcoSizes(path) {
  const icon = readFileSync(path)
  assert.equal(icon.readUInt16LE(0), 0, 'ICO reserved field is invalid')
  assert.equal(icon.readUInt16LE(2), 1, 'ICO type is not an icon')
  const count = icon.readUInt16LE(4)
  assert(count > 1, 'ICO does not contain multiple images')
  const sizes = []
  for (let index = 0; index < count; index += 1) {
    const offset = 6 + index * 16
    const width = icon[offset] || 256
    const height = icon[offset + 1] || 256
    assert.equal(width, height, `ICO entry ${index} is not square`)
    const imageLength = icon.readUInt32LE(offset + 8)
    const imageOffset = icon.readUInt32LE(offset + 12)
    assert(imageOffset + imageLength <= icon.length, `ICO entry ${index} points outside the file`)
    assert(icon.subarray(imageOffset, imageOffset + pngSignature.length).equals(pngSignature),
      `ICO entry ${index} is not PNG encoded`)
    sizes.push(width)
  }
  return sizes
}

function main() {
  const packageJson = JSON.parse(readFileSync(packagePath, 'utf8'))
  const standardBuild = packageJson.scripts?.build || ''
  assertBuildOrder(standardBuild, [
    'node scripts/generate-icons.js',
    'npm run copy-native',
    'node scripts/verify-driver-signature.js',
    'electron-builder',
  ], 'package build script')

  const buildExe = readFileSync(buildExePath, 'utf8')
  const buildExeCommands = buildExe.split(/\r?\n/u)
    .map((line) => line.trim())
    .filter((line) => /^(?:call|powershell\.exe)\b/iu.test(line))
    .join('\n')
  assertBuildOrder(buildExeCommands, [
    'node.exe scripts\\generate-icons.js',
    'npm.cmd run copy-native',
    'npx.cmd electron-builder',
  ], 'build-exe.cmd')
  assert.equal((buildExeCommands.match(/generate-icons\.js/gu) || []).length, 1,
    'build-exe.cmd should generate icons exactly once')

  const builder = JSON.parse(readFileSync(builderPath, 'utf8'))
  assert.equal(builder.win?.icon, 'build/icon.ico', 'Windows packaging does not use the generated ICO')
  const copiedResources = new Map((builder.extraResources || []).map((entry) => [entry.from, entry.to]))
  assert.equal(copiedResources.get('build/icon.png'), 'assets/icon.png', 'packaged tray PNG is missing')
  assert.equal(copiedResources.get('build/icon.ico'), 'assets/icon.ico', 'packaged ICO is missing')

  const generated = spawnSync(process.execPath, [generatorPath], { cwd: electronRoot, encoding: 'utf8' })
  assert.equal(generated.status, 0, generated.stderr || generated.stdout || 'icon generation failed')

  const appIcon = join(electronRoot, 'public', 'app-icon.png')
  const trayIcon = join(electronRoot, 'public', 'tray-icon.png')
  const buildPng = join(electronRoot, 'build', 'icon.png')
  const buildIco = join(electronRoot, 'build', 'icon.ico')
  for (const path of [appIcon, trayIcon, buildPng, buildIco]) {
    assert(existsSync(path), `generated icon is missing: ${path}`)
  }
  assert.deepEqual(readPngDimensions(appIcon), { width: 512, height: 512 })
  assert.deepEqual(readPngDimensions(trayIcon), { width: 64, height: 64 })
  assert.deepEqual(readPngDimensions(buildPng), { width: 512, height: 512 })
  const icoSizes = readIcoSizes(buildIco)
  for (const size of [16, 32, 48, 256]) {
    assert(icoSizes.includes(size), `ICO is missing its ${size}x${size} image`)
  }

  process.stdout.write('Icon build contract passed.\n')
}

main()
