const { createHash } = require('node:crypto')
const { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync } = require('node:fs')
const { dirname, join } = require('node:path')

const IM_ARTIFACTS = [
  'im-hook/x86/PersonalSaferImHook.dll',
  'im-hook/x86/PersonalSaferImHookHost.exe',
  'im-hook/x64/PersonalSaferImHook.dll',
  'im-runtime/im_agent_entry.js',
]

function stageImArtifacts(sourceRoot, destinationRoot) {
  const missing = IM_ARTIFACTS.find(relative => !existsSync(join(sourceRoot, relative)))
  if (missing) throw new Error(`IM_PACKAGE_SOURCE_MISSING:${missing}`)
  for (const directory of ['im-hook', 'im-runtime']) rmSync(join(destinationRoot, directory), { recursive: true, force: true })
  return IM_ARTIFACTS.map(relative => {
    const source = join(sourceRoot, relative)
    const destination = join(destinationRoot, relative)
    mkdirSync(dirname(destination), { recursive: true })
    copyFileSync(source, destination)
    const sha256 = createHash('sha256').update(readFileSync(destination)).digest('hex')
    const sourceSha256 = createHash('sha256').update(readFileSync(source)).digest('hex')
    if (sha256 !== sourceSha256) throw new Error(`IM_PACKAGE_HASH_MISMATCH:${relative}`)
    return { path: relative.replaceAll('\\', '/'), sha256 }
  })
}

module.exports = { IM_ARTIFACTS, stageImArtifacts }
